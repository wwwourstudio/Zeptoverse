#!/usr/bin/env bash
# End-to-end: real keys, a real server, real HTTP — the happy path, then attacks.
set -u
BIN="$(cd "$(dirname "$0")/.." && pwd)/target/release"
ZV="$BIN/zv"; SRV="$BIN/zeptoverse"
VEC="$(cd "$(dirname "$0")/.." && pwd)/tests/gpu-vectors"
W=$(mktemp -d); cd "$W"
PORT=${PORT:-18080}; URL="http://127.0.0.1:$PORT"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ✅ $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  ❌ $1"; }
post() { curl -sS -o body.json -w '%{http_code}' -H 'content-type: application/json' --data-binary "$1" "$URL/v1/events"; }
expect() { # name, code, event
  local c; c=$(post "$3"); if [ "$c" = "$2" ]; then ok "$1"; else bad "$1 (got $c: $(cat body.json))"; fi; }
field() { python3 -c "import json,sys; d=json.load(open('state.json')); print($1)"; }
state() { curl -sS "$URL/v1/state" > state.json; }
bal() { state; field "[a['balance'] for a in d['accounts'] if a['id']=='$1'][0]"; }
start() { "$SRV" --deployment deployment.json --log zeptoverse.log --listen "127.0.0.1:$PORT" >/dev/null 2>srv.err & SPID=$!
          for _ in $(seq 50); do curl -s "$URL/health" >/dev/null && return 0; sleep 0.1; done; cat srv.err; return 1; }
stop()  { kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; }

for k in alice bob mallory carol ap1 ap2 ap3 clock advisor; do eval "PK_$k=$($ZV keygen $k)"; done
cat > deployment.json <<J
{ "salt": "$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')",
  "accounts": [ {"id": 111, "key": "$PK_alice",   "balance": "1000000000"},
                {"id": 222, "key": "$PK_bob",     "balance": 0},
                {"id": 666, "key": "$PK_mallory", "balance": "1000000000"},
                {"id": 777, "key": "$PK_carol",   "balance": 0} ],
  "approvers": [ {"id": 1, "key": "$PK_ap1"}, {"id": 2, "key": "$PK_ap2"}, {"id": 3, "key": "$PK_ap3"} ],
  "clock": {"id": 9000, "key": "$PK_clock"}, "advisor": {"id": 8000, "key": "$PK_advisor"}, "maxAdvice": 50,
  "maxQueued": 3, "windowLen": 500, "freezeLen": 300 }
J
FP=$($ZV fingerprint)
start || exit 1
echo "deployment $FP on $URL"

echo "— happy path"
expect "Alice pays Bob 1000 (signed)" 200 "$($ZV pay --key alice.key --payer 111 --payee 222 --amount 1000 --nonce 1)"
expect "a small transfer (under 1M units) has no hold and settles at once" 200 "$($ZV settle --id 0)"
[ "$(bal 222)" = "1000" ] && ok "Bob has 1000" || bad "Bob balance $(bal 222)"
expect "Alice pays Bob 500M" 200 "$($ZV pay --key alice.key --payer 111 --payee 222 --amount 500000000 --nonce 2)"
expect "settling before the hold is refused" 422 "$($ZV settle --id 1)"
expect "the clock moves time" 200 "$($ZV tick --key clock.key --time 200)"
expect "after the hold it settles" 200 "$($ZV settle --id 1)"
[ "$(bal 222)" = "500001000" ] && ok "Bob has 500,001,000" || bad "Bob balance $(bal 222)"
expect "Alice queues another" 200 "$($ZV pay --key alice.key --payer 111 --payee 777 --amount 5 --nonce 3)"
expect "Alice cancels it" 200 "$($ZV cancel --key alice.key --id 2)"

echo "— risk advisor: it can only delay"
expect "advice over the cap is refused" 422 "$($ZV advise --key advisor.key --account 111 --extra 51 --epoch 0)"
expect "advice pauses Alice's settling for 50 ticks" 200 "$($ZV advise --key advisor.key --account 111 --extra 50 --epoch 0)"
state; [ "$(field "[a['id'] for a in d['accounts'] if a['id']=='111'][0]")" = "111" ] && curl -sS $URL/v1/accounts/111 | grep -q '"paused":true' && ok "…Alice shows as paused" || bad "pause not visible"
expect "Alice can still queue a transfer while paused" 200 "$($ZV pay --key alice.key --payer 111 --payee 222 --amount 999 --nonce 4)"
PID=$(curl -sS $URL/v1/accounts/111 | python3 -c 'import json,sys; print(json.load(sys.stdin)["queue"][0]["id"])')
expect "…but it can't settle yet" 422 "$($ZV settle --id $PID)"
expect "a second piece of advice can't extend the pause" 422 "$($ZV advise --key advisor.key --account 111 --extra 50 --epoch 0)"
expect "the clock passes the pause and the hold" 200 "$($ZV tick --key clock.key --time 260)"
expect "…then it settles" 200 "$($ZV settle --id $PID)"

echo "— GPU work: paid only when the result checks out"
C0=$(bal 777)
if $ZV verify-job --key alice.key --payer 111 --payee 777 --amount 900 --nonce 50 \
     --a "$VEC/a.zvm" --b "$VEC/b.zvm" --c "$VEC/c-flip-bit.zvm" > pay-bad.json 2>verify.err; then
  bad "a tampered GPU result produced a payment"
else
  [ -s pay-bad.json ] && bad "payment printed despite rejection" || ok "tampered GPU result: no payment ($(cat verify.err))"
fi
expect "honest GPU result: verified, then paid" 200 "$($ZV verify-job --key alice.key --payer 111 --payee 777 --amount 900 --nonce 51 --a "$VEC/a.zvm" --b "$VEC/b.zvm" --c "$VEC/c.zvm" 2>/dev/null)"
expect "settling inside the hold is refused (Alice just moved 500M: velocity)" 422 "$($ZV settle --id "$(curl -sS $URL/v1/accounts/111 | python3 -c 'import json,sys; print(json.load(sys.stdin)["queue"][0]["id"])')")"
expect "the clock moves on" 200 "$($ZV tick --key clock.key --time 400)"
expect "…then the payment settles" 200 "$($ZV settle --id "$(curl -sS $URL/v1/accounts/111 | python3 -c 'import json,sys; print(json.load(sys.stdin)["queue"][0]["id"])')")"
[ "$(bal 777)" = "$((C0 + 900))" ] && ok "the worker received exactly 900" || bad "worker balance $(bal 777), expected $((C0 + 900))"

echo "— attacks"
expect "replay of a signed transfer" 422 "$($ZV pay --key alice.key --payer 111 --payee 222 --amount 1000 --nonce 1)"
EV=$($ZV pay --key alice.key --payer 111 --payee 222 --amount 10 --nonce 53)
expect "amount changed after signing" 422 "$(echo "$EV" | sed 's/"amount":"10"/"amount":"999999"/')"
expect "payee changed after signing" 422 "$(echo "$EV" | sed 's/"payee":"222"/"payee":"666"/')"
expect "Mallory signs as Alice" 422 "$($ZV pay --key mallory.key --payer 666 --payee 222 --amount 10 --nonce 1 | sed 's/"payer":"666"/"payer":"111"/')"
expect "overdraft" 422 "$($ZV pay --key alice.key --payer 111 --payee 222 --amount 5000000000 --nonce 52)"
grep -q "not funded" body.json && ok "…refused as not funded (not for some other reason)" || bad "overdraft refused for the wrong reason: $(cat body.json)"
MSIG=$($ZV pay --key mallory.key --payer 666 --payee 222 --amount 1 --nonce 77 | sed 's/.*"sig":"\([0-9a-f]*\)".*/\1/')
expect "tick with a lifted signature (Mallory's)" 422 "$($ZV tick --key clock.key --time 99999 | sed "s/\"sig\":\"[0-9a-f]*\"/\"sig\":\"$MSIG\"/")"
expect "tick with a zeroed signature" 422 "$($ZV tick --key clock.key --time 99999 | sed "s/\"sig\":\"[0-9a-f]*\"/\"sig\":\"$(printf '0%.0s' $(seq 128))\"/")"
expect "time can't go backwards" 422 "$($ZV tick --key clock.key --time 100)"
$ZV pay --key alice.key --payer 111 --payee 222 --amount 7 --nonce 60 | curl -sS -o /dev/null -H 'content-type: application/json' -d @- $URL/v1/events
CID=$(curl -sS $URL/v1/accounts/111 | python3 -c 'import json,sys; print(json.load(sys.stdin)["queue"][0]["id"])')
expect "only the payer can cancel" 422 "$($ZV cancel --key mallory.key --id $CID)"
A1=$($ZV approve-freeze --key ap1.key --approver 1 --account 666 --epoch 0)
A2=$($ZV approve-freeze --key ap2.key --approver 2 --account 666 --epoch 0)
expect "one approver signing twice can't make a lasting freeze (temporary instead)" 200 "$($ZV freeze --account 666 --approval "$A1" --approval "$A1")"
state; [ "$(field "d['frozen']")" = "[]" ] && ok "…and it is only temporary" || bad "lasting freeze from one approver"
expect "a second single-approver freeze on the same key is refused" 422 "$($ZV freeze --account 666 --approval "$($ZV approve-freeze --key ap3.key --approver 3 --account 666 --epoch 1)")"
expect "stale approvals (old epoch) are refused" 422 "$($ZV freeze --account 666 --approval "$A1" --approval "$A2")"
expect "two approvers at the current epoch freeze lasting" 200 "$($ZV freeze --account 666 --approval "$($ZV approve-freeze --key ap1.key --approver 1 --account 666 --epoch 1)" --approval "$($ZV approve-freeze --key ap2.key --approver 2 --account 666 --epoch 1)")"
expect "a frozen key can't pay" 422 "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 1 --nonce 1)"
expect "non-approvers can't release" 422 "$($ZV release --account 666 --approval "{\"approver\":\"111\",\"sig\":$(echo "$A1" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)["sig"]))')}" --approval "$A2")"
expect "malformed JSON" 400 '{"t":"submit",'
expect "number past u128" 400 '{"t":"settle","id":340282366920938463463374607431768211456}'
expect "negative amount" 400 '{"t":"settle","id":-1}'
expect "bad signature length" 400 '{"t":"cancel","id":0,"sig":"abcd"}'
BIG=$(python3 -c 'print("{\"t\":\"freeze\",\"key\":666,\"approvals\":[" + ",".join(["[1,\"%s\"]" % ("0"*128)]*40) + "]}")')
expect "too many approvals" 400 "$BIG"
HUGE=$(python3 -c 'print("{\"t\":\"settle\",\"id\":0,\"pad\":\"" + "x"*100000 + "\"}")')
expect "oversized body" 413 "$HUGE"

echo "— concurrency: 40 parallel transfers of 300M from Alice's ~1B — no double spend"
for n in $(seq 100 139); do $ZV pay --key alice.key --payer 111 --payee 777 --amount 300000000 --nonce $n > ev$n.json; done
CP=(); for n in $(seq 100 139); do curl -sS -o /dev/null -H 'content-type: application/json' --data-binary @ev$n.json "$URL/v1/events" & CP+=($!); done; wait "${CP[@]}"
state; Q=$(field "[a['queued'] for a in d['accounts'] if a['id']=='111'][0]"); B=$(bal 111)
python3 -c "import sys; sys.exit(0 if int('$Q') <= int('$B') else 1)" && ok "Alice queued $Q ≤ balance $B" || bad "overcommitted: queued $Q > $B"

echo "— deployment and log guards"
sed "s/\"$PK_ap2\"/\"$PK_ap1\"/" deployment.json > dup.json
"$ZV" fingerprint --deployment dup.json >/dev/null 2>dup.err && bad "one key behind two approver ids accepted" || ok "one key behind two approver ids refused: $(cat dup.err)"
sed "s/\"$PK_clock\"/\"$PK_alice\"/" deployment.json > dup2.json
"$ZV" fingerprint --deployment dup2.json >/dev/null 2>&1 && bad "account key as clock key accepted" || ok "an account's key as the clock key refused"
"$SRV" --deployment deployment.json --log zeptoverse.log --listen "127.0.0.1:$((PORT+1))" >/dev/null 2>err.txt & P2=$!; sleep 1
if kill -0 $P2 2>/dev/null; then kill $P2; bad "second server on the same log"; else ok "second server refused: $(cat err.txt)"; fi
CP=$(curl -sS "$URL/health" | python3 -c 'import json,sys; print(json.load(sys.stdin)["checkpoint"])')

echo "— durability"
state; cp state.json before.json; stop; start
state; python3 - <<P && ok "restart replays to the identical state" || bad "state changed across restart"
import json; a=json.load(open('before.json')); b=json.load(open('state.json')); a.pop('logHead',None); b.pop('logHead',None); raise SystemExit(a!=b)
P
kill -9 $SPID; wait $SPID 2>/dev/null
printf '{"seq":999,"prev":"tor' >> zeptoverse.log
start && ok "a torn last line (crash mid-write) is dropped and the server starts" || bad "torn line blocks start"
state; cp state.json before.json; stop
cp zeptoverse.log good.log
python3 - <<'P'
lines=open('zeptoverse.log').read().splitlines(); import json
l=json.loads(lines[1]); assert l['event']['t']=='submit'; l['event']['amount']='999'; lines[1]=json.dumps(l); open('zeptoverse.log','w').write("\n".join(lines)+"\n")
P
"$SRV" --deployment deployment.json --log zeptoverse.log --listen "127.0.0.1:$PORT" >/dev/null 2>err.txt & P2=$!; sleep 1
if kill -0 $P2 2>/dev/null; then kill $P2; bad "tampered log accepted"; else ok "tampered log refused: $(cat err.txt)"; fi
cp good.log zeptoverse.log
head -n -1 good.log > zeptoverse.log
"$SRV" --deployment deployment.json --log zeptoverse.log --checkpoint "$CP" --listen "127.0.0.1:$PORT" >/dev/null 2>err.txt & P2=$!; sleep 1
if kill -0 $P2 2>/dev/null; then kill $P2; bad "log cut short passed its checkpoint"; else ok "log cut short refused by checkpoint: $(cat err.txt)"; fi
cp good.log zeptoverse.log
cp deployment.json d2.json; sed -i 's/"maxQueued": 3/"maxQueued": 4/' d2.json
"$SRV" --deployment d2.json --log zeptoverse.log --listen "127.0.0.1:$PORT" >/dev/null 2>err.txt & P2=$!; sleep 1
if kill -0 $P2 2>/dev/null; then kill $P2; bad "log replayed under a different deployment"; else ok "log refused under a changed deployment"; fi
start; state; python3 -c "
import json; a=json.load(open('before.json')); b=json.load(open('state.json')); a.pop('logHead',None); b.pop('logHead',None); raise SystemExit(a!=b)" && ok "restored log replays identically" || bad "restored log differs"
stop
echo
echo "E2E: $PASS passed, $FAIL failed  (workdir $W)"
[ $FAIL -eq 0 ]
