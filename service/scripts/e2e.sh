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
          for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && return 0; sleep 0.1; done; cat srv.err; return 1; }
stop()  { kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; }

for k in alice bob mallory carol ap1 ap2 ap3 clock advisor; do eval "PK_$k=$($ZV keygen $k)"; done
BTC_bea=$($ZV keygen bea --bitcoin p2wpkh); BTC_ben=$($ZV keygen ben --bitcoin p2tr)
cat > deployment.json <<J
{ "salt": "$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')",
  "accounts": [ {"id": 111, "key": "$PK_alice",   "balance": "1000000000"},
                {"id": 222, "key": "$PK_bob",     "balance": 0},
                {"id": 666, "key": "$PK_mallory", "balance": "1000000000"},
                {"id": 777, "key": "$PK_carol",   "balance": 0},
                {"id": 555, "bitcoinAddress": "$BTC_bea", "balance": "5000000"},
                {"id": 556, "bitcoinAddress": "$BTC_ben", "balance": "5000000"} ],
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
expect "Alice queues a transfer" 200 "$($ZV pay --key alice.key --payer 111 --payee 222 --amount 999 --nonce 4)"
PID=$(curl -sS $URL/v1/accounts/111 | python3 -c 'import json,sys; print(json.load(sys.stdin)["queue"][0]["id"])')
expect "advice for a transfer that doesn't exist is refused" 422 "$($ZV advise --key advisor.key --id 999 --extra 50)"
expect "advice over the cap is refused" 422 "$($ZV advise --key advisor.key --id $PID --extra 51)"
expect "advice holds that transfer for 50 ticks" 200 "$($ZV advise --key advisor.key --id $PID --extra 50)"
curl -sS $URL/v1/accounts/111 | grep -q '"held":true' && ok "…the transfer shows as held" || bad "hold not visible"
expect "…it can't settle yet" 422 "$($ZV settle --id $PID)"
expect "a second piece of advice can't extend the hold" 422 "$($ZV advise --key advisor.key --id $PID --extra 50)"
expect "the clock passes the pause and the hold" 200 "$($ZV tick --key clock.key --time 260)"
expect "…then it settles" 200 "$($ZV settle --id $PID)"

echo "— Bitcoin wallets (BIP-322)"
expect "Bea (bc1q…) pays Bob" 200 "$($ZV pay --key bea.key --bitcoin p2wpkh --payer 555 --payee 222 --amount 40 --nonce 1)"
expect "Ben (bc1p…) pays Bob" 200 "$($ZV pay --key ben.key --bitcoin p2tr --payer 556 --payee 222 --amount 40 --nonce 1)"
BID=$(curl -sS $URL/v1/accounts/556 | python3 -c 'import json,sys; print(json.load(sys.stdin)["queue"][0]["id"])')
expect "Bea can't cancel Ben's transfer" 422 "$($ZV cancel --key bea.key --bitcoin p2wpkh --id $BID)"
expect "…Ben can" 200 "$($ZV cancel --key ben.key --bitcoin p2tr --id $BID)"
expect "an altered amount is refused" 422 "$($ZV pay --key bea.key --bitcoin p2wpkh --payer 555 --payee 222 --amount 41 --nonce 2 | sed 's/"amount":"41"/"amount":"42"/')"
$ZV pay --key bea.key --bitcoin p2tr --payer 555 --payee 222 --amount 1 --nonce 2 >/dev/null 2>btc.err && bad "zv signed for the other address type" || ok "zv won't sign as the key's other address: $(cat btc.err)"
LEGACY="1f$(printf '%0128d' 7)"
expect "65 bytes of an old signmessage signature are refused" 422 "{\"t\":\"submit\",\"payer\":\"555\",\"payee\":\"222\",\"amount\":\"1\",\"nonce\":\"2\",\"sig\":\"$LEGACY\"}"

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
R1=$($ZV approve-release --key ap1.key --approver 1 --account 666 --epoch 2)
PAD=$(python3 -c "import json,sys; a=json.loads(sys.argv[1]); print(','.join([json.dumps({'approver':str(i),'sig':a['sig']}) for i in [111,222,777,9000]*7]))" "$R1")
expect "a release padded with 28 approvals by non-approvers (one real approver) is refused" 422 "{\"t\":\"release\",\"key\":\"666\",\"approvals\":[$PAD,$R1]}"
expect "a release with one approver's approval repeated is refused" 422 "$($ZV release --account 666 --approval "$R1" --approval "$R1")"
state; [ "$(field "d['frozen']")" = "['666']" ] && ok "…and Mallory is still frozen" || bad "frozen list: $(field "d['frozen']")"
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
import json, sys; a=json.load(open('before.json')); b=json.load(open('state.json')); a.pop('logHead',None); b.pop('logHead',None)
d=[k for k in set(a)|set(b) if a.get(k)!=b.get(k)]
if d: print('    differs:', {k: (a.get(k), b.get(k)) for k in d}, file=sys.stderr)
raise SystemExit(bool(d))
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

echo "— backups: check them before you need them"
$ZV check-backup --key alice.key --id 111 >/dev/null 2>&1 && ok "the right backup key checks out" || bad "good backup rejected"
$ZV check-backup --key bob.key --id 111 >/dev/null 2>&1 && bad "wrong backup accepted" || ok "a wrong or damaged backup is caught now, not on the day it's needed"

echo "— the neural advisor, inside the server"
for k in dave erin; do eval "PK_$k=$($ZV keygen $k)"; done
python3 - <<P
import json; d=json.load(open('deployment.json'))
d['accounts'] += [{"id": 333, "key": "$PK_dave", "balance": "900000"}, {"id": 444, "key": "$PK_erin", "balance": 0}]
json.dump(d, open('adv.json','w'))
P
# An HTTPS receiver standing in for a webhook and for ntfy (records path, push headers and body).
HPORT=$((PORT+7))
# A private CA (what --alert-ca is for) and a server certificate it signed.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=zv-test-ca 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout hook.key -out hook.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > leaf.ext
openssl x509 -req -in hook.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out hook.crt 2>/dev/null
cat > hook.py <<'H'
import http.server, json, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('content-length', 0))).decode()
        with open('hook.jsonl', 'a') as f:
            f.write(json.dumps({"path": self.path, "title": self.headers.get('Title'), "priority": self.headers.get('Priority'),
                                "type": self.headers.get('content-type'), "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
s = http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('hook.crt', 'hook.key')
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
H
python3 hook.py $HPORT & HOOK=$!
# The same receiver with key exchange restricted to classical groups (an older webhook endpoint).
printf 'openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = X25519:P-256\n' > classical.cnf
mkdir old && cp hook.py hook.crt hook.key old/; (cd old && OPENSSL_CONF=../classical.cnf exec python3 hook.py $((HPORT+1))) & OLD=$!
sleep 0.5
"$SRV" --deployment adv.json --log x.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key --alert-url http://example.com/hook >/dev/null 2>err.txt
grep -q "must be https://" err.txt && ok "an alert URL over plain http is refused at start" || bad "plain http alert URL accepted: $(cat err.txt)"
"$SRV" --deployment adv.json --log adv.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key --alert-cmd "cat >> alerts.jsonl" \
  --alert-url "https://localhost:$HPORT/hook" --alert-ntfy "https://localhost:$HPORT/secret-topic-123" --alert-ca ca.crt >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
curl -sN --max-time 4 "$URL/v1/alerts?account=333" > sse.txt & SSE=$!
sleep 0.3
heldv() { python3 -c "import json; print(json.load(open('body.json')).get('held', False))"; }
# Dave builds a history with Bob over time (trust in a payee is earned: 3 payments, 500 ticks).
for n in 1 2 3 4 5 6 7 8; do post "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 222 --amount 1000 --nonce $n)" >/dev/null
  I=$(python3 -c "import json; print(json.load(open('body.json'))['id'])")
  post "$($ZV tick --deployment adv.json --key clock.key --time $((n * 100)))" >/dev/null; post "$($ZV settle --id $I)" >/dev/null; done
expect "Dave pays Bob as usual" 200 "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 222 --amount 1100 --nonce 9)"
[ "$(heldv)" = "False" ] && ok "…a usual payment to a usual payee is not held" || bad "routine payment was held"
I=$(python3 -c "import json; print(json.load(open('body.json'))['id'])")
expect "…and settles at once" 200 "$($ZV settle --id $I)"
expect "a thief with Dave's key sends almost everything to a new, empty account" 200 "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 444 --amount 880000 --nonce 10)"
[ "$(heldv)" = "True" ] && ok "…the advisor held it before anyone could settle it" || bad "drain was not held: $(cat body.json)"
T1=$(python3 -c "import json; print(json.load(open('body.json'))['id'])")
expect "…so settling it now is refused (no velocity hold would have stopped this one)" 422 "$($ZV settle --id $T1)"
expect "the owner cancels it" 200 "$($ZV cancel --deployment adv.json --key dave.key --id $T1)"
expect "the thief tries again" 200 "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 444 --amount 880000 --nonce 11)"
[ "$(heldv)" = "True" ] && ok "…held again: advice is per transfer, so the first one didn't use it up" || bad "second attempt not held"
T2=$(python3 -c "import json; print(json.load(open('body.json'))['id'])")
expect "a second piece of advice can't extend the hold" 422 "$($ZV advise --deployment adv.json --key advisor.key --id $T2 --extra 50)"
sleep 0.5
[ "$(grep -c '"type":"hold"' alerts.jsonl 2>/dev/null)" = "2" ] && ok "the alert command got both alerts" || bad "alert command: $(cat alerts.jsonl 2>/dev/null)"
grep -q "DON'T TRUST" alerts.jsonl && grep -q "never held any money" alerts.jsonl && ok "…saying DON'T TRUST, and why" || bad "alert text"
wait $SSE 2>/dev/null; [ "$(grep -c '^event: alert' sse.txt)" = "2" ] && ok "GET /v1/alerts streamed both, live" || bad "SSE: $(head -c 300 sse.txt)"
curl -sS --max-time 5 "$URL/v1/alerts?recent=1" > recent.json
python3 - "$T2" <<'P' && ok "GET /v1/alerts?recent=1 lists the newest hold per payee, with its address, why, and no score" || bad "recent holds: $(head -c 600 recent.json)"
import json, sys
h = json.load(open('recent.json'))['holds']; a = [x for x in json.load(open('adv.json'))['accounts'] if str(x['id']) == h[0]['payee']][0]
assert len(h) == 1 and h[0]['id'] == sys.argv[1] and h[0]['type'] == 'hold' and h[0]['payeeAddress'] == (a.get('key') or a.get('ethAddress')) and h[0]['reasons'], h
assert 'score' not in json.dumps(h).lower()
P
expect "the owner cancels the second one too" 200 "$($ZV cancel --deployment adv.json --key dave.key --id $T2)"
expect "Dave pays a little to someone new" 200 "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 777 --amount 500 --nonce 12)"
N3=$(python3 -c "import json; print(json.load(open('body.json'))['id'])"); sleep 0.5
[ "$(grep -c "\"id\":\"$N3\"" alerts.jsonl)" = "1" ] && ok "…the owner hears about money to a never-paid address, held or not ($(grep "\"id\":\"$N3\"" alerts.jsonl | python3 -c 'import json,sys; print(json.load(sys.stdin)["type"])'))" || bad "no alert for a new payee"
expect "Dave cancels that too" 200 "$($ZV cancel --deployment adv.json --key dave.key --id $N3)"
python3 - <<'P' && ok "HTTPS alerts: the webhook got all 3 as JSON; ntfy got each as a push, urgent when held" || bad "HTTPS alerts: $(cat hook.jsonl 2>/dev/null | head -c 600)"
import json
rows = [json.loads(l) for l in open('hook.jsonl')]
hook = [r for r in rows if r['path'] == '/hook']; ntfy = [r for r in rows if r['path'] == '/secret-topic-123']
cmd = [json.loads(l) for l in open('alerts.jsonl')]
assert [json.loads(r['body']) for r in hook] == cmd and len(cmd) == 3, (hook, cmd)
assert all(r['type'] == 'application/json' for r in hook)
assert [r['priority'] for r in ntfy] == ['urgent' if c['type'] == 'hold' else 'default' for c in cmd], ntfy
assert all(("DON'T TRUST" in r['title']) == (c['type'] == 'hold') and r['body'] == c['message'] for r, c in zip(ntfy, cmd))
assert all('score' not in r['body'] for r in rows)
P
grep -q "secret-topic" srv.err && bad "the ntfy topic (a secret) leaked into the server log" || ok "…and the secret topic never appears in the server log"
state; cp state.json before.json; stop
# --pq-only: the same alerts must not go to a receiver that can't do post-quantum TLS.
: > hook.jsonl; cp adv.log pq.log   # Dave's history, so the advisor holds the drain below
"$SRV" --deployment adv.json --log pq.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key --pq-only \
  --alert-url "https://localhost:$HPORT/hook" --alert-url "https://localhost:$((HPORT+1))/hook" --alert-ca ca.crt >/dev/null 2>pq.err & PQPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
post "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 444 --amount 880000 --nonce 13)" >/dev/null
[ "$(heldv)" = "True" ] || bad "--pq-only run: the drain was not held: $(cat body.json)"
sleep 2
grep -q '"id\\":\\"' hook.jsonl && ok "--pq-only: the alert reaches a receiver that speaks ML-KEM (OpenSSL $(python3 -c 'import ssl; print(ssl.OPENSSL_VERSION.split()[1])'))" \
  || bad "--pq-only: nothing reached the post-quantum receiver: $(tail -3 pq.err)"
[ ! -s old/hook.jsonl ] && grep -q "alert to https://localhost:$((HPORT+1))/… failed" pq.err && ok "…and never a classical-only one (logged as failed, not downgraded)" \
  || bad "--pq-only reached a classical receiver: $(cat old/hook.jsonl 2>/dev/null) / $(tail -3 pq.err)"
kill $PQPID 2>/dev/null; wait $PQPID 2>/dev/null; kill $HOOK $OLD 2>/dev/null
"$SRV" --deployment adv.json --log adv.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
state; python3 -c "
import json; a=json.load(open('before.json')); b=json.load(open('state.json')); a.pop('logHead',None); b.pop('logHead',None); raise SystemExit(a!=b)" && ok "advice is in the log: restart replays it exactly, without re-running the model" || bad "advisor state differs after restart"
[ "$(bal 333)" = "890900" ] && ok "Dave lost nothing to the thief (900,000 − 9,100 to Bob)" || bad "Dave balance $(bal 333)"
grep -q '"score"' alerts.jsonl && bad "alerts leak the model's score" || ok "alerts don't leak the model's score (it would teach a thief the boundary)"
expect "the thief tries once more" 200 "$($ZV pay --deployment adv.json --key dave.key --payer 333 --payee 444 --amount 880000 --nonce 13)"
T3=$(python3 -c "import json; print(json.load(open('body.json'))['id'])")
tail -2 adv.log | python3 -c "import sys,json; t=[json.loads(l)['event']['t'] for l in sys.stdin]; raise SystemExit(t!=['submit','advise'])" \
  && ok "the transfer and its advice reach the log together" || bad "transfer and advice not adjacent in the log"
kill -9 $SPID; wait $SPID 2>/dev/null
head -n -1 adv.log > a2.log && mv a2.log adv.log   # as if the advice never reached the disk
"$SRV" --deployment adv.json --log adv.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
expect "after a crash that lost the advice, the restart assesses the transfer again: settling is refused" 422 "$($ZV settle --id $T3)"
grep -q "on start" srv.err && ok "…and says so in its log" || bad "no startup message: $(cat srv.err)"
expect "the owner cancels it" 200 "$($ZV cancel --deployment adv.json --key dave.key --id $T3)"
stop
"$SRV" --deployment adv.json --log adv.log --listen "127.0.0.1:$PORT" --advisor-key bob.key >/dev/null 2>err.txt & P2=$!; sleep 1
if kill -0 $P2 2>/dev/null; then kill $P2; bad "server ran with a wrong advisor key"; else ok "a wrong advisor key is refused at start"; fi
echo "— snapshots: restart without re-checking every signature"
"$SRV" --deployment deployment.json --log snap.log --listen "127.0.0.1:$PORT" --snapshot-every 4 >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
for n in 1 2 3 4 5 6; do post "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce $((900 + n)))" >/dev/null
  I=$(python3 -c "import json; print(json.load(open('body.json'))['id'])"); post "$($ZV settle --id $I)" >/dev/null; done
sleep 0.5; state; cp state.json before.json; stop
[ -s snap.log.snap ] && ok "a snapshot was written ($(head -c 80 snap.log.snap | python3 -c 'import sys,json; print("at", json.loads(sys.stdin.readline() + "\"}" if False else open("snap.log.snap").readline())["seq"])'))" || bad "no snapshot"
same() { state; python3 -c "
import json; a=json.load(open('before.json')); b=json.load(open('state.json')); [d.pop(k,None) for d in (a,b) for k in ('logHead',)]; raise SystemExit(a!=b)"; }
"$SRV" --deployment deployment.json --log snap.log --listen "127.0.0.1:$PORT" --snapshot-every 4 >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
grep -q "started from the snapshot" srv.err && same && ok "restart from the snapshot reaches the identical state" || bad "snapshot restart: $(cat srv.err)"
stop
python3 - <<'P'
m, b = open('snap.log.snap').read().split('\n', 1)
open('snap.log.snap', 'w').write(m + '\n' + b.replace('"supply":"', '"supply":"9', 1) if '"supply":"' in b else m + '\n' + b.replace('"supply":', '"supply":9', 1))
P
"$SRV" --deployment deployment.json --log snap.log --listen "127.0.0.1:$PORT" --snapshot-every 0 >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
grep -q "ignoring snapshot" srv.err && same && ok "a tampered snapshot is ignored and the full replay is identical ($(grep -o 'ignoring snapshot ([^)]*' srv.err | cut -c19-))" || bad "tampered snapshot: $(cat srv.err)"
stop
"$SRV" --deployment deployment.json --log snap.log --listen "127.0.0.1:$PORT" --snapshot-every 4 >/dev/null 2>/dev/null & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
for n in 950 951; do post "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce $n)" >/dev/null
  I=$(python3 -c "import json; print(json.load(open('body.json'))['id'])"); post "$($ZV settle --id $I)" >/dev/null; done
sleep 0.5; stop   # a fresh, valid snapshot at 16
head -n -3 snap.log > s2 && mv s2 snap.log
"$SRV" --deployment deployment.json --log snap.log --listen "127.0.0.1:$PORT" >/dev/null 2>err.txt & P2=$!; sleep 1
if kill -0 $P2 2>/dev/null; then kill $P2; bad "log cut behind its snapshot still started"; else ok "a log cut short behind its snapshot is refused (rollback): $(cut -c1-90 err.txt)"; fi

echo "— log rotation: sealed segments, archived once the snapshots are backed up"
rstart() { "$SRV" --deployment deployment.json --log rot.log --listen "127.0.0.1:$PORT" --rotate-every 4 --snapshot-every 0 "$@" >/dev/null 2>srv.err & SPID=$!
           for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && return 0; sleep 0.1; done; return 1; }
rrefused() { "$SRV" --deployment deployment.json --log rot.log --listen "127.0.0.1:$PORT" "$@" >/dev/null 2>err.txt & P2=$!; sleep 1
             if kill -0 $P2 2>/dev/null; then kill $P2; wait $P2 2>/dev/null; return 1; fi; return 0; }
rstart || bad "server with --rotate-every did not start"
for n in 1 2 3 4 5 6 7; do post "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce $((1000 + n)))" >/dev/null
  I=$(python3 -c "import json; print(json.load(open('body.json'))['id'])"); post "$($ZV settle --id $I)" >/dev/null; done
state; cp state.json before.json; RCP=$(curl -sS "$URL/health" | python3 -c 'import json,sys; print(json.load(sys.stdin)["checkpoint"])')
SCP=$(curl -sS "$URL/health" | python3 -c 'import json,sys; print(json.load(sys.stdin)["stateCheckpoint"])'); stop
[ "${SCP%%:*}" = 12 ] && ok "/health's stateCheckpoint is the state at the newest snapshot on disk (12:…:…)" || bad "stateCheckpoint: $SCP"
[ "$(ls rot.log.seg.* 2>/dev/null | wc -l)" = 3 ] && ok "14 events, rotating every 4: three sealed segments ($(ls rot.log.seg.* | sed 's/.*seg\.0*\([0-9]*\)-0*\([0-9]*\)/\1-\2/' | tr '\n' ' '))" || bad "segments: $(ls rot.log*)"
[ "$(head -1 rot.log.base.snap | python3 -c 'import json,sys; print(json.load(sys.stdin)["seq"])')" = 12 ] && ok "LOG.base.snap holds the state where the active log begins (12)" || bad "no base snapshot at 12"
rstart --checkpoint "$RCP"; grep -q "started from the snapshot at 12" srv.err && same && ok "restart from the rotation's snapshot: identical state, checkpoint holds" || bad "rotated restart: $(cat srv.err)"
expect "…and it keeps taking events" 200 "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce 1100)"
state; cp state.json before.json; stop
rstart --full-replay; same && ok "--full-replay re-checks every sealed segment and the log: identical state" || bad "full replay over segments: $(cat srv.err)"
stop
mkdir -p archive && mv rot.log.seg.* archive/
rrefused && grep -q "can't be checked" err.txt && grep -q -- "--trust-snapshot" err.txt \
  && ok "segments archived and no state checkpoint: refused, saying what it needs" || bad "unchecked snapshot start: $(cat err.txt)"
rstart --checkpoint "$SCP"; same && grep -q '"snapshotCheck":"passed: matches the state checkpoint for event 12"' <(curl -sS "$URL/health") \
  && ok "sealed segments archived away: starts from the snapshot its state checkpoint pins, identical state" || bad "after archiving: $(cat srv.err)"
stop
rstart --trust-snapshot; curl -sS "$URL/health" | grep -q '"trustSnapshot":true' && same \
  && ok "…or with --trust-snapshot, shown in /health" || bad "trust snapshot: $(cat srv.err)"
stop
cp rot.log.snap snap.bak; echo '{"zeptoverse_snapshot":1}' > rot.log.snap
rstart --checkpoint "$SCP"; grep -q "ignoring snapshot" srv.err && same && ok "a damaged LOG.snap falls back to LOG.base.snap" || bad "base snapshot fallback: $(cat srv.err)"
stop
mv rot.log.snap snap.bad; mv rot.log.base.snap base.bak
rrefused && ok "segments archived and no snapshot: refused ($(grep -o 'restore the archived[^;]*' err.txt | head -1))" || bad "started with neither segments nor snapshot"
cp archive/* .; rstart; same && ok "segments restored: full replay from genesis, identical state" || bad "after restoring segments: $(cat srv.err)"
stop
SEG2=$(ls rot.log.seg.* | sed -n 2p); cp "$SEG2" seg.bak; sed -i '2s/"amount":"10"/"amount":"11"/' "$SEG2"
rrefused --full-replay && ok "a tampered sealed segment is refused: $(cut -c1-80 err.txt)" || bad "tampered segment accepted"
mv seg.bak "$SEG2"; rm "$SEG2"
rrefused --full-replay && ok "a missing middle segment is refused: $(cut -c1-80 err.txt)" || bad "missing segment accepted"

echo "— opening accounts after genesis"
for k in olga oscar; do eval "PK_$k=$($ZV keygen $k)"; done
WADDR=$($ZV keygen --wallet wal); $ZV keygen newbie >/dev/null; $ZV keygen third >/dev/null
cat > open.json <<J
{ "salt": "$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')",
  "accounts": [ {"id": 111, "key": "$PK_olga", "balance": "1000000000"}, {"id": 222, "key": "$PK_oscar", "balance": 0} ],
  "approvers": [ {"id": 1, "key": "$PK_ap1"}, {"id": 2, "key": "$PK_ap2"}, {"id": 3, "key": "$PK_ap3"} ],
  "clock": {"id": 9000, "key": "$PK_clock"}, "advisor": {"id": 8000, "key": "$PK_advisor"}, "maxAdvice": 50,
  "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 4 }
J
ostart() { "$SRV" --deployment open.json --log open.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key --snapshot-every 3 "$@" >/dev/null 2>srv.err & SPID=$!
           for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && return 0; sleep 0.1; done; cat srv.err; return 1; }
ostart || bad "server with maxAccounts did not start"
NID=$($ZV account-id --key newbie.key); WID=$($ZV account-id --key wal.key --wallet)
python3 -c "import sys; sys.exit(0 if int('$NID') >> 127 == 1 and int('$WID') >> 127 == 1 else 1)" && ok "account ids derive from keys, top bit set ($NID)" || bad "account id $NID"
OT=1000; otick() { OT=$((OT + 100)); post "$($ZV tick --deployment open.json --key clock.key --time $OT)" >/dev/null; }
osettle() { otick; expect "$1" 200 "$($ZV settle --id "$(python3 -c "import json; print(json.load(open('$2'))['id'])")")"; }
OPEN=$($ZV open --deployment open.json --key newbie.key --approver-key ap1.key --approver 1)
OTHER=$($ZV open --deployment open.json --key third.key --approver-key ap2.key --approver 2)
fieldof() { echo "$1" | python3 -c "import json,sys; print(json.load(sys.stdin)['$2'])"; }
expect "an open without the approver's signature is malformed" 400 "$(echo "$OPEN" | python3 -c 'import json,sys; d=json.load(sys.stdin); d.pop("approval"); print(json.dumps(d))')"
expect "an open co-signed by the new key itself instead of an approver is refused" 422 "$(echo "$OPEN" | python3 -c 'import json,sys; d=json.load(sys.stdin); d["approval"]=d["sig"]; print(json.dumps(d))')"
expect "an open with someone else's owner signature is refused" 422 "$(echo "$OPEN" | sed "s/\"sig\":\"$(fieldof "$OPEN" sig)\"/\"sig\":\"$(fieldof "$OTHER" sig)\"/")"
expect "an open whose id isn't the key's account id is refused before the engine" 400 "$(echo "$OPEN" | sed "s/\"id\":\"$NID\"/\"id\":\"12345\"/")"
expect "an open with the key swapped (id of one key, key of another) is refused" 400 "$(echo "$OPEN" | python3 -c "import json,sys; d=json.load(sys.stdin); d['key']=json.loads('$(echo "$OTHER" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["key"]))')'); print(json.dumps(d))")"
expect "a genesis account's key can't open a second account" 422 "$($ZV open --deployment open.json --key olga.key --approver-key ap1.key --approver 1)"
grep -q "already signs" body.json && ok "…refused because that key already signs for another id" || bad "wrong reason: $(cat body.json)"
expect "an open signed for another deployment is refused" 422 "$($ZV open --deployment deployment.json --key newbie.key --approver-key ap1.key --approver 1)"
expect "Newbie opens an account (own key + approver 1)" 200 "$OPEN"
[ "$(python3 -c "import json; print(json.load(open('body.json'))['account'])")" = "$NID" ] && ok "…the reply names the new account" || bad "reply $(cat body.json)"
expect "opening the same account again is refused" 422 "$OPEN"
C=$(curl -sS -o acct.json -w '%{http_code}' "$URL/v1/accounts/$NID"); [ "$C" = 200 ] && [ "$(python3 -c "import json; print(json.load(open('acct.json'))['balance'])")" = 0 ] && ok "GET /v1/accounts/{id} shows the opened account, holding 0" || bad "account lookup $C $(cat acct.json)"
state; [ "$(field "d['accountCount']")" = 3 ] && [ "$(field "d['accounts'][-1]['id']")" = "$NID" ] && ok "/v1/state lists it (3 accounts)" || bad "state $(head -c 300 state.json)"
curl -sS "$URL/v1/state?from=$NID&limit=1" > state.json; [ "$(field "[a['id'] for a in d['accounts']]")" = "['$NID']" ] && ok "…and pages to it" || bad "paging $(head -c 300 state.json)"
expect "Olga funds it with 5000" 200 "$($ZV pay --deployment open.json --key olga.key --payer 111 --payee $NID --amount 5000 --nonce 1)"; cp body.json t.json
osettle "…settles" t.json
[ "$(bal $NID)" = 5000 ] && ok "the opened account holds 5000" || bad "balance $(bal $NID)"
expect "the opened account pays Oscar 1200 with its own key" 200 "$($ZV pay --deployment open.json --key newbie.key --payer $NID --payee 222 --amount 1200 --nonce 1)"; cp body.json t.json
osettle "…and it settles" t.json
[ "$(bal $NID)" = 3800 ] && [ "$(bal 222)" = 1200 ] && ok "balances 3800 / 1200" || bad "balances $(bal $NID) / $(bal 222)"
expect "Olga can't sign for it" 422 "$($ZV pay --deployment open.json --key newbie.key --payer $NID --payee 222 --amount 1 --nonce 2 | sed "s/\"sig\":\"[0-9a-f]*\"/\"sig\":\"$(fieldof "$($ZV pay --deployment open.json --key olga.key --payer 111 --payee 222 --amount 1 --nonce 2)" sig)\"/")"
expect "it queues a transfer" 200 "$($ZV pay --deployment open.json --key newbie.key --payer $NID --payee 222 --amount 7 --nonce 2)"
expect "…and cancels it with its own key" 200 "$($ZV cancel --deployment open.json --key newbie.key --id "$(python3 -c "import json; print(json.load(open('body.json'))['id'])")")"
expect "a wallet ($WADDR) opens an account (EIP-712 Open signature + approver 2)" 200 "$($ZV open --deployment open.json --key wal.key --wallet --approver-key ap2.key --approver 2)"
expect "past the cap (4 accounts) an open is refused" 422 "$OTHER"
grep -q "limit" body.json && ok "…because of the cap" || bad "wrong reason: $(cat body.json)"
expect "Olga funds the wallet account" 200 "$($ZV pay --deployment open.json --key olga.key --payer 111 --payee $WID --amount 900 --nonce 3)"; cp body.json t.json
osettle "…settles" t.json
expect "the wallet account pays Oscar (EIP-712)" 200 "$($ZV pay --deployment open.json --key wal.key --wallet --payer $WID --payee 222 --amount 100 --nonce 1)"; cp body.json t.json
osettle "…and it settles" t.json
expect "two approvers freeze the opened account" 200 "$($ZV freeze --account $NID --approval "$($ZV approve-freeze --deployment open.json --key ap1.key --approver 1 --account $NID --epoch 0)" --approval "$($ZV approve-freeze --deployment open.json --key ap3.key --approver 3 --account $NID --epoch 0)")"
expect "…then it can't pay" 422 "$($ZV pay --deployment open.json --key newbie.key --payer $NID --payee 222 --amount 1 --nonce 3)"
state; cp state.json before.json; stop
ostart --full-replay
same && ok "restart (full replay) brings back the opened accounts identically" || bad "state differs after replay: $(head -c 300 state.json)"
expect "…and their keys: the wallet account pays again" 200 "$($ZV pay --deployment open.json --key wal.key --wallet --payer $WID --payee 222 --amount 50 --nonce 2)"; cp body.json t.json
osettle "…settles" t.json
state; cp state.json before.json; stop
[ -s open.log.snap ] && ok "a snapshot exists (at $(head -1 open.log.snap | python3 -c 'import json,sys; print(json.load(sys.stdin)["seq"])') of $(($(wc -l < open.log) - 1)))" || bad "no snapshot of the open log"
ostart
grep -q "started from the snapshot" srv.err && same && ok "restart from the snapshot keeps the opened accounts" || bad "snapshot restart: $(cat srv.err)"
expect "…and their keys still sign" 200 "$($ZV pay --deployment open.json --key wal.key --wallet --payer $WID --payee 222 --amount 50 --nonce 3)"
stop
"$SRV" --deployment deployment.json --log cap0.log --listen "127.0.0.1:$PORT" >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
expect "a deployment without maxAccounts (cap 0) opens nothing" 422 "$($ZV open --key newbie.key --approver-key ap1.key --approver 1)"
grep -q "does not open" body.json && ok "…saying so" || bad "wrong reason: $(cat body.json)"
stop

echo "— velocity groups: a hold counts the payer's group, not everyone"
PK_gina=$($ZV keygen gina)
gdep() { cat > "$1" <<J
{ "salt": "$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')",
  "accounts": [ {"id": 111, "key": "$PK_olga", "balance": "1000000000"}, {"id": 222, "key": "$PK_oscar", "balance": "1000000000"},
                {"id": 333, "key": "$PK_gina", "balance": "1000"} ],
  "approvers": [ {"id": 1, "key": "$PK_ap1"}, {"id": 2, "key": "$PK_ap2"} ],
  "clock": {"id": 9000, "key": "$PK_clock"}, "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "groups": $2 }
J
}
gstart() { "$SRV" --deployment "$1" --log "$1.log" --listen "127.0.0.1:$PORT" >/dev/null 2>srv.err & SPID=$!
           for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && return 0; kill -0 $SPID 2>/dev/null || return 1; sleep 0.1; done; return 1; }
gid() { python3 -c "import json; print(json.load(open('body.json'))['id'])"; }
gdep g1.json '[[222]]'
gstart g1.json || bad "server with groups did not start: $(cat srv.err)"
expect "Olga (group 0) queues 900M" 200 "$($ZV pay --deployment g1.json --key olga.key --payer 111 --payee 222 --amount 900000000 --nonce 1)"
expect "Gina (group 0 too) pays Oscar 10" 200 "$($ZV pay --deployment g1.json --key gina.key --payer 333 --payee 222 --amount 10 --nonce 1)"
expect "…and waits: her group just queued 900M" 422 "$($ZV settle --id "$(gid)")"
expect "Oscar (group 1) pays Gina 10" 200 "$($ZV pay --deployment g1.json --key oscar.key --payer 222 --payee 333 --amount 10 --nonce 1)"
expect "…and it settles at once: group 0's flow doesn't slow group 1" 200 "$($ZV settle --id "$(gid)")"
expect "a transfer signed for the same deployment without groups is refused (groups are in the fingerprint)" 422 \
  "$(gdep g0.json '[]'; $ZV pay --deployment g0.json --key oscar.key --payer 222 --payee 333 --amount 10 --nonce 2)"
stop
gstart g0.json || bad "server without groups did not start: $(cat srv.err)"
expect "without groups (as before): Olga queues 900M" 200 "$($ZV pay --deployment g0.json --key olga.key --payer 111 --payee 222 --amount 900000000 --nonce 1)"
expect "Oscar pays Gina 10" 200 "$($ZV pay --deployment g0.json --key oscar.key --payer 222 --payee 333 --amount 10 --nonce 1)"
expect "…and waits: everyone is one group" 422 "$($ZV settle --id "$(gid)")"
stop
for bad_groups in '[[1]]' '[[222],[222]]' '[[]]'; do
  gdep gbad.json "$bad_groups"
  if gstart gbad.json; then bad "a deployment with groups $bad_groups started"; stop; else ok "groups $bad_groups are refused at startup: $(head -1 srv.err | sed 's/^.*invalid configuration: //; s/^[^:]*: [^:]*: //' | cut -c1-80)"; fi
done

echo "— post-quantum signatures: every key ML-DSA-65"
for k in qa qb q1 q2 qclock qadv; do eval "QK_$k='$($ZV keygen $k --ml-dsa)'"; done
$ZV keygen qnew --ml-dsa >/dev/null
grep -q '^mlDsa65:[0-9a-f]\{64\}$' qa.key && ok "keygen --ml-dsa: the key file says what kind it is" || bad "key file format"
cat > mldsa.json <<J
{ "salt": "$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')",
  "accounts": [ {"id": 111, "key": $QK_qa, "balance": "1000000000"}, {"id": 222, "key": $QK_qb, "balance": 0}, {"id": 333, "key": "$PK_olga", "balance": 5000} ],
  "approvers": [ {"id": 1, "key": $QK_q1}, {"id": 2, "key": $QK_q2} ],
  "clock": {"id": 9000, "key": $QK_qclock}, "advisor": {"id": 8000, "key": $QK_qadv}, "maxAdvice": 50,
  "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 5 }
J
qstart() { "$SRV" --deployment mldsa.json --log mldsa.log --listen "127.0.0.1:$PORT" --advisor-key qadv.key "$@" >/dev/null 2>srv.err & SPID=$!
           for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && return 0; sleep 0.1; done; cat srv.err; return 1; }
QZ() { local c=$1; shift; "$ZV" "$c" --deployment mldsa.json "$@"; }
qstart || bad "server with ML-DSA keys did not start"
QID=$($ZV account-id --key qnew.key)
QPAY=$(QZ pay --key qa.key --payer 111 --payee 222 --amount 700 --nonce 1)
expect "a transfer signed with ML-DSA is accepted (${#QPAY} bytes of JSON)" 200 "$QPAY"
expect "…and settles" 200 "$($ZV settle --id "$(gid)")"
expect "…but not twice" 422 "$QPAY"
QNEXT=$(QZ pay --key qa.key --payer 111 --payee 222 --amount 10 --nonce 2)
expect "an altered amount is refused" 422 "$(echo "$QNEXT" | sed 's/"amount":"10"/"amount":"11"/')"
expect "one altered character in the middle of the signature is refused" 422 "$(echo "$QNEXT" | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d["sig"]; d["sig"]=s[:3000]+("0" if s[3000]!="0" else "1")+s[3001:]; print(json.dumps(d))')"
expect "a signature one byte short is malformed" 400 "$(echo "$QNEXT" | python3 -c 'import json,sys; d=json.load(sys.stdin); d["sig"]=d["sig"][:-2]; print(json.dumps(d))')"
expect "another ML-DSA key can't sign for the account" 422 "$(QZ pay --key qb.key --payer 222 --payee 333 --amount 1 --nonce 2 | sed 's/"payer":"222"/"payer":"111"/')"
expect "an Ed25519 signature can't stand in for an ML-DSA key" 422 "$(QZ pay --key olga.key --payer 333 --payee 222 --amount 1 --nonce 1 | sed 's/"payer":"333"/"payer":"111"/')"
QZ pay --key olga.key --payer 111 --payee 222 --amount 1 --nonce 3 >/dev/null 2>&1 && bad "zv signed for an ML-DSA id with an Ed25519 key" || ok "zv refuses to sign for an id with the wrong kind of key"
expect "both kinds live side by side: Olga's Ed25519 account pays" 200 "$(QZ pay --key olga.key --payer 333 --payee 222 --amount 5 --nonce 1)"
expect "an account opens with an ML-DSA key, co-signed by an ML-DSA approver" 200 "$(QZ open --key qnew.key --approver-key q1.key --approver 1)"
expect "…is paid" 200 "$(QZ pay --key qa.key --payer 111 --payee $QID --amount 60 --nonce 4)"
QT=$(gid)
expect "the ML-DSA clock moves time" 200 "$(QZ tick --key qclock.key --time 500)"
expect "…and that payment settles" 200 "$($ZV settle --id "$QT")"
expect "…pays" 200 "$(QZ pay --key qnew.key --payer $QID --payee 222 --amount 5 --nonce 1)"
expect "…and cancels" 200 "$(QZ cancel --key qnew.key --id "$(gid)")"
F1=$(QZ approve-freeze --key q1.key --approver 1 --account 222 --epoch 0); F2=$(QZ approve-freeze --key q2.key --approver 2 --account 222 --epoch 0)
FMANY=$(python3 -c "import json,sys; a,b=map(json.loads,sys.argv[1:]); print(json.dumps({'t':'freeze','key':'222','approvals':[a]*15+[b]}))" "$F1" "$F2")
expect "a freeze with 16 ML-DSA approvals (${#FMANY} bytes) fits the request limit" 200 "$FMANY"
python3 -c 'print("{\"t\":\"settle\",\"id\":0,\"pad\":\"" + "x"*300000 + "\"}")' > huge.json
C=$(curl -sS -o body.json -w '%{http_code}' -H 'content-type: application/json' --data-binary @huge.json "$URL/v1/events"); [ "$C" = 413 ] && ok "…and 300 KB still doesn't" || bad "oversized body with ML-DSA approvers: $C"
state; cp state.json before.json; stop
qstart --full-replay
same && ok "restart re-checks every ML-DSA signature and lands on the same state" || bad "state differs after replay"
stop
cp mldsa.log mldsa-edit.log; python3 - <<'P'
import re
l = open('mldsa-edit.log').read().split('\n')
i = next(i for i, x in enumerate(l) if '"submit"' in x)
s = re.search(r'"sig":"([0-9a-f]+)"', l[i]).group(1)
l[i] = l[i].replace(s, s[:-1] + ('0' if s[-1] != '0' else '1'))
open('mldsa-edit.log', 'w').write('\n'.join(l))
P
"$SRV" --deployment mldsa.json --log mldsa-edit.log --listen "127.0.0.1:$PORT" --full-replay >/dev/null 2>edit.err & P2=$!; sleep 0.7
if kill -0 $P2 2>/dev/null; then kill $P2; wait $P2 2>/dev/null; bad "a log with an edited ML-DSA signature started"; elif grep -q "altered" edit.err; then ok "a log with one edited ML-DSA signature is refused: $(tail -1 edit.err | cut -c1-90)"; else bad "edited log refused for another reason: $(tail -1 edit.err)"; fi
"$SRV" --deployment mldsa.json --log x.log --listen "127.0.0.1:$PORT" --advisor-key advisor.key >/dev/null 2>adv.err & P2=$!; sleep 0.5
if kill -0 $P2 2>/dev/null; then kill $P2; wait $P2 2>/dev/null; bad "the wrong advisor key started"; else ok "an Ed25519 key isn't this deployment's ML-DSA advisor key"; fi

echo "— pqSignaturesOnly: ML-DSA keys or nothing"
only() { python3 - "$1" "$2" <<'P'
import json, sys
d = json.load(open('mldsa.json')); d['pqSignaturesOnly'] = True
if sys.argv[2] != 'olga': d['accounts'] = d['accounts'][:2]
json.dump(d, open(sys.argv[1], 'w'))
P
}
only only-bad.json olga; only only.json none
if "$SRV" --deployment only-bad.json --log only-bad.log --listen "127.0.0.1:$PORT" >/dev/null 2>srv.err; then bad "started with an Ed25519 account"; else
  grep -q "pqSignaturesOnly is on, but the account 333" srv.err && ok "an Ed25519 key in the deployment stops the server: $(tail -1 srv.err | cut -c1-110)" || bad "wrong reason: $(cat srv.err)"; fi
"$SRV" --deployment only.json --log only.log --listen "127.0.0.1:$PORT" --advisor-key qadv.key >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
QO() { local c=$1; shift; "$ZV" "$c" --deployment only.json "$@"; }
expect "an ML-DSA payment is accepted" 200 "$(QO pay --key qa.key --payer 111 --payee 222 --amount 9 --nonce 1)"
expect "an account can't open with an Ed25519 key, though an approver co-signed" 422 "$(QO open --key third.key --approver-key q1.key --approver 1)"
grep -q "only post-quantum" body.json && ok "…saying why" || bad "wrong reason: $(cat body.json)"
expect "nor with a wallet" 422 "$(QO open --key wal.key --wallet --approver-key q1.key --approver 1)"
expect "nor with an ML-DSA key co-signed by an Ed25519 one" 422 "$(python3 -c "import json,sys; a,b=map(json.loads,sys.argv[1:]); a['approval']=b['sig']; print(json.dumps(a))" "$(QO open --key qnew.key --approver-key q1.key --approver 1)" "$(QO open --key third.key --approver-key q1.key --approver 1)")"
expect "an ML-DSA key opens one" 200 "$(QO open --key qnew.key --approver-key q1.key --approver 1)"
O1=$(QO approve-freeze --key q1.key --approver 1 --account 222 --epoch 0); O2=$(QO approve-freeze --key q2.key --approver 2 --account 222 --epoch 0)
OED=$(python3 -c "import json,sys; f,p=map(json.loads,sys.argv[1:]); f['sig']=p['sig']; print(json.dumps(f))" "$O2" "$(QO open --key third.key --approver-key q1.key --approver 1)")
expect "two good approvals with an Ed25519 signature beside them: refused whole" 422 "$($ZV freeze --account 222 --approval "$O1" --approval "$O2" --approval "$OED")"
expect "…the two alone freeze" 200 "$($ZV freeze --account 222 --approval "$O1" --approval "$O2")"
expect "a payment signed for the same deployment without the setting is refused (it's in the fingerprint)" 422 "$(QZ pay --key qa.key --payer 111 --payee 222 --amount 9 --nonce 2)"
state; cp state.json before.json; stop
"$SRV" --deployment only.json --log only.log --listen "127.0.0.1:$PORT" --advisor-key qadv.key --full-replay >/dev/null 2>srv.err & SPID=$!
for _ in $(seq 50); do curl -s "$URL/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && break; sleep 0.1; done
same && ok "restart lands on the same state" || bad "state differs after replay"
stop

echo "— standby replica: copies the leader's log over post-quantum HTTPS, re-checking everything"
LP=$((PORT+20)); SP=$((PORT+21)); S3=$((PORT+22)); FKP=$((PORT+23)); CLP=$((PORT+24))
LURL="https://localhost:$LP"; SURL="http://127.0.0.1:$SP"
openssl rand -hex 32 > rtok; openssl rand -hex 32 > atok; openssl rand -hex 32 > wrongtok
up() { for _ in $(seq 100); do curl -s --cacert ca.crt "$1/health" 2>/dev/null | grep -qv '"snapshotCheck":"checking"' && return 0; sleep 0.1; done; return 1; }
hf() { curl -sS --cacert ca.crt "$1/health" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('$2'))"; }
caught() { for _ in $(seq ${3:-100}); do [ "$(hf "$1" seq)" = "$(hf "$2" seq)" ] && return 0; sleep 0.1; done; return 1; }
on() { local u=$URL; URL=$1; shift; "$@"; URL=$u; }   # run a helper against another server
lpost() { on "$LURL" post "$1"; }
export CURL_CA_BUNDLE="$W/ca.crt"
# The leader: HTTPS (post-quantum key exchange offered first), rotating every 6 events, serving its log.
"$SRV" --deployment deployment.json --log lead.log --listen "127.0.0.1:$LP" --tls-cert hook.crt --tls-key hook.key \
  --replication-token rtok --rotate-every 6 --snapshot-every 0 >/dev/null 2>lead.err & LPID=$!
up "$LURL" || bad "leader did not start: $(cat lead.err)"
RN=3000; rpay() { RN=$((RN+1)); lpost "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce $RN)" >/dev/null
  lpost "$($ZV settle --id "$(python3 -c "import json; print(json.load(open('body.json'))['id'])")")" >/dev/null; }
for _ in 1 2 3 4 5; do rpay; done
[ "$(ls lead.log.seg.* 2>/dev/null | wc -l)" = 1 ] && ok "the leader has 10 events, the first 6 in a sealed segment" || bad "leader segments: $(ls lead.log*)"
C=$(curl -sS -o lg.txt -w '%{http_code}' "$LURL/v1/log"); [ "$C" = 401 ] && ok "GET /v1/log without the replication token: 401" || bad "log without token: $C"
C=$(curl -sS -o lg.txt -w '%{http_code}' -H "authorization: Bearer $(cat wrongtok)" "$LURL/v1/log"); [ "$C" = 401 ] && ok "…with a wrong token: 401" || bad "log with wrong token: $C"
C=$(curl -sS -o lg.txt -D lg.h -w '%{http_code}' -H "authorization: Bearer $(cat rtok)" "$LURL/v1/log?after=3&limit=2")
[ "$C" = 200 ] && [ "$(python3 -c "import json; print([json.loads(l)['seq'] for l in open('lg.txt')])")" = "[4, 5]" ] && grep -qi '^zv-durable: 10' lg.h \
  && ok "…with it: the lines after event 3, verbatim, and the durable position (10)" || bad "log read: $C $(head -c 200 lg.txt)"
"$SRV" --deployment deployment.json --log nolog.log --listen "127.0.0.1:$PORT" >/dev/null 2>/dev/null & SPID=$!; up "$URL"
C=$(curl -sS -o lg.txt -w '%{http_code}' -H "authorization: Bearer $(cat rtok)" "$URL/v1/log"); stop
[ "$C" = 404 ] && ok "a server without --replication-token doesn't serve its log at all" || bad "log served without the flag: $C"
# The standby: its own empty log; copies over post-quantum-only TLS, checked against our private CA.
sstart() { "$SRV" --deployment deployment.json --log "$1" --listen "127.0.0.1:$2" --follow "$3" --follow-token "${4:-rtok}" --follow-ca ca.crt \
  --pq-only --admin-token atok --replication-token rtok --snapshot-every 4 ${5:+--checkpoint "$5"} >/dev/null 2>"$1.err" & }
sstart sb.log $SP "$LURL"; SBPID=$!
up "$SURL" || bad "standby did not start: $(cat sb.log.err)"
caught "$SURL" "$LURL" && ok "the standby caught up from nothing: 10 events, from the leader's sealed segment and its live log, over X25519MLKEM768 only" \
  || bad "standby at $(hf "$SURL" seq), leader at $(hf "$LURL" seq): $(cat sb.log.err)"
on "$LURL" state; cp state.json before.json; on "$SURL" same && ok "…and its state is identical to the leader's, field for field" || bad "standby state differs"
[ "$(hf "$SURL" checkpoint)" = "$(hf "$LURL" checkpoint)" ] && ok "…with the same hash chain (checkpoint $(hf "$SURL" checkpoint | cut -c1-20)…)" || bad "checkpoints differ"
[ "$(hf "$SURL" role)" = standby ] && [ "$(hf "$SURL" following)" = True ] && [ "$(hf "$SURL" lag)" = 0 ] && ok "/health on the standby: role standby, following, lag 0" || bad "standby health: $(curl -sS $SURL/health)"
[ "$(hf "$LURL" role)" = leader ] && ok "/health on the leader: role leader" || bad "leader health"
# The admin console: on with --admin-token only; its page may run only its own script, talk only
# to this server, and not be framed; its status needs the token.
adm() { curl -sS -o adm.json -D adm.h -w '%{http_code}' "$@"; }
af() { python3 -c "import json; d=json.load(open('adm.json')); print(repr(($1)))"; }
C=$(adm "$LURL/admin"); C2=$(adm "$LURL/v1/admin/status"); [ "$C" = 404 ] && [ "$C2" = 404 ] && ok "admin console off without --admin-token (404)" || bad "console on the leader: $C $C2"
C=$(adm "$SURL/admin"); [ "$C" = 200 ] && grep -qi "^content-security-policy:.*script-src 'self'.*connect-src 'self'.*frame-ancestors 'none'" adm.h && grep -qi '^x-frame-options: DENY' adm.h \
  && ok "GET /admin: the console page, with a CSP that allows only its own script and this server, and no framing" || bad "console page: $C $(cat adm.h)"
C=$(adm "$SURL/admin/app.js"); [ "$C" = 200 ] && grep -qi '^content-type: text/javascript' adm.h && ok "…its script" || bad "console script: $C"
C=$(adm "$SURL/v1/admin/status"); C2=$(adm -H "authorization: Bearer $(cat wrongtok)" "$SURL/v1/admin/status")
[ "$C" = 401 ] && [ "$C2" = 401 ] && ok "GET /v1/admin/status without the token, or with a wrong one: 401" || bad "status auth: $C $C2"
C=$(adm -H "authorization: Bearer $(cat atok)" "$SURL/v1/admin/status")
[ "$C" = 200 ] && [ "$(af "d['role'], d['standby']['lag'], d['standby']['following'], d['checkpoint']")" = "('standby', 0, True, '$(hf "$LURL" checkpoint)')" ] \
  && [ "$(af "d['recent'][0]['seq'] == d['seq'] and len(d['recent']) == min(20, d['seq'])")" = True ] && [ "$(af "d['settings']['pqOnly']")" = True ] \
  && ok "…with it: role, lag 0, the leader's checkpoint, the newest events, settings" || bad "status: $C $(head -c 300 adm.json)"
C=$(on "$SURL" post "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce 3999)")
[ "$C" = 503 ] && grep -q "send events to the leader" body.json && grep -q "localhost:$LP" body.json && ok "the standby refuses writes (503) and names the leader" || bad "standby write: $C $(cat body.json)"
T0=$(date +%s%N); rpay; rpay
caught "$SURL" "$LURL" 50 && ok "new events reach the standby while it waits (long poll): $(( ($(date +%s%N) - T0) / 1000000 )) ms for 4 events, each fsync'd there" || bad "standby didn't follow live: $(hf "$SURL" seq) vs $(hf "$LURL" seq)"
[ -s sb.log.snap ] && ok "the standby keeps its own snapshots (at $(head -1 sb.log.snap | python3 -c 'import json,sys; print(json.load(sys.stdin)["seq"])'))" || bad "no standby snapshot"
cp lead.log cpy.log; cp lead.log.base.snap cpy.log.base.snap   # no segments: they could be archived
LSCP=$(hf "$LURL" stateCheckpoint)   # the leader's state at its newest snapshot, as an operator would keep it
sstart cpy.log $S3 "$LURL" rtok "$LSCP"; WPID=$!; up "http://127.0.0.1:$S3"
caught "http://127.0.0.1:$S3" "$LURL" && grep -q "started from the snapshot at 12" cpy.log.err \
  && ok "a standby started from a copy of the leader's LOG.base.snap and LOG (segments not needed) catches up" || bad "copy start: $(cat cpy.log.err)"
kill $WPID; wait $WPID 2>/dev/null
# A standby with the wrong token, and one whose leader can't do post-quantum key exchange.
sstart w.log $S3 "$LURL" wrongtok; WPID=$!; up "http://127.0.0.1:$S3"; sleep 1
[ "$(hf "http://127.0.0.1:$S3" following)" = False ] && hf "http://127.0.0.1:$S3" error | grep -q "refused its log" && ok "a standby with the wrong token copies nothing and says why" || bad "wrong-token standby: $(curl -sS http://127.0.0.1:$S3/health)"
kill $WPID; wait $WPID 2>/dev/null
(cd old && OPENSSL_CONF=../classical.cnf exec python3 hook.py $CLP) & CLPID=$!; sleep 0.5
sstart c.log $S3 "https://localhost:$CLP"; WPID=$!; up "http://127.0.0.1:$S3"; sleep 1
[ "$(hf "http://127.0.0.1:$S3" seq)" = 0 ] && hf "http://127.0.0.1:$S3" error | grep -q "unreachable" && ok "a leader without post-quantum key exchange is never followed (--pq-only): $(hf "http://127.0.0.1:$S3" error | cut -c1-70)" || bad "classical leader: $(curl -sS http://127.0.0.1:$S3/health)"
kill $WPID $CLPID; wait $WPID $CLPID 2>/dev/null
# A leader that serves an edited event: the standby applies what verifies, stops, and says so.
curl -sS "$LURL/health" > fp.json
python3 - "$FKP" <<'P' & FKPID=$!
import http.server, json, sys
lines = [l for f in sorted(__import__('glob').glob('lead.log.seg.*')) + ['lead.log'] for l in open(f).read().splitlines()[1:]]
lines[4] = lines[4].replace('"amount":"10"', '"amount":"9999"')
fp = json.load(open('fp.json'))['fingerprint']
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith('/health'):
            b = json.dumps({"fingerprint": fp}).encode(); h = []
        else:
            after = int(self.path.split('after=')[1].split('&')[0])
            b = ''.join(l + '\n' for l in lines[after:after + 1000]).encode(); h = [('zv-durable', str(len(lines)))]
        self.send_response(200)
        for k, v in h: self.send_header(k, v)
        self.send_header('content-length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
P
sleep 0.5
sstart f.log $S3 "http://127.0.0.1:$FKP"; WPID=$!; up "http://127.0.0.1:$S3"; sleep 1.5
[ "$(hf "http://127.0.0.1:$S3" seq)" = 4 ] && [ "$(hf "http://127.0.0.1:$S3" ok)" = False ] && hf "http://127.0.0.1:$S3" error | grep -q "hash doesn't match" \
  && ok "a leader serving an edited event: the standby keeps the 4 events that verify, stops, and /health says ok:false ($(hf "http://127.0.0.1:$S3" error | cut -c1-60)…)" || bad "tampered feed: $(curl -sS http://127.0.0.1:$S3/health)"
C=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$S3/v1/state"); [ "$C" = 200 ] && ok "…while still serving reads of what it verified" || bad "stopped standby reads: $C"
C=$(adm -H "authorization: Bearer $(cat atok)" "http://127.0.0.1:$S3/v1/admin/status")
[ "$(af "d['ok'], d['standby']['stopped'], 'hash' in d['standby']['error']")" = "(False, True, True)" ] && ok "…and the admin console shows it stopped, with the reason" || bad "stopped standby status: $C $(head -c 300 adm.json)"
kill $WPID $FKPID; wait $WPID $FKPID 2>/dev/null
# Failover: the leader dies; promotion needs the admin token (or SIGUSR1 on the machine).
C=$(curl -sS -o pr.json -w '%{http_code}' -X POST "$SURL/v1/promote"); [ "$C" = 401 ] && ok "promotion without the admin token: 401" || bad "promote without token: $C"
C=$(curl -sS -o pr.json -w '%{http_code}' -X POST -H "authorization: Bearer $(cat atok)" "$LURL/v1/promote"); [ "$C" = 404 ] && ok "a server started without --admin-token can't be promoted over HTTP" || bad "leader promote: $C"
on "$LURL" state; cp state.json before.json
kill $LPID; wait $LPID 2>/dev/null; sleep 1
[ "$(hf "$SURL" following)" = False ] && [ "$(hf "$SURL" ok)" = True ] && ok "leader gone: the standby reports it unreachable, still healthy, still serving reads" || bad "standby after leader loss: $(curl -sS $SURL/health)"
C=$(curl -sS -o pr.json -w '%{http_code}' -X POST -H "authorization: Bearer $(cat atok)" "$SURL/v1/promote")
[ "$C" = 200 ] && [ "$(hf "$SURL" role)" = leader ] && ok "POST /v1/promote with the admin token: the standby is the leader ($(python3 -c "import json; print(json.load(open('pr.json'))['checkpoint'][:24])")…)" || bad "promote: $C $(cat pr.json)"
on "$SURL" same && ok "…holding exactly what the old leader had acknowledged" || bad "promoted state differs"
C=$(on "$SURL" post "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce 3998)"); [ "$C" = 200 ] && ok "…and it takes events" || bad "promoted write: $C $(cat body.json)"
C=$(curl -sS -o pr.json -w '%{http_code}' -X POST -H "authorization: Bearer $(cat atok)" "$SURL/v1/promote"); [ "$C" = 409 ] && ok "promoting it again: 409, already the leader" || bad "double promote: $C"
C=$(adm -H "authorization: Bearer $(cat atok)" "$SURL/v1/admin/status"); [ "$(af "d['role'], 'standby' in d")" = "('leader', False)" ] && ok "…and its console says leader" || bad "promoted status: $(head -c 300 adm.json)"
# The old leader comes back with history the new one doesn't have (it took an event alone): as a
# standby of the new leader it refuses to copy anything, instead of silently forking.
"$SRV" --deployment deployment.json --log lead.log --listen "127.0.0.1:$LP" --tls-cert hook.crt --tls-key hook.key --snapshot-every 0 >/dev/null 2>/dev/null & LPID=$!
up "$LURL"; lpost "$($ZV pay --key mallory.key --payer 666 --payee 777 --amount 10 --nonce 3997)" >/dev/null; kill $LPID; wait $LPID 2>/dev/null
sstart lead.log $S3 "$SURL"; WPID=$!; up "http://127.0.0.1:$S3"; sleep 1.5
[ "$(hf "http://127.0.0.1:$S3" ok)" = False ] && hf "http://127.0.0.1:$S3" error | grep -q "diverged" && ok "the old leader, now behind a promotion it missed, refuses to follow: $(hf "http://127.0.0.1:$S3" error | cut -c1-60)…" || bad "split brain undetected: $(curl -sS http://127.0.0.1:$S3/health)"
kill $WPID; wait $WPID 2>/dev/null
# A fresh standby of the new leader (it serves its log too), promoted with SIGUSR1.
sstart s3.log $S3 "$SURL"; WPID=$!; up "http://127.0.0.1:$S3"
caught "http://127.0.0.1:$S3" "$SURL" && ok "a new standby of the promoted leader catches up ($(hf "$SURL" seq) events)" || bad "re-follow: $(curl -sS http://127.0.0.1:$S3/health)"
kill -USR1 $WPID; sleep 0.5
[ "$(hf "http://127.0.0.1:$S3" role)" = leader ] && grep -q PROMOTED s3.log.err && ok "SIGUSR1 promotes too (for someone with a shell on the machine)" || bad "SIGUSR1: $(curl -sS http://127.0.0.1:$S3/health)"
kill -USR1 $WPID; sleep 0.5
kill -0 $WPID 2>/dev/null && grep -q "already the leader" s3.log.err && ok "SIGUSR1 to a leader is refused, and the leader keeps running" || bad "SIGUSR1 to a leader: $(tail -2 s3.log.err)"
kill $WPID $SBPID; wait $WPID $SBPID 2>/dev/null
"$SRV" --deployment deployment.json --log sb.log --listen "127.0.0.1:$SP" --full-replay >/dev/null 2>sb2.err & SBPID=$!; up "$SURL"
on "$SURL" state; [ "$(field "d['seq']")" = 15 ] && ok "the promoted standby's own log replays from genesis (--full-replay): every signature checks, 15 events" || bad "promoted log replay: $(cat sb2.err)"
kill $SBPID; wait $SBPID 2>/dev/null
unset CURL_CA_BUNDLE

echo
echo "E2E: $PASS passed, $FAIL failed  (workdir $W)"
[ $FAIL -eq 0 ]
