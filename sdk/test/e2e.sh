#!/usr/bin/env bash
# The SDK in headless Chrome, on its own origin, against a live ledger server on another origin.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
(cd "$ROOT/service" && cargo build --release -q)
"$ROOT/sdk/build.sh"
B="$ROOT/service/target/release"
W=$(mktemp -d); cd "$W"
LEDGER=${LEDGER:-18181}; NOCORS=${NOCORS:-18182}; WEB=${WEB:-18183}; ADV=${ADV:-18184}; PQ=${PQ:-18185}; BTC=${BTC:-18186}; MLDSA=${MLDSA:-18187}
# A TLS certificate for the post-quantum ledger. Chrome trusts exactly this key (by SPKI hash), nothing else.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout pq.key.pem -out pq.crt -days 2 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
export ZV_SPKI=$(openssl x509 -in pq.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
for k in alice bob mallory carol ap1 ap2 ap3 clock advisor newbie; do eval "PK_$k=$($B/zv keygen $k)"; done
ETHDIR="$ROOT/sdk/test/eth"
[ -d "$ETHDIR/node_modules/ethers" ] || (cd "$ETHDIR" && npm install --no-audit --no-fund --silent)
DANA_PK=0x$(printf 'd%.0s' $(seq 64)); AP4_PK=0x$(printf 'a4%.0s' $(seq 32))
DANA_ADDR=$(cd "$ETHDIR" && node --input-type=module -e "import {Wallet} from 'ethers'; console.log(new Wallet('$DANA_PK').address)")
AP4_ADDR=$(cd "$ETHDIR" && node --input-type=module -e "import {Wallet} from 'ethers'; console.log(new Wallet('$AP4_PK').address)")
# A wallet that is in no deployment: it opens its own account in the browser test.
NEW_PK=$(cd "$ETHDIR" && node --input-type=module -e "import {Wallet} from 'ethers'; console.log(Wallet.createRandom().privateKey)")
# Bitcoin wallets built on bip322-js (not our code), behind a local port the page can ask to sign.
BTCDIR="$ROOT/sdk/test/btc"
[ -d "$BTCDIR/node_modules/bip322-js" ] || (cd "$BTCDIR" && npm ci --no-audit --no-fund --silent)
BTC_ERIN=$(printf 'e1%.0s' $(seq 32)); BTC_FRED=$(openssl rand -hex 32); BTC_GINA=$(openssl rand -hex 32)
node "$BTCDIR/serve.mjs" "$BTC" "http://localhost:$WEB" & P6=$!
trap 'kill $P6 2>/dev/null' EXIT
ERIN_ADDR=$(cd "$BTCDIR" && node --input-type=module -e "import { wallet } from './wallet.mjs'; console.log(wallet('$BTC_ERIN', 'p2wpkh').address)")
# A passkey for account 444: its private key goes only into Chrome's virtual authenticator.
node --input-type=module -e "
import { generateKeyPairSync, randomBytes } from 'node:crypto'; import { writeFileSync } from 'node:fs';
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const j = publicKey.export({ format: 'jwk' });
const hex = (b) => Buffer.from(b, 'base64url').toString('hex');
const id = randomBytes(16);
writeFileSync('passkeys.json', JSON.stringify([{ credentialId: id.toString('base64'), isResidentCredential: true, rpId: 'localhost',
  privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'), signCount: 0, userHandle: randomBytes(8).toString('base64') }]));
writeFileSync('passkey-public.json', JSON.stringify({ publicKey: '04' + hex(j.x) + hex(j.y), credentialId: id.toString('base64url') }));"
PASSKEY_PUB=$(python3 -c "import json; print(json.load(open('passkey-public.json'))['publicKey'])")
PASSKEY_CRED=$(python3 -c "import json; print(json.load(open('passkey-public.json'))['credentialId'])")
cat > deployment.json <<J
{ "salt": "424242",
  "accounts": [ {"id": 111, "key": "$PK_alice", "balance": "1000000000"}, {"id": 222, "key": "$PK_bob", "balance": 0},
                {"id": 666, "key": "$PK_mallory", "balance": "1000000000"}, {"id": 777, "key": "$PK_carol", "balance": 0},
                {"id": 333, "ethAddress": "$DANA_ADDR", "balance": "5000000"},
                {"id": 444, "passkey": {"publicKey": "$PASSKEY_PUB", "rpId": "localhost", "origins": ["http://localhost:$WEB"]}, "balance": "5000000"},
                {"id": 555, "bitcoinAddress": "$ERIN_ADDR", "balance": "5000000"} ],
  "approvers": [ {"id": 1, "key": "$PK_ap1"}, {"id": 2, "key": "$PK_ap2"}, {"id": 3, "key": "$PK_ap3"}, {"id": 4, "ethAddress": "$AP4_ADDR"} ],
  "clock": {"id": 9000, "key": "$PK_clock"}, "advisor": {"id": 8000, "key": "$PK_advisor"}, "maxAdvice": 50, "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 12 }
J
mkdir web && cp deployment.json web/ && cp "$ROOT/sdk/dist/zeptoverse.js" "$ROOT/sdk/test/test.html" "$ETHDIR/node_modules/ethers/dist/ethers.min.js" web/
python3 - "$B" "$LEDGER" "$NOCORS" "$DANA_PK" "$DANA_ADDR" "$AP4_PK" "$PASSKEY_CRED" "$ADV" "$NEW_PK" "$PQ" "$BTC" "$BTC_ERIN" "$BTC_FRED" "$BTC_GINA" <<'P' > web/fixtures.json
import json, subprocess, sys
b, ledger, nocors, dana, dana_addr, ap4, passkey_cred, adv, new_pk, pq, btc, erin, fred, gina = sys.argv[1:]
seeds = {k: open(f"{k}.key").read().strip() for k in ["alice","bob","mallory","carol","ap1","ap2","ap3","clock","advisor","newbie"]}
newbie_id = subprocess.check_output([f"{b}/zv", "account-id", "--key", "newbie.key"]).decode().strip()
fp = subprocess.check_output([f"{b}/zv", "fingerprint"]).decode().strip()
cli = json.loads(subprocess.check_output([f"{b}/zv", "pay", "--key", "alice.key", "--payer", "111", "--payee", "222", "--amount", "12345", "--nonce", "7"]))
print(json.dumps({"seeds": seeds, "fingerprint": fp, "cliEvent": cli, "newbieId": newbie_id,
                  "ledger": f"http://127.0.0.1:{ledger}", "noCorsLedger": f"http://127.0.0.1:{nocors}", "advisorLedger": f"http://127.0.0.1:{adv}", "pqLedger": f"https://localhost:{pq}",
                  "eth": {"dana": dana, "danaAddress": dana_addr, "ap4": ap4, "newWallet": new_pk},
                  "btc": {"wallet": f"http://127.0.0.1:{btc}", "erin": erin, "fred": fred, "gina": gina},
                  "passkey": {"credentialId": passkey_cred, "rpId": "localhost"}}))
P
# A ledger that takes only ML-DSA signatures (pqSignaturesOnly), with ML-DSA keys in every role.
for k in alice bob ap1 ap2 clock; do $B/zv keygen "q$k" --ml-dsa > "q$k.pub"; done
python3 - "$B" "$MLDSA" <<'P'
import json, subprocess, sys
b, port = sys.argv[1:]
zv = lambda *a: subprocess.check_output([f"{b}/zv", *a]).decode().strip()
seeds = {k: open(f"q{k}.key").read().strip().removeprefix("mlDsa65:") for k in ["alice", "bob", "ap1", "ap2", "clock"]}
key = lambda k: {"key": json.load(open(f"q{k}.pub"))}  # keygen prints {"mlDsa65": …}
dep = {"salt": "65", "accounts": [{"id": 111, **key("alice"), "balance": "1000000"}, {"id": 222, **key("bob"), "balance": 0}],
       "approvers": [{"id": 1, **key("ap1")}, {"id": 2, **key("ap2")}], "clock": {"id": 9000, **key("clock")},
       "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 5, "pqSignaturesOnly": True}
json.dump(dep, open("web/pq-deployment.json", "w"))
D = ["--deployment", "web/pq-deployment.json"]
fx = {"seeds": seeds, "edSeed": open("newbie.key").read().strip(), "fingerprint": zv("fingerprint", *D), "ledger": f"http://127.0.0.1:{port}",
      "cliEvent": json.loads(zv("pay", *D, "--key", "qalice.key", "--payer", "111", "--payee", "222", "--amount", "12345", "--nonce", "7")),
      "edOpen": json.loads(zv("open", *D, "--key", "newbie.key", "--approver-key", "qap1.key", "--approver", "1"))}
json.dump(fx, open("web/pq-fixtures.json", "w"))
P
cp "$ROOT/sdk/test/pq.html" web/
"$B/zeptoverse" --deployment deployment.json --log a.log --listen 127.0.0.1:$LEDGER --cors-origin http://localhost:$WEB 2>srv.err & P1=$!
"$B/zeptoverse" --deployment deployment.json --log b.log --listen 127.0.0.1:$NOCORS 2>/dev/null & P2=$!
"$B/zeptoverse" --deployment deployment.json --log c.log --listen 127.0.0.1:$ADV --cors-origin http://localhost:$WEB --advisor-key advisor.key 2>/dev/null & P4=$!
"$B/zeptoverse" --deployment deployment.json --log d.log --listen 127.0.0.1:$PQ --cors-origin http://localhost:$WEB \
  --tls-cert pq.crt --tls-key pq.key.pem --pq-only 2>pq.err & P5=$!
"$B/zeptoverse" --deployment web/pq-deployment.json --log e.log --listen 127.0.0.1:$MLDSA --cors-origin http://localhost:$WEB 2>mldsa.err & P7=$!
python3 -m http.server $WEB --bind 127.0.0.1 --directory web >/dev/null 2>&1 & P3=$!
trap 'kill $P1 $P2 $P3 $P4 $P5 $P6 $P7 2>/dev/null' EXIT
sleep 1
ZV_KX_URL="https://localhost:$PQ/" ZV_PASSKEYS="$W/passkeys.json" node "$ROOT/sdk/test/run-page.mjs" "http://localhost:$WEB/test.html"
ZV_PASSKEYS=none node "$ROOT/sdk/test/run-page.mjs" "http://localhost:$WEB/pq.html"

# The offline verify page (sdk/dist/verify.html), opened from disk, on the logs the ledgers above
# just wrote: genuine ones must verify to the ledger's own checkpoint; altered, cut or mismatched
# ones must not.
CP_A=$(curl -sf http://127.0.0.1:$LEDGER/health | python3 -c "import json,sys; print(json.load(sys.stdin)['checkpoint'])")
CP_C=$(curl -sf http://127.0.0.1:$ADV/health | python3 -c "import json,sys; print(json.load(sys.stdin)['checkpoint'])")
mkdir verify && cp a.log c.log deployment.json verify/
python3 - "$CP_A" "$CP_C" "$(cat web/fixtures.json)" <<'P'
import json, sys
cp_a, cp_c, fx = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
d = 'verify/'
lines = open(d + 'a.log').read().split('\n')[:-1]
head, ev = lines[0], lines[1:]
n = len(ev); assert n >= 12, n
h = json.loads(head)
def seg(name, a, b, prev):  # events a..b (1-based) as a file that continues after event a-1
    hd = dict(h) if a == 1 else dict(h, from_seq=a - 1, from_head=prev)
    open(d + name, 'w').write(json.dumps(hd, separators=(',', ':')) + '\n' + '\n'.join(ev[a - 1:b]) + '\n')
hash_of = lambda i: json.loads(ev[i - 1])['hash']
k, m = n // 3, 2 * n // 3
seg('a.log.seg.1', 1, k, None); seg('a.log.seg.2', k + 1, m, hash_of(k)); seg('a.log.active', m + 1, n, hash_of(m))
x = next(i for i, l in enumerate(ev) if '"amount":"' in l)  # the first transfer: change its amount
t = ev[x].replace('"amount":"', '"amount":"9', 1)
open(d + 'tampered.log', 'w').write('\n'.join([head] + ev[:x] + [t] + ev[x + 1:]) + '\n')
open(d + 'gap.log', 'w').write('\n'.join([head] + ev[:6] + ev[7:]) + '\n')
open(d + 'torn.log', 'w').write('\n'.join(lines) + '\n' + ev[-1][:40])
dep = json.load(open(d + 'deployment.json')); dep['salt'] = '424243'
json.dump(dep, open(d + 'other-deployment.json', 'w'))
three = f"3:{hash_of(3)}"
ok, bad = 'out ok|', 'out bad|'
ev_cli = json.dumps(fx['cliEvent'])
altered = dict(fx['cliEvent'], amount='99999')
cases = [
  dict(name='shows the deployment and its fingerprint', deployment='deployment.json', want=ok, says=fx['fingerprint']),
  dict(name='a real ledger log verifies to the ledger\'s own checkpoint', files=['a.log'], want=ok + '✓ This log is genuine', says=cp_a),
  dict(name='the advisor ledger\'s log (with holds) verifies too', files=['c.log'], want=ok + '✓', says=cp_c),
  dict(name='a rotated log: sealed segments + active log, in any order', files=['a.log.active', 'a.log.seg.2', 'a.log.seg.1'], want=ok + '✓', says=cp_a),
  dict(name='a missing segment is named', files=['a.log.seg.1', 'a.log.active'], want=bad, says='a segment is missing'),
  dict(name='a rotated log alone asks for its earlier segments', files=['a.log.active'], want=bad, says='add the sealed segments'),
  dict(name='one altered byte is caught (and where)', files=['tampered.log'], want=bad, says=f'line {x + 2}'),
  dict(name='a deleted event is caught', files=['gap.log'], want=bad, says='expected event 7'),
  dict(name='a checkpoint you kept is found', files=['a.log'], checkpoints=[three], want=ok, says='1 of 1 found'),
  dict(name='a checkpoint that differs means the log was rewritten', files=['a.log'], checkpoints=['3:' + 'ab' * 32], want=bad, says='rewritten'),
  dict(name='a checkpoint past the end means the log was cut short', files=['a.log'], checkpoints=[f"{n + 5}:" + 'cd' * 32], want=bad, says='cut short'),
  dict(name='a torn last line (crash) is dropped, as the server does', files=['torn.log'], want=ok + '✓', says='partial last line'),
  dict(name='a log of another deployment is refused', deployment='other-deployment.json', files=['a.log'], want=bad, says='belongs to deployment'),
  dict(name='one event: a genuine signature', event=ev_cli, want=ok + '✓ The signatures are genuine', says='111'),
  dict(name='one event: an altered amount fails', event=json.dumps(altered), want=bad + '✗'),
  dict(name='one log line: hash and signature checked', event=ev[0], want=ok, says='its hash matches'),
  dict(name='one log line with an altered byte is refused', event=t, want=bad, says="hash doesn't match"),
]
json.dump(cases, open(d + 'verify-cases.json', 'w'))
P
node "$ROOT/sdk/test/verify-page.mjs" "$W/verify"
