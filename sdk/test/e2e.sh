#!/usr/bin/env bash
# The SDK in headless Chrome, on its own origin, against a live ledger server on another origin.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
(cd "$ROOT/service" && cargo build --release -q)
(cd "$ROOT/sdk/wasm" && cargo build --release -q --target wasm32-unknown-unknown)
node "$ROOT/sdk/build.mjs"
B="$ROOT/service/target/release"
W=$(mktemp -d); cd "$W"
LEDGER=${LEDGER:-18181}; NOCORS=${NOCORS:-18182}; WEB=${WEB:-18183}; ADV=${ADV:-18184}; PQ=${PQ:-18185}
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
                {"id": 444, "passkey": {"publicKey": "$PASSKEY_PUB", "rpId": "localhost", "origins": ["http://localhost:$WEB"]}, "balance": "5000000"} ],
  "approvers": [ {"id": 1, "key": "$PK_ap1"}, {"id": 2, "key": "$PK_ap2"}, {"id": 3, "key": "$PK_ap3"}, {"id": 4, "ethAddress": "$AP4_ADDR"} ],
  "clock": {"id": 9000, "key": "$PK_clock"}, "advisor": {"id": 8000, "key": "$PK_advisor"}, "maxAdvice": 50, "maxQueued": 3, "windowLen": 500, "freezeLen": 300, "maxAccounts": 9 }
J
mkdir web && cp deployment.json web/ && cp "$ROOT/sdk/dist/zeptoverse.js" "$ROOT/sdk/test/test.html" "$ETHDIR/node_modules/ethers/dist/ethers.min.js" web/
python3 - "$B" "$LEDGER" "$NOCORS" "$DANA_PK" "$DANA_ADDR" "$AP4_PK" "$PASSKEY_CRED" "$ADV" "$NEW_PK" "$PQ" <<'P' > web/fixtures.json
import json, subprocess, sys
b, ledger, nocors, dana, dana_addr, ap4, passkey_cred, adv, new_pk, pq = sys.argv[1:]
seeds = {k: open(f"{k}.key").read().strip() for k in ["alice","bob","mallory","carol","ap1","ap2","ap3","clock","advisor","newbie"]}
newbie_id = subprocess.check_output([f"{b}/zv", "account-id", "--key", "newbie.key"]).decode().strip()
fp = subprocess.check_output([f"{b}/zv", "fingerprint"]).decode().strip()
cli = json.loads(subprocess.check_output([f"{b}/zv", "pay", "--key", "alice.key", "--payer", "111", "--payee", "222", "--amount", "12345", "--nonce", "7"]))
print(json.dumps({"seeds": seeds, "fingerprint": fp, "cliEvent": cli, "newbieId": newbie_id,
                  "ledger": f"http://127.0.0.1:{ledger}", "noCorsLedger": f"http://127.0.0.1:{nocors}", "advisorLedger": f"http://127.0.0.1:{adv}", "pqLedger": f"https://localhost:{pq}",
                  "eth": {"dana": dana, "danaAddress": dana_addr, "ap4": ap4, "newWallet": new_pk},
                  "passkey": {"credentialId": passkey_cred, "rpId": "localhost"}}))
P
"$B/zeptoverse" --deployment deployment.json --log a.log --listen 127.0.0.1:$LEDGER --cors-origin http://localhost:$WEB 2>srv.err & P1=$!
"$B/zeptoverse" --deployment deployment.json --log b.log --listen 127.0.0.1:$NOCORS 2>/dev/null & P2=$!
"$B/zeptoverse" --deployment deployment.json --log c.log --listen 127.0.0.1:$ADV --cors-origin http://localhost:$WEB --advisor-key advisor.key 2>/dev/null & P4=$!
"$B/zeptoverse" --deployment deployment.json --log d.log --listen 127.0.0.1:$PQ --cors-origin http://localhost:$WEB \
  --tls-cert pq.crt --tls-key pq.key.pem --pq-only 2>pq.err & P5=$!
python3 -m http.server $WEB --bind 127.0.0.1 --directory web >/dev/null 2>&1 & P3=$!
trap 'kill $P1 $P2 $P3 $P4 $P5 2>/dev/null' EXIT
sleep 1
ZV_KX_URL="https://localhost:$PQ/" ZV_PASSKEYS="$W/passkeys.json" node "$ROOT/sdk/test/run-page.mjs" "http://localhost:$WEB/test.html"
