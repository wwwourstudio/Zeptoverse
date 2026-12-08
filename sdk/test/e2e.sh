#!/usr/bin/env bash
# The SDK in headless Chrome, on its own origin, against a live ledger server on another origin.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
(cd "$ROOT/service" && cargo build --release -q)
(cd "$ROOT/sdk/wasm" && cargo build --release -q --target wasm32-unknown-unknown)
node "$ROOT/sdk/build.mjs"
B="$ROOT/service/target/release"
W=$(mktemp -d); cd "$W"
LEDGER=${LEDGER:-18181}; NOCORS=${NOCORS:-18182}; WEB=${WEB:-18183}
for k in alice bob mallory carol ap1 ap2 ap3 clock; do eval "PK_$k=$($B/zv keygen $k)"; done
cat > deployment.json <<J
{ "salt": "424242",
  "accounts": [ {"id": 111, "key": "$PK_alice", "balance": "1000000000"}, {"id": 222, "key": "$PK_bob", "balance": 0},
                {"id": 666, "key": "$PK_mallory", "balance": "1000000000"}, {"id": 777, "key": "$PK_carol", "balance": 0} ],
  "approvers": [ {"id": 1, "key": "$PK_ap1"}, {"id": 2, "key": "$PK_ap2"}, {"id": 3, "key": "$PK_ap3"} ],
  "clock": {"id": 9000, "key": "$PK_clock"}, "maxQueued": 3, "windowLen": 500, "freezeLen": 300 }
J
mkdir web && cp deployment.json web/ && cp "$ROOT/sdk/dist/zeptoverse.js" "$ROOT/sdk/test/test.html" web/
python3 - "$B" "$LEDGER" "$NOCORS" <<'P' > web/fixtures.json
import json, subprocess, sys
b, ledger, nocors = sys.argv[1:]
seeds = {k: open(f"{k}.key").read().strip() for k in ["alice","bob","mallory","carol","ap1","ap2","ap3","clock"]}
fp = subprocess.check_output([f"{b}/zv", "fingerprint"]).decode().strip()
cli = json.loads(subprocess.check_output([f"{b}/zv", "pay", "--key", "alice.key", "--payer", "111", "--payee", "222", "--amount", "12345", "--nonce", "7"]))
print(json.dumps({"seeds": seeds, "fingerprint": fp, "cliEvent": cli,
                  "ledger": f"http://127.0.0.1:{ledger}", "noCorsLedger": f"http://127.0.0.1:{nocors}"}))
P
"$B/zeptoverse" --deployment deployment.json --log a.log --listen 127.0.0.1:$LEDGER --cors-origin http://127.0.0.1:$WEB 2>srv.err & P1=$!
"$B/zeptoverse" --deployment deployment.json --log b.log --listen 127.0.0.1:$NOCORS 2>/dev/null & P2=$!
python3 -m http.server $WEB --bind 127.0.0.1 --directory web >/dev/null 2>&1 & P3=$!
trap 'kill $P1 $P2 $P3 2>/dev/null' EXIT
sleep 1
node "$ROOT/sdk/test/run-page.mjs" "http://127.0.0.1:$WEB/test.html"
