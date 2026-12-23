#!/usr/bin/env bash
# The Snap's tests: MetaMask's own simulator (snaps-jest) runs the built bundle against
#  - a stand-in HTTPS server that records every request and can answer anything, and
#  - a real Zeptoverse ledger with its advisor, over TLS.
# Needs service/target/release (cargo build --release in service/).
set -euo pipefail
cd "$(dirname "$0")/.."; SNAP=$PWD; B=$(cd ../service/target/release && pwd); ZV="$B/zv"
[ -d node_modules ] || npm ci --no-audit --no-fund
npx tsc --noEmit
npx mm-snap build
W=$(mktemp -d); cd "$W"; PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
P=${PORT:-18190}; L="https://localhost:$P"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=zv-test-ca 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key -out tls.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > leaf.ext
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out tls.crt 2>/dev/null

for k in dave bob ap1 ap2 clock advisor; do declare "K_$k=$($ZV keygen $k)"; done
THIEF=$($ZV keygen thief --wallet); OWNER=$($ZV keygen owner --wallet)
cat > deployment.json <<J
{ "salt": "$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')", "maxQueued": 8, "windowLen": 500, "freezeLen": 300, "maxAdvice": 100,
  "accounts": [ {"id": 333, "key": "$K_dave", "balance": "1000000"}, {"id": 222, "key": "$K_bob", "balance": 0},
                {"id": 444, "ethAddress": "$THIEF", "balance": 0}, {"id": 555, "ethAddress": "$OWNER", "balance": "1000"} ],
  "approvers": [ {"id": 1, "key": "$K_ap1"}, {"id": 2, "key": "$K_ap2"} ],
  "clock": {"id": 9000, "key": "$K_clock"}, "advisor": {"id": 9001, "key": "$K_advisor"} }
J
"$B/zeptoverse" --deployment deployment.json --log a.log --listen "127.0.0.1:$P" --advisor-key advisor.key \
  --cors-origin null --tls-cert tls.crt --tls-key tls.key >/dev/null 2>srv.err & PIDS+=($!)
c() { curl -sS --cacert ca.crt "$@"; }
for _ in $(seq 50); do c "$L/health" >/dev/null 2>&1 && break; sleep 0.1; done
post() { c -X POST "$L/v1/events" -H 'content-type: application/json' --data-binary @-; }
id() { python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])'; }
for n in 1 2 3 4 5 6 7 8; do
  I=$($ZV pay --key dave.key --payer 333 --payee 222 --amount 1000 --nonce $n | post | id)
  $ZV tick --key clock.key --time $((n * 100)) | post >/dev/null; $ZV settle --id "$I" | post >/dev/null
done
# The advisor holds a drain of Dave's account to the thief's wallet.
$ZV pay --key dave.key --payer 333 --payee 444 --amount 880000 --nonce 9 | post | grep -q '"held":true' || { echo "the drain was not held"; exit 1; }
# MetaMask runs a Snap without an origin, so the ledger must answer the origin "null".
c -D - -o /dev/null -H 'Origin: null' "$L/v1/alerts?recent=1" | grep -qi '^access-control-allow-origin: null' || { echo "the ledger refuses the Snap's origin"; exit 1; }

export ZV_TEST_LEDGER="$L" ZV_TEST_THIEF="$THIEF" ZV_TEST_OWNER="$OWNER" ZV_TEST_DIR="$W" ZV_TEST_OWNER_ID="$($ZV account-id --key owner.key --wallet)"
export NODE_EXTRA_CA_CERTS="$W/ca.crt"
cd "$SNAP"; npx jest "$@"
