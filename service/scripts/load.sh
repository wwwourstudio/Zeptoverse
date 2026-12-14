#!/usr/bin/env bash
# Load and crash checks. Fails on: an acknowledged event missing after a crash, a state page that
# grows with the ledger, or writes starved by readers. Prints throughput (not asserted: runners vary).
set -u
cd "$(dirname "$0")/.."
cargo build --release -q --example loadgen
L=target/release; LG=$L/examples/loadgen; PORT=${PORT:-18450}; URL=http://127.0.0.1:$PORT; FAIL=0
up() { local d=$1; shift; $L/zeptoverse --deployment $d/deployment.json --log $d/z.log --listen 127.0.0.1:$PORT "$@" 2>>$d/srv.err & P=$!
       for _ in $(seq 300); do curl -s $URL/health >/dev/null && return; sleep 0.1; done; echo "server did not start"; exit 1; }
down() { kill $P 2>/dev/null; wait $P 2>/dev/null; }
D=$(mktemp -d); $LG setup $D 1000; up $D
echo "throughput: $($LG run $URL $D 16 5 | tail -1)"; down
for i in 1 2 3; do
  D=$(mktemp -d); $LG setup $D 1000; up $D
  ( sleep 1.$((RANDOM % 9)); kill -9 $P ) & K=$!; $LG run $URL $D 32 4 > $D/out 2>/dev/null; wait $K; wait $P 2>/dev/null
  A=$(grep -o "max acknowledged seq [0-9]*" $D/out | grep -o "[0-9]*$"); up $D
  S=$(curl -s $URL/health | python3 -c "import json,sys; print(json.load(sys.stdin)['seq'])"); down
  if [ "$S" -ge "$A" ]; then echo "  ✅ crash $i: acknowledged $A, log holds $S"; else echo "  ❌ crash $i: acknowledged $A but log holds $S"; FAIL=1; fi
done
# The same with rotation every 5000 events: kills land at random points relative to rotations.
for i in 1 2 3; do
  D=$(mktemp -d); $LG setup $D 1000; up $D --rotate-every 5000
  ( sleep $((1 + i)).$((RANDOM % 9)); kill -9 $P ) & K=$!; $LG run $URL $D 32 6 > $D/out 2>/dev/null; wait $K; wait $P 2>/dev/null
  A=$(grep -o "max acknowledged seq [0-9]*" $D/out | grep -o "[0-9]*$"); up $D --rotate-every 5000
  H=$(curl -s $URL/health | python3 -c "import json,sys; print(json.load(sys.stdin)['checkpoint'])"); S=${H%%:*}; down
  up $D --full-replay; H2=$(curl -s $URL/health | python3 -c "import json,sys; print(json.load(sys.stdin)['checkpoint'])"); down
  N=$(ls $D/z.log.seg.* 2>/dev/null | wc -l)
  if [ "$S" -ge "$A" ] && [ "$H" = "$H2" ] && [ "$N" -ge 1 ]; then echo "  ✅ rotating crash $i: acknowledged $A, log holds $S in $N sealed segments + the log; full replay agrees"
  else echo "  ❌ rotating crash $i: acknowledged $A, log holds $S ($H vs full replay $H2), $N segments"; FAIL=1; fi
done
D=$(mktemp -d); $LG setup $D 100000; up $D
B=$(curl -s -o /dev/null -w "%{size_download}" $URL/v1/state)
[ "$B" -lt 100000 ] && echo "  ✅ /v1/state on 100k accounts is one page ($B bytes)" || { echo "  ❌ /v1/state returned $B bytes"; FAIL=1; }
( for _ in $(seq 30); do curl -s -o /dev/null $URL/v1/state; done ) & C=$!
R=$($LG run $URL $D 16 4 | tail -1); wait $C; down
E=$(echo "$R" | sed -E 's/.*: ([0-9]+) accepted events.*/\1/')
[ "$E" -gt 1000 ] && echo "  ✅ writes keep flowing while 30 readers poll: $R" || { echo "  ❌ writes starved: $R"; FAIL=1; }
exit $FAIL
