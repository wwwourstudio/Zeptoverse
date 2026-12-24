# Experimental session-state sync (not ledger or audio transport)

User hypothesis: distribute an approved compute shader once, then send changed state parameters rather than rerendered outputs. This isolated Node proof of concept only sends bounded deterministic integer parameter data; shaderIdentity records a hash, does not run or fetch shader code. No music or audio is synthesized. No wallet, Lean model, payment, checkout or production service changes.

## Run
```sh
node --test experiments/session-sync/state.test.mjs
node experiments/session-sync/benchmark.mjs
```

4 tests pass, including stale/lost/duplicate packets, corrupt edits, manifest changes and periodic snapshots. The experiment compares full uncompressed JSON vs delta vs adaptive 64-update snapshots, across 1,000 updates of 256 integer parameters (5,000 updates total). For 4 changed parameters, adaptive 79.09% fewer serialized bytes; for 16, 71.03%; for 64, 38.74%. When all 256 change, adaptive is ~1.67% larger than the **unframed** full JSON baseline due to the extra envelope, while unconditionally sending deltas is ~90% larger. See benchmark.json. No wall-clock Internet latency improvement measured or implied. Real compression and an existing low-latency protocol are stronger baselines.

Snapshot and delta digests detect accidental changes, not authenticity. Authenticate senders and authorize the pinned shader/runtime before accepting updates; untrusted shader execution not supported. Network transport, clock-drift control, cross-GPU numeric parity, packet-loss recovery policy, congestion and actual end-to-end latency remain unimplemented. Keep the fast state path separate from durable verified ledger rules. New live performance audio requires a distinct authorized audio path, and travel time cannot be eliminated by compression.
