# Zeptoverse

Zeptoverse is a small state machine that holds money and decides who may move it, formally
verified in Lean 4. Each guarantee is proved to hold after **every possible sequence of
events**, not just for individual calls. It uses plain Lean with no Mathlib and builds in
about 9 seconds.

## The machine

**State:**
- a ledger (one balance per account) and the settlement queue;
- the settled history, plus a pruned velocity window;
- the cancelled ids and each payer's last nonce;
- lasting freezes, temporary freezes, and the approval epoch per key;
- a configuration fixed at genesis.

**Configuration:**
- a salt, the accounts and the approvers;
- the clock key;
- the queue limit, the velocity window and the length of a temporary freeze.

Genesis is rejected if the accounts aren't distinct or there are fewer than two different
approvers. Every signed message carries the configuration's fingerprint, so a signature made
for one deployment is invalid in any other.

**Events:**

| Event | What it does |
|---|---|
| `submit` | Queues a transfer the payer signed. It's refused unless the payer can cover everything they've queued plus this one, and the nonce must be higher than the payer's last. Zeptoverse picks the id, the time and the hold. |
| `cancel` | The payer, with a signature, removes their queued transfer. |
| `settle` | Moves the money if the hold has passed, the payer isn't frozen, and this is the payer's oldest queued transfer. Anyone can trigger it. |
| `freeze` | Two configured approvers freeze a key lasting. One approver alone gets one temporary freeze per key, which ends after `freezeLen`. |
| `release` | Two configured approvers lift a freeze. This voids every approval signed before it. |
| `tick` | Moves time forward. It needs the clock key's signature, and the time can only increase. |

The hold is computed by Zeptoverse; the sender has no input into it. It counts three things:
- what the payer moved within the velocity window;
- what the payer has queued now;
- this transfer.

The same is computed for everyone together, and the larger result applies. So splitting a large
sum into pieces, across keys, or over time doesn't shorten the wait.

## The guarantees

Every guarantee is proved from genesis for every sequence of events.

| # | Guarantee | Theorem |
|---|---|---|
| 1 | **Money is conserved.** Nothing is created or destroyed. | `money_conserved` |
| 2 | **Money leaves an account only by its owner's transfer, oldest first.** The transfer was signed over this configuration's exact message, aged past its hold, never cancelled and covered by the balance. The account wasn't frozen, and it was the payer's oldest queued transfer. | `debit_only_by_owner_always` |
| 3 | **Every settled transfer was signed by its payer, waited out its hold, and was never cancelled.** | `settled_were_authorized` |
| 4 | **A freeze freezes.** While a key is frozen, lasting or temporary, no event lowers its balance. | `freeze_freezes_always` |
| 5 | **Lasting freezes need two approvers, both to impose and to lift.** One approver gets one temporary freeze per key until two approvers release it, so one stolen approver key can lock an account for at most `freezeLen`. | `lasting_freeze_needs_two_always`, `release_needs_two_approvers_always`, `one_temp_freeze_per_key`, `one_approval_never_enough` |
| 6 | **Nothing replays.** One signed (payer, nonce) produces at most one transfer, ever. | `nothing_replays`, `replay_ignored` |
| 7 | **Only the clock key moves time, and only forward.** | `clock_only_by_clock_key_always` |
| 8 | **Everyone stays solvent.** No payer ever has more queued than they hold. | `always_solvent` |
| 9 | **Honest transfers can't be starved.** A payer's oldest transfer that has passed its hold and isn't frozen always settles; the funds are guaranteed to be there. | `oldest_funded_settles` |
| 10 | **The hold counts what was just moved.** | `hold_counts_recent` |
| — | A valid configuration can always release, and every message is bound to its configuration. | `config_can_release`, `pay_binds_config` |

All of these rest on one invariant (`Inv`, 16 facts about a state, including solvency). It is
proved to hold at genesis and to survive every event (`inv_step`), so it holds after every
sequence (`inv_run`).

## Attack tests

Six red-team rounds ran against Zeptoverse. Their attacks are replayed as event sequences: 38
tests, plus 300 random storms of 200 signed and forged events. After every step of every storm:
- money is conserved;
- every payer can cover their queue;
- no frozen key loses money.

`ZeptoverseAudit.lean` re-runs all 38 tests with its own copy, plus 200 storms on seeds the
build didn't use.

Each fix was mutation-tested: removing it fails its attack test, and the proofs stop
compiling. The fixes covered:
- the clock signature;
- funding;
- FIFO;
- the temporary-freeze limit;
- velocity;
- the freeze check;
- two-approver lasting freezes;
- approval epochs;
- window pruning.

The seventh round found no new hole.

Two older attacks targeted the web edge rather than money: path traversal and oversized proof
entries. Two small proved validators outside Zeptoverse close them: `safePath` and
`proofBytesOK`.

## What is assumed, and known limits

**Unforgeable signatures.** A signature that verifies for key `k` was made by `k`'s owner.
- Zeptoverse asks the scheme exactly one question (`verify`).
- In deployment: Ed25519 or ML-DSA, with keys in passkeys or HSMs.
- The demo scheme in the tests is deliberately insecure (secret = public).

**A real hash for the fingerprint.** `configHash` here is a toy mixer; use SHA3 or BLAKE3.

**Design limits, by choice:**
- **Global hold.** Anyone with funds can lengthen everyone's hold, up to the cap of 102 ticks. This is what stops splitting a transfer across keys.
- **Clock key plus payer key.** A thief holding both can skip the hold. That takes two independent keys, so keep them on separate hardware.
- **Strictly rising nonces.** A transfer signed with a lower nonce than one already submitted is refused, and the payer re-signs it.
- **Stale approvals after a temporary freeze.** A temporary freeze advances the approval epoch, so pending two-approver approvals must be signed again.

## Where it runs

Zeptoverse is CPU-light by design:
- Each event is a few scans over bounded lists (queue, velocity window, freezes) and at most two balance updates.
- The replay check is O(1).
- The settled history is kept but never scanned at run time.

Heavy work runs outside Zeptoverse, on GPUs, and reaches it only as signed events. That covers
proof generation, bulk hashing and batch signature checks. Nothing outside Zeptoverse can move
money or break the guarantees.

## The service

`service/` is Zeptoverse as a running program, written in Rust. It has four parts:

- **Engine (`engine.rs`).** The Lean state machine translated definition for definition, with
  128-bit numbers. Where a sum could overflow, the comparison is done exactly, so the results
  match Lean's unbounded numbers.
- **Real cryptography (`crypto.rs`).**
  - Ed25519 signatures with strict verification.
  - Domain-separated messages.
  - A BLAKE3 fingerprint over the whole configuration *and every public key*. Swapping one key
    makes a different deployment, and every old signature dies.
- **A log that can't lie (`journal.rs`).**
  - Every accepted event is appended to a hash-chained log and fsync'd *before* the reply.
  - State is never stored: on start, the log is replayed through the step function.
  - A broken chain, an event that no longer applies, or a log from another deployment stops the
    server from starting.
  - A partial last line from a crash is dropped. It was never acknowledged.
  - If a write fails, the process exits rather than serve a state the disk doesn't have.
- **HTTP (`bin/server.rs`).**
  - `POST /v1/events`, `GET /v1/state`, `GET /v1/accounts/{id}` and `GET /health`.
  - Events are applied one at a time. Bodies are capped at 64 KB and approvals at 32.
  - Numbers travel as decimal strings, so 128-bit values survive JavaScript.

### How we know the Rust is the Lean

Three layers of evidence:

1. **Conformance.** `Conformance.lean` runs the proved machine on 300 random storms and exports
   every event with the *entire state* after it, 60,000 steps in all.
   `tests/conformance.rs` replays them in Rust and requires an identical state after every step,
   and the same accept/reject decision. I broke the Rust on purpose (FIFO, the temporary-freeze
   limit, window pruning, the global hold), and every break was caught within a few dozen steps.
   CI regenerates the traces from Lean on every push.
2. **End to end (`scripts/e2e.sh`).** Real keys, a live server and 38 checks:
   - the happy path;
   - forged, lifted, altered, replayed and stale signatures;
   - a thief's tick;
   - overdraft;
   - 40 parallel transfers trying to double-spend;
   - malformed, oversized and out-of-range input;
   - restart, crash mid-write, a tampered log, and a log from a changed deployment.
3. **The proofs** cover the engine's logic. Conformance ties this code to it.

### Quickstart

```bash
cd service && cargo build --release
B=target/release

for k in alice bob ap1 ap2 clock; do $B/zv keygen $k; done    # prints each public key
# write deployment.json (see scripts/e2e.sh for a full example):
#   salt (random), accounts [{id, key, balance}], approvers [{id, key}] (≥2),
#   clock {id, key}, maxQueued, windowLen, freezeLen

$B/zeptoverse --deployment deployment.json --log zeptoverse.log --listen 127.0.0.1:8080 &

post() { curl -sS -H 'content-type: application/json' -d @- http://127.0.0.1:8080/v1/events; echo; }
$B/zv pay  --key alice.key --payer 111 --payee 222 --amount 500000000 --nonce 1 | post
$B/zv tick --key clock.key --time 200 | post
$B/zv settle --id 0 | post
curl -sS http://127.0.0.1:8080/v1/accounts/222

# freeze: each approver signs the current epoch (GET /v1/accounts/{id} → epoch), then combine
A1=$($B/zv approve-freeze --key ap1.key --approver 1 --account 111 --epoch 0)
A2=$($B/zv approve-freeze --key ap2.key --approver 2 --account 111 --epoch 0)
$B/zv freeze --account 111 --approval "$A1" --approval "$A2" | post
```

Amounts are in minor units. Transfers under 1,000,000 units carry no hold of their own;
velocity adds it as the totals grow.

### Running it for real

- **Key custody.** Approver and clock keys belong on separate hardware (HSMs, or passkeys
  behind a signer), never on the server. The server holds only public keys.
- **The clock.** A small service that signs `tick` every few seconds with the clock key.
- **Place it behind TLS** and a rate limiter. The service itself trusts nothing it receives;
  every event carries its own authority.
- **Back up the log.** It *is* the ledger. Copy it anywhere: a copy can't be altered without
  breaking the chain.
- **Not yet built:**
  - snapshots, so a very long log doesn't need a full replay on start;
  - replication to a standby;
  - a dashboard.

## Build

```bash
lake build                                               # Zeptoverse + audit
lean Zeptoverse.lean                                     # Zeptoverse alone (also works in the Lean web editor)
lake env lean --run Conformance.lean 300 200 vectors.jsonl   # traces for the service
cd service && ZV_VECTORS=../vectors.jsonl cargo test --release -- --nocapture && ./scripts/e2e.sh
```

A clean build prints:

```
✅ ATTACK TESTS: all 38 tests pass — every attack from six red-team rounds fails; 300 random storms × 200 events, no violation.
✅ ZEPTOVERSE MASTER GATE: all 335 declarations verified — standard axioms only, no swapped code, all attack tests and storms pass.
✅ ZEPTOVERSE AUDIT (external): 358 declarations verified; every guarantee pinned; 38 attack tests re-run; 200 fresh storms.
```

After editing Zeptoverse, run `sha256sum Zeptoverse.lean > Zeptoverse.sha256`.
