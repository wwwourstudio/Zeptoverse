# Zeptoverse

*Web 4.0: money and computation with proofs, not promises.*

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
| `advise` | The risk advisor (for example, a neural net's signing service) pauses settling of one key's outgoing transfers for up to `maxAdvice` ticks. Once per key per epoch, and it can only delay: no money moves, nothing is frozen, and the key can still receive and queue. Two approvers releasing the key lift the pause. |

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
| 2 | **Money leaves an account only by its owner's transfer, oldest first.** The transfer was signed over this configuration's exact message, aged past its hold, never cancelled and covered by the balance. The account wasn't frozen or paused, and it was the payer's oldest queued transfer. | `debit_only_by_owner_always` |
| 3 | **Every settled transfer was signed by its payer, waited out its hold, and was never cancelled.** | `settled_were_authorized` |
| 4 | **A freeze freezes.** While a key is frozen, lasting or temporary, no event lowers its balance. | `freeze_freezes_always` |
| 5 | **Lasting freezes need two approvers, both to impose and to lift.** One approver gets one temporary freeze per key until two approvers release it, so one stolen approver key can lock an account for at most `freezeLen`. | `lasting_freeze_needs_two_always`, `release_needs_two_approvers_always`, `one_temp_freeze_per_key`, `one_approval_never_enough` |
| 6 | **Nothing replays.** One signed (payer, nonce) produces at most one transfer, ever. | `nothing_replays`, `replay_ignored` |
| 7 | **Only the clock key moves time, and only forward.** | `clock_only_by_clock_key_always` |
| 8 | **Everyone stays solvent.** No payer ever has more queued than they hold. | `always_solvent` |
| 9 | **Honest transfers can't be starved.** A payer's oldest transfer that has passed its hold and isn't frozen or paused always settles; the funds are guaranteed to be there. | `oldest_funded_settles` |
| 10 | **The hold counts what was just moved.** | `hold_counts_recent` |
| 11 | **Advice only delays.** An `advise` event moves no money and changes no queue, freeze, time or nonce. | `advice_only_delays` |
| 12 | **Only the advisor pauses, within its cap; only two approvers un-pause.** Any change to a pause is either signed advice (0 < d ≤ `maxAdvice`, first this epoch, setting the pause to exactly now + d) or a two-approver release lifting it. | `pause_only_by_advisor_or_release_always` |
| 13 | **One piece of advice per key per epoch.** The advisor can't keep extending a pause, so a stolen or runaway advisor delays a key by at most `maxAdvice`, once. | `one_advice_per_epoch` |
| — | A valid configuration can always release, and every message is bound to its configuration. | `config_can_release`, `pay_binds_config` |

All of these rest on one invariant (`Inv`, 16 facts about a state, including solvency). It is
proved to hold at genesis and to survive every event (`inv_step`), so it holds after every
sequence (`inv_run`).

## Attack tests

Seven red-team rounds ran against Zeptoverse. Their attacks are replayed as event sequences: 44
tests, plus 300 random storms of 200 signed and forged events (advice included). After every step
of every storm:
- money is conserved;
- every payer can cover their queue;
- no frozen or paused key loses money;
- no pause reaches past now + `maxAdvice`.

`ZeptoverseAudit.lean` re-runs all 44 tests with its own copy, plus 200 storms on seeds the
build didn't use.

Each fix was mutation-tested: removing any one of them makes at least one proof stop compiling,
and all but one also fail an attack test. The exception is the payer's own velocity term, which
the global term always dominates, so only its proof notices it. The fixes covered:
- the clock signature;
- funding;
- FIFO;
- the temporary-freeze limit;
- velocity;
- the freeze check;
- two-approver lasting freezes;
- approval epochs;
- window pruning.

The seventh round found no new hole in the money rules. The round-7 tests cover the risk advisor:
removing its cap, its once-per-epoch limit, its signature check, the pause at settle, or the release
lifting the pause each breaks a proof, the matching attack test and the master gate.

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
   limit, window pruning, the global hold), and every break was caught within the first few
   hundred steps.
   CI regenerates the traces from Lean on every push.
2. **End to end (`scripts/e2e.sh`).** Real keys, a live server and 57 checks:
   - the happy path;
   - forged, lifted, altered, replayed and stale signatures;
   - a thief's tick;
   - overdraft;
   - 40 parallel transfers trying to double-spend;
   - malformed, oversized and out-of-range input;
   - restart, crash mid-write, a tampered log, and a log from a changed deployment;
   - a log cut short (rollback), a second server on the same log, and deployments that reuse a key;
   - GPU work paid only when its result checks out;
   - the risk advisor: capped, once per epoch, pausing settling but not queueing.
3. **Hardening and fuzz tests (`tests/hardening.rs`, `tests/fuzz.rs`).**
   - Every hole the service audit found has a regression test.
   - 200,000 mutated events go through the parser, and 3,000 randomly damaged logs through
     replay. Nothing panics, and a damaged log either refuses to open or replays an untouched
     prefix of the real history.
4. **The proofs** cover the engine's logic. Conformance ties this code to it.

### Guards the deployment and log enforce

- **One id, one role, one key.** The proofs treat different ids as different people ("two
  different approvers"). So every account, approver and the clock needs its own id and its own
  public key, and a deployment that reuses either is refused. Without this, one key behind two
  approver ids could freeze or release alone. An account's key as the clock key would let its
  owner skip every hold.
- **One writer per log.** The log file is locked by the operating system, so a second server on
  the same log refuses to start.
- **Crash tail.** Only bytes after the last newline can be dropped. That's a crash during a
  write, which was never acknowledged. Any complete line that doesn't verify is tampering.
- **Rollback.** The hash chain catches edits but not a log cut short. `/health` reports a
  `checkpoint` (`SEQ:HASH`); store it somewhere the server can't write. Start with
  `--checkpoint SEQ:HASH`, and a log that no longer reaches it, or differs at it, refuses to
  start.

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

### Choosing units

The hold rules are fixed in the proved code, so pick units that make them mean something:
- **Holds run from 0 up to a cap of 102 ticks.**
- **Size tiers start at 1,000,000 minor units** and double 16 times, up to about 65.5 billion.
- **A tick is whatever the clock signs.**
  - If ticks are seconds, the longest hold is under 2 minutes.
  - If ticks are minutes, it's about 1.7 hours, which gives an owner or the approvers real time to
    cancel or freeze.
  - Choose minutes or longer.
- **18-decimal tokens.** For those, almost every transfer lands in the top tier. Configurable
  tiers and hold length are a change to the Lean model (and its proofs), not to the service.

### Running it for real

- **Key custody.** Approver and clock keys belong on separate hardware (HSMs, or passkeys
  behind a signer), never on the server. The server holds only public keys.
- **The clock.** A small service that signs `tick` every few seconds with the clock key.
- **Reads are public.** `GET /v1/state` and `/v1/accounts/{id}` show every balance to anyone who
  can reach the server, so keep them on a private network or behind authentication.
- **Keep the latest checkpoint** from `/health` off the server (a monitor, a second machine), and
  start with `--checkpoint`.
- **Place it behind TLS** and a rate limiter. The service itself trusts nothing it receives;
  every event carries its own authority.
- **Back up the log.** It *is* the ledger. Copy it anywhere: a copy can't be altered without
  breaking the chain.
- **Nonces must rise.** Submit a payer's transfers in nonce order: one that arrives after a
  higher nonce is refused, and is re-signed.
- **Not yet built:**
  - snapshots, so a very long log doesn't need a full replay on start (memory and start time
    grow with history, because settled transfers are kept);
  - replication to a standby;
  - a dashboard.

## Neural nets: advise, never decide

Models can watch for fraud (a risk lens, anomaly scores), but they never decide. A model gets a
signing key, the **advisor**, and the only thing that key can do is `advise`:
- pause one key's outgoing settlements for at most `maxAdvice` ticks;
- once per key per epoch.

Guarantees 11–13 prove that's all it can do. A wrong, poisoned or stolen model can delay someone
once, by at most the cap. It can't move money, freeze anyone, or stop anyone receiving or queueing.
Humans stay in charge: two approvers lift a pause at once, and only they can freeze lastingly.

Missing a theft is the safe failure: the base holds and freezes still apply. Griefing (making an
innocent account look risky) is the one new risk a model adds, and it's bounded by the cap and the
once-per-epoch rule.

```json
"advisor": { "id": 8000, "key": "<ed25519 public key>" }, "maxAdvice": 50
```
`zv advise --key advisor.key --account 111 --extra 30 --epoch 0`, or `zv.advise({ key, account, extra })`
in the SDK. A deployment without an advisor keeps its previous fingerprint.

## GPU work (`gpu/`)

Heavy computation runs on GPUs through WebGPU compute shaders. It reaches the ledger only as an
ordinary signed payment, and only after the result has been checked. The Lean kernel and its
proofs are unchanged: a GPU can never move money by itself.

**The loop:**
1. A requester sends a job (C = A × B) to a worker.
2. The worker runs it on its GPU and returns C.
3. The requester checks C with **Freivalds**: O(n²) instead of redoing the O(n³) work, with an
   error of at most 2⁻⁶⁴.
4. Only if the check passes does the requester sign a Zeptoverse transfer to the worker. A wrong,
   lazy or tampered result gets nothing.

**What's here:**
- `gpu/kernels/matmul.wgsl`: a tiled integer matrix multiply. It uses `u32` arithmetic modulo
  2³², so every GPU produces the same bits and the result can be checked exactly.
- `gpu/zv-gpu.js`: a dependency-free ES module.
  - `ZvGpu.open()` uses WebGPU if present and otherwise falls back to the CPU with the same
    bits; it also survives a lost device.
  - `matmul` runs in short dispatches of row bands, because browsers kill long GPU work.
  - `freivalds` draws its random vectors from `crypto.getRandomValues`, so a worker can't
    predict them.
  - `runCheckedJob` calls the payment only on a pass.
  - `encodeMatrix` / `decodeMatrix` read and write the shared `ZVM1` file format.
- `service/src/gpujob.rs` is the same check in Rust. `zv verify-job --a A --b B --c C …` prints
  a signed payment only if C checks out; otherwise it exits 1 and prints nothing.

**How it's tested:**
- **On a real WebGPU device.** `node gpu/test/run-browser.mjs` runs the kernel in headless
  Chrome and requires bit-for-bit equality with the CPU across odd shapes and multi-band
  dispatches. I broke one output entry in the kernel on purpose, and the run failed.
- **Across languages.** JavaScript writes the vectors, and Rust must compute identical bits,
  accept the honest result and reject tampered ones. Every single-entry error is caught,
  including the hardest (+2³¹). One round alone misses that error about half the time, which
  confirms the bound is real.
- **End to end.** A tampered result gets no payment. An honest one is verified, paid and
  settled through the live server, subject to the same holds as any transfer.

```bash
node --test gpu/test/*.test.mjs     # CPU path, Freivalds, file format, pay-only-on-pass
node gpu/test/run-browser.mjs       # the WGSL kernel on WebGPU, bit-for-bit with the CPU
```

**Limits:**
- Freivalds covers matrix products, and anything expressed as them: linear layers, many video
  and image filters, transforms.
- Other kinds of work need their own check or a proof.
- Payment happens after the check, so a worker trusts the requester to pay. Escrow (funds locked
  up front, released on a pass) would be a new event in the Lean model with its own proofs.

## Browser SDK (`sdk/`)

One script tag gives a site signing, verification and GPU work.

```html
<script type="module" src="zeptoverse.js"></script>
<script type="module">
  const zv = await Zeptoverse.connect({
    server: 'https://ledger.example.com',
    deployment: '/deployment.json',
    pin: '9c5a3256e37d5a722226c49bc87612c6',   // refuse any other deployment
  });
  const key = Zeptoverse.Key.fromSeed(seedHex);  // or Zeptoverse.Key.generate()

  await zv.pay({ key, payer: 111, payee: 222, amount: 500 });   // nonce picked for you
  await zv.account(222);                                        // balance, queue, frozen, epoch

  // two approvers, each in their own browser:
  const a1 = await zv.approveFreeze({ key: ap1, approver: 1, account: 666 });
  await zv.freeze({ account: 666, approvals: [a1, a2] });

  // GPU work, paid only if the result checks out:
  const gpu = await zv.gpu();                    // WebGPU, or the CPU with the same bits
  await zv.payForJob({ key, payer: 111, worker: 777, amount: 700, A, B, C, M, K, N });
</script>
```

**Wallets (MetaMask, or any Ethereum wallet).** A deployment can list an Ethereum address
instead of an Ed25519 key for any account, approver, the clock or the advisor:
```json
{ "id": 333, "ethAddress": "0xA84585fb6728f413d4d89eC972c45E94686bf38e", "balance": "5000000" }
```
```js
const w = await Zeptoverse.Wallet.connect();            // window.ethereum
await zv.pay({ key: w, payer: 333, payee: 222, amount: 500 });
```
The wallet shows the transfer field by field (EIP-712, as a typed `Transfer`, `Cancel`, `Freeze`,
`Release`, `Tick` or `Advise`) and the person approves it there. The private key never touches
the page, which removes the SDK's biggest risk.
- **Checked against ethers.js.** Our Rust EIP-712 matches it on every vector: same digest, same
  typed data, same signer.
- **Refused:** tampered fields, a freeze signature reused as a release, "high-s" malleated copies,
  bad recovery bytes, and mistyped (checksum-failing) addresses.
- **Refused before the wallet is even asked:** the wrong wallet. A wallet that signs something
  other than what was asked is caught before anything is sent.
- **Mixed keys work.** Ed25519 and wallet approvers combine for two-person actions.
- **Untested:** the domain has no chain id, so people can sign on any network. I tested with
  ethers.js in Chrome, not inside the MetaMask extension itself, so try it in MetaMask before
  launch.

**Also available:**
- `cancel`, `settle`, `tick` (for a clock service), `advise` (for a risk advisor), `approveRelease` / `release`;
- `signPay`, for offline signing;
- `verify(event)`, which checks signatures against the deployment with no server involved;
- `post(event)`, which sends any signed event.

**How it's built:**
- **The server's own code, compiled to WebAssembly.** `sdk/wasm` compiles `service/` (engine,
  crypto, wire format) with no server parts.
  - A payment signed in the browser is byte-identical to one signed by the `zv` CLI. The test
    checks exactly that.
  - The module has **no imports**: it can't reach the network, the page or storage. The build
    refuses a module that has any.
- **One file.** `node sdk/build.mjs` produces `sdk/dist/zeptoverse.js` (about 312 KB, 219 KB of
  it the WebAssembly core). It holds the WebAssembly core, the WGSL kernel, the GPU module and
  the SDK. Serve it compressed.

**Safe defaults:**
- **Fingerprint checks.** `connect` computes the deployment fingerprint in the browser and refuses
  a server, or a pin, that doesn't match.
- **HTTPS only.** Plain `http://` is refused except to localhost.
- **Signer checks.** A key is refused unless it is the one the deployment lists for that id and
  role. Only the payer can sign a transfer, only approvers can sign approvals, and only the clock
  key can sign a tick.
- **Keys stay hidden.** They redact themselves in `JSON.stringify` and `String()`; the seed comes
  out only through an explicit `exportSeed()`.

**The server's side.** The server must allow the site's origin:
`zeptoverse … --cors-origin https://your.site`. Only exact `https://` origins are accepted, with
no wildcard and no cookies, because every event carries its own signature.

**Tested in headless Chrome:** `./sdk/test/e2e.sh` puts the SDK on its own origin, talking to a
live ledger on another origin through real CORS. It runs 29 checks:
- byte-identical signatures with the CLI;
- pinning, HTTPS and CORS refusals;
- pay, settle and automatic nonces;
- wrong keys, altered and replayed events;
- a two-approver freeze and release, stale approvals, clock-only ticks;
- GPU jobs: a tampered result is not paid, an honest one is;
- key redaction.

I broke the SDK on purpose, and exactly the two affected checks failed.

**Limits:**
- **Keys in a web page are only as safe as the page.** A script injected into the page could sign
  with a key it can reach. For real money, keep keys in a passkey or hardware signer, and use
  the SDK's `verify` and `post` with signatures made there. Never store seeds in `localStorage`.
- **Reads are trusted over TLS but not signed.** A state root would make them checkable; that's
  on the roadmap.

## Build

```bash
lake build                                               # Zeptoverse + audit
lean Zeptoverse.lean                                     # Zeptoverse alone (also works in the Lean web editor)
lake env lean --run Conformance.lean 300 200 vectors.jsonl   # traces for the service
cd service && ZV_VECTORS=../vectors.jsonl cargo test --release -- --nocapture && ./scripts/e2e.sh
node --test gpu/test/*.test.mjs && node gpu/test/run-browser.mjs   # GPU layer
./sdk/test/e2e.sh                                                   # browser SDK
```

A clean build prints:

```
✅ ATTACK TESTS: all 44 tests pass — every attack from seven red-team rounds fails; 300 random storms × 200 events, no violation.
✅ ZEPTOVERSE MASTER GATE: all 353 declarations verified — standard axioms only, no swapped code, all attack tests and storms pass.
✅ ZEPTOVERSE AUDIT (external): 377 declarations verified; every guarantee pinned; 44 attack tests re-run; 200 fresh storms.
```

After editing Zeptoverse, run `sha256sum Zeptoverse.lean > Zeptoverse.sha256`.
