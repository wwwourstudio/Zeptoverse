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
- the queue limit, the velocity window and the length of a temporary freeze;
- the account limit `maxAccounts`: the most accounts there can ever be. 0 (the default) means opening is off;
- optional velocity groups: which accounts count their velocity together (see below);
- `pqOnly`, off by default: only post-quantum signatures count (`pqSignaturesOnly` in the deployment file).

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
| `open` | Adds an account after genesis, starting at 0. The new key signs, and one configured approver co-signs. Refused if the id is taken, is an approver, clock or advisor id, or the account limit is reached. |
| `advise` | The risk advisor (for example, a neural net's signing service) holds one queued transfer for up to `maxAdvice` ticks. Once per transfer, and it can only delay: no money moves, nothing is frozen, and no other transfer is touched. |

The hold is computed by Zeptoverse; the sender has no input into it. It counts three things:
- what the payer moved within the velocity window;
- what the payer has queued now;
- this transfer.

The same is computed for the payer's velocity group together, and the larger result applies. So
splitting a large sum into pieces, across a group's keys, or over time doesn't shorten the wait.

**Velocity groups.** A deployment can list groups of accounts, for example all of one owner's or
one desk's keys. Every account not listed, including every account opened later, is in group 0.
With no groups (the default), everyone is in group 0, which is the global hold, with the same
fingerprint as before groups existed (`hold_without_groups_is_global`). With groups, a busy group
no longer slows the others: its flow lengthens only its own members' holds. Put keys that one
person or system controls in the same group: splitting a sum across keys in *different* groups is
not slowed.

## The guarantees

Every guarantee is proved from genesis for every sequence of events. "Accounts" means the
current list: the genesis accounts plus every account opened since (guarantee 1 is the total over
that list, which stays the genesis total).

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
| 9 | **Honest transfers can't be starved.** A payer's oldest transfer that has passed its hold and isn't frozen or held by advice always settles; the funds are guaranteed to be there. | `oldest_funded_settles` |
| 10 | **The hold counts what was just moved.** | `hold_counts_recent` |
| 11 | **Advice only delays.** An `advise` event moves no money and changes no queue, freeze, time or nonce. | `advice_only_delays` |
| 12 | **Only the advisor holds a transfer: only that one, within its cap.** Any change to a transfer's hold is signed advice naming that queued transfer, not advised before, 0 < d ≤ `maxAdvice`, setting the hold to exactly now + d. | `hold_only_by_advisor_always` |
| 13 | **One piece of advice per transfer.** The advisor can't keep extending a hold, so a stolen or runaway advisor delays each transfer by at most `maxAdvice`, once. | `one_advice_per_transfer` |
| 14 | **Advice can't be spent in advance.** A transfer not yet submitted carries no hold and hasn't been advised, so a decoy can't use up the advisor: every new transfer can still be held on its own. | `advice_not_spent_in_advance` |
| 15 | **Opening moves no money.** An `open` changes no existing balance, the total, the queue, settled history, freezes or time; the new account holds exactly 0. | `opening_moves_no_money` |
| 16 | **Only the owner plus an approver open an account, within the limit.** Any event that adds an account is an `open` signed by that account's own key and co-signed by a configured approver, for an id that was new, isn't an approver, clock or advisor, and fits under `maxAccounts`. | `open_needs_owner_and_approver_always` |
| 17 | **Accounts are never removed.** | `accounts_never_removed_always` |
| 18 | **The hold counts the payer's whole group.** Splitting across a group's keys doesn't shorten the wait. | `hold_counts_group` |
| 19 | **With no groups, the hold is exactly the global one,** so a deployment that lists none keeps the rule it had. | `hold_without_groups_is_global` |
| 20 | **With `pqOnly` on, a classical signature does nothing.** An event carrying even one signature that isn't post-quantum leaves the state exactly as it was, an extra approval that wouldn't have counted included. | `pq_only_refuses_classical_always`, `pq_only_applies_pq` |
| 21 | **With it on, every transfer ever queued or settled carries a post-quantum signature of its payer.** | `pq_only_every_transfer` |
| 22 | **With it off, nothing changed:** the kind of a signature makes no difference. | `pq_off_ignores_kind` |
| 2′ | **Off the account list, only an `open` touches a balance**, and it sets it to 0, so money parked under an unused id can't surface when that id is opened. | `off_list_only_open_resets` |
| — | A valid configuration can always release, and every message is bound to its configuration. | `config_can_release`, `pay_binds_config` |

All of these rest on one invariant (`Inv`, 20 facts about a state, including solvency). It is
proved to hold at genesis and to survive every event (`inv_step`), so it holds after every
sequence (`inv_run`).

## Attack tests

Ten red-team rounds ran against Zeptoverse. Their attacks are replayed as event sequences: 68
tests, plus 300 random storms of 200 signed and forged events (advice included), and 300 more with
`pqOnly` on and some keys classical. After every step
of every storm:
- money is conserved;
- every payer can cover their queue;
- no frozen key loses money, and no transfer settles while held by advice;
- no hold reaches past now + `maxAdvice`, and no advice exists for a transfer not yet submitted.

`ZeptoverseAudit.lean` re-runs all 68 tests with its own copy, plus 400 storms on seeds the
build didn't use.

Each fix was mutation-tested: removing any one of them makes at least one proof stop compiling,
and all but one also fail an attack test. The exception is the payer's own velocity term, which
the group term always dominates, so only its proof notices it. The fixes covered:
- the clock signature;
- funding;
- FIFO;
- the temporary-freeze limit;
- velocity;
- the freeze check;
- two-approver lasting freezes;
- approval epochs;
- window pruning.

The seventh round found no new hole in the money rules. The round-7 tests cover the risk advisor.
A later attack (the **decoy burn**) broke the first advisor design, which paused a whole key once
per epoch: a thief with a stolen key sends a small decoy, the advisor pauses the key, the pause
runs out, and the real theft goes through because the advisor's one piece of advice is spent.
Advice is now per transfer (guarantees 12–14), and test 7.D replays the attack. Removing the cap,
the once-per-transfer limit, the must-be-queued check or the hold at settle each breaks a proof,
an attack test and the master gate.

Round 8 (12 tests, 8.A–8.L) attacks opening accounts: no approver, no owner signature, the two signatures
swapped, an existing id, an approver, clock or advisor id, past `maxAccounts`, opening while it's off (cap 0), another
deployment's signatures, a replayed open, and money parked under an unused id surfacing when it's
opened. Each is refused, and an opened account then receives and pays like any other.

Round 10 (6 tests, 10.A–10.F) attacks `pqOnly` with keys that are properly registered but classical:
as a payer, an approver, the clock, the advisor and a new account's owner, and as an extra signature
beside enough good ones. Nothing happens, and the same events with post-quantum keys work.

Two older attacks targeted the web edge rather than money: path traversal and oversized proof
entries. Two small proved validators outside Zeptoverse close them: `safePath` and
`proofBytesOK`.

## What is assumed, and known limits

**Unforgeable signatures.** A signature that verifies for key `k` was made by `k`'s owner.
- Zeptoverse asks the scheme exactly one question (`verify`).
- The service implements ML-DSA-65 (FIPS 204), Ed25519, Ethereum ECDSA (secp256k1, EIP-712), Bitcoin
  wallets (secp256k1, BIP-322) and passkeys (P-256). Only ML-DSA is built to resist a quantum
  computer; `pqSignaturesOnly` refuses the others. See [What is quantum-safe](#what-is-quantum-safe).
- Which signatures are post-quantum is assumed too: in Lean it's a yes or no per signature, and in
  Rust "it's ML-DSA".
- The demo scheme in the tests is deliberately insecure (secret = public).

**A real hash for the fingerprint.** `configHash` here is a toy mixer; use SHA3 or BLAKE3.

**Design limits, by choice:**
- **Group hold.** Anyone with funds can lengthen the holds of everyone in their velocity group (everyone, if the deployment lists no groups), up to the cap of 102 ticks. This is what stops splitting a transfer across keys, so keys one person controls belong in one group.
- **Clock key plus payer key.** A thief holding both can skip the hold. That takes two independent keys, so keep them on separate hardware.
- **Strictly rising nonces.** A transfer signed with a lower nonce than one already submitted is refused, and the payer re-signs it.
- **Stale approvals after a temporary freeze.** A temporary freeze advances the approval epoch, so pending two-approver approvals must be signed again.

## What is quantum-safe

A large quantum computer would break the signatures most of the world uses (Ed25519, secp256k1,
P-256) and the usual key exchange. This is where each part stands.

**Quantum-safe, as far as anyone knows:**
- **The transport's secrecy**, with `--pq-only`: ML-KEM-768 together with X25519, so traffic recorded
  today stays secret.
- **Signatures made with ML-DSA-65 keys** (FIPS 204): payments, cancels, approvals, the clock, advice
  and opening accounts, and approvals in payguard and checkout.
- **A whole ledger that takes nothing else**, with `"pqSignaturesOnly": true` in the deployment. Only
  ML-DSA keys may open accounts, pay, approve, act as the clock or advise; the server refuses to start
  if the file lists any other kind. The rule itself is proved in Lean (guarantees 20–22).

**Not quantum-safe:**
- **Passkeys and wallets.** Phones, browsers and Ethereum and Bitcoin wallets don't do post-quantum signatures
  yet. With `pqSignaturesOnly` on, they can't be used at all.
- **A ledger with that setting off** is as weak as its weakest key. Each account is only as safe as its
  own key, and two classical approver keys are enough to freeze or release any account.
- **Who the server is.** TLS certificates are still signed classically, so someone with a quantum
  computer *at the time of the connection* could pose as the server. They still couldn't forge a
  payment, and couldn't read traffic recorded earlier.
- **Supplier keys in payguard** are Ed25519, and **checkout's escrow** is an Ethereum contract: the
  wallets that pay it, and the service's own key, are classical.
- **Ids and fingerprints are 128 bits.** In theory a quantum computer searches such a space in about
  2^64 steps, one after another. That is far out of reach, but short of the usual 2^128 target.

**What ML-DSA costs** (measured on one 4-core machine; `cargo test --release --test perf signature_kinds
-- --ignored --nocapture`, and `scripts/load.sh`):

| | Ed25519 | ML-DSA-65 | |
|---|---|---|---|
| Public key | 32 bytes | 1,952 bytes | 61× |
| Signature | 64 bytes | 3,309 bytes | 52× |
| One transfer sent to the server | 204 bytes | 6,696 bytes | 33× |
| Log per transfer, paid and settled | 573 bytes | 7,065 bytes | 12× |
| Signing | 0.03 ms | 0.63 ms | 21× |
| Signing in the browser core | 0.18 ms | 7.0 ms | 39× |
| Checking | 0.06 ms | 0.22 ms | 3.5× |
| Accepted transfers a second, 16 clients | 12,090 | 7,082 | 0.59× |
| Typical (slowest 1%) reply | 1.2 (3.5) ms | 2.1 (5.2) ms | |
| Replaying 20,000 events, every signature | 0.57 s | 2.41 s | 4.2× |

- A request may be up to 64 KB, or 256 KB where an approver's key is ML-DSA, because a freeze can
  carry 32 approvals.
- The server keeps the newest settled transfers in memory, signatures included. The default,
  `--keep-settled 1000000`, would take about 3.3 GB if they were all ML-DSA: lower it.

**The implementation** is RustCrypto's `ml-dsa` 0.1.3. It is pure Rust, so the server and the browser
run the same code, and it supports the context string our signatures use (`zeptoverse v1`). aws-lc-rs,
which we use for TLS, signs only with an empty context in the version we pin, and can't be built into
the browser core. **`ml-dsa` hasn't been independently audited**, as its own README says. We check it
against NIST's test vectors (making keys, signing, checking) and against a second implementation,
noble-post-quantum (`tests/kat.rs`).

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
  - Ed25519 signatures with strict verification, and ML-DSA-65 (post-quantum).
  - Domain-separated messages.
  - A BLAKE3 fingerprint over the whole configuration *and every public key*. Swapping one key
    makes a different deployment, and every old signature dies.
- **A log that can't lie (`journal.rs`).**
  - Every accepted event is appended to a hash-chained log and fsync'd *before* the reply.
  - State is never stored: on start, the log is replayed through the step function.
  - A broken chain, an event that no longer applies, or a log from another deployment stops the
    server from starting.
  - A partial last line from a crash is dropped. It was never acknowledged.
  - The hash chain and its replay (`chain.rs`) use no files, so a standby checking its leader's
    lines and a browser checking a log (`verify.html`) run the same code as the server's own replay.
  - If a write fails, the process exits rather than serve a state the disk doesn't have.
- **HTTP (`bin/server.rs`).**
  - `POST /v1/events`, `GET /v1/state`, `GET /v1/accounts/{id}` and `GET /health`.
  - Events are applied one at a time, in order; bodies are capped at 64 KB (256 KB
    where an approver has an ML-DSA key) and approvals at 32.
  - `GET /v1/state` is a summary plus one page: `?from=ACCOUNT&limit=N` (100 by default, 1,000
    at most) and `?queueBefore=ID`, with `nextAccountsFrom` / `nextQueueBefore` cursors.
  - Numbers travel as decimal strings, so 128-bit values survive JavaScript.

### How we know the Rust is the Lean

Three layers of evidence:

1. **Conformance.** `Conformance.lean` runs the proved machine on 300 random storms and exports
   every event with the *entire state* after it, 60,000 steps in all, and the same again with `pqOnly` on.
   `tests/conformance.rs` replays them in Rust and requires an identical state after every step,
   and the same accept/reject decision. I broke the Rust on purpose (FIFO, the temporary-freeze
   limit, window pruning, the global hold), and every break was caught within the first few
   hundred steps.
   CI regenerates the traces from Lean on every push.
2. **End to end (`scripts/e2e.sh`).** Real keys, a live server and 243 checks:
   - the happy path;
   - forged, lifted, altered, replayed and stale signatures;
   - a thief's tick;
   - overdraft;
   - 40 parallel transfers trying to double-spend;
   - malformed, oversized and out-of-range input;
   - restart, crash mid-write, a tampered log, and a log from a changed deployment;
   - a log cut short (rollback), a second server on the same log, and deployments that reuse a key;
   - GPU work paid only when its result checks out;
   - the risk advisor: capped, once per transfer, holding settling but not queueing;
   - velocity groups: one group's flood holds its own members but not another group, the same
     deployment without groups holds everyone, and bad groups are refused at startup;
   - the in-server neural advisor: a routine payment isn't held; a drain to an empty account is
     held before anyone can settle it; the thief's retry is held again; alerts arrive by command
     and live stream; restart replays the advice without re-running the model;
   - a crash that loses a transfer's advice: the restart assesses it again before anyone can
     settle it; alerts carry no model score;
   - ML-DSA keys in every role; a `pqSignaturesOnly` ledger refuses an Ed25519 key at startup, as a new
     account, and beside good approvals;
   - `zv check-backup`: a wrong or damaged backup key is caught.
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
- **Edited state.** `/health` also reports `stateCheckpoint` (`SEQ:HASH:STATEHASH`): the state hash
  at the newest state on disk (the start, or the last snapshot). `--checkpoint SEQ:HASH:STATEHASH`
  pins the state there too, so a snapshot whose balances were edited (with its own hash
  recomputed) is refused. The state hash covers everything but the settled transfers a server
  keeps in memory, so it doesn't depend on `--keep-settled`.

### Quickstart

```bash
cd service && cargo build --release
B=target/release

for k in alice bob ap1 ap2 clock; do $B/zv keygen $k; done    # prints each public key
# write deployment.json (see scripts/e2e.sh for a full example):
#   salt (random), accounts [{id, key, balance}], approvers [{id, key}] (≥2),
#   clock {id, key}, maxQueued, windowLen, freezeLen, optional maxAccounts,
#   optional pqSignaturesOnly (true: only ML-DSA keys, made with `zv keygen NAME --ml-dsa`),
#   optional groups [[222, 333], [444]] (each list one velocity group; everyone else is group 0)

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

Open an account after genesis (needs `maxAccounts` in deployment.json above the genesis count; 0 or absent means opening is off):
```bash
$B/zv keygen dana                                  # dana.key; the id comes from the public key
$B/zv account-id --key dana.key                     # prints the id the key opens
$B/zv open --key dana.key --approver-key ap1.key --approver 1 | post   # → {"account": "…", "applied": true}
```
The id is `blake3 derive_key("zeptoverse account id v1", key bytes)`, first 16 bytes, top bit set,
so it can't collide with the small ids a deployment hand-picks. An Ethereum
wallet uses `--wallet`, a Bitcoin wallet `--bitcoin p2wpkh` or `--bitcoin p2tr` (also for `keygen`,
`pay`, `cancel` and `account-id`); a passkey opens from the browser (below).

For a post-quantum key, `$B/zv keygen dana --ml-dsa` prints what goes in `deployment.json` as
`"key"`: `{"mlDsa65": "…"}`. Every other command takes the key file as usual.

Amounts are in minor units. Transfers under 1,000,000 units carry no hold of their own;
velocity adds it as the totals grow.

### Choosing units

The hold rules are fixed in the proved code, so pick units that make them mean something:
- **Holds run from 0 up to a cap of 102 ticks.**
- **Size tiers start at 1,000,000 minor units** and double 16 times, up to about 65.5 billion.
- **A tick is whatever the clock signs.** Start the server with `--tick-unit seconds` (or
  `minutes`): it then refuses a tick more than 2 units ahead of its own clock. Without it, one
  wrong tick (2^128-1, or milliseconds instead of seconds) is permanent: time only moves forward,
  so no held transfer could ever settle and every correct tick after it is refused. Replaying a log
  and copying one as a standby don't apply the check. The server warns at start if it's missing.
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
- **Serve HTTPS, post-quantum.** `--tls-cert cert.pem --tls-key key.pem` makes the ledger serve
  HTTPS itself, with the hybrid key exchange **X25519MLKEM768** (X25519 plus ML-KEM-768, FIPS 203)
  offered first, so traffic recorded today can't be decrypted later by a quantum computer. Add
  `--pq-only` to accept nothing else (TLS 1.3 only): a client that can't do ML-KEM gets no
  connection rather than a classical one. Chrome, Edge and Firefox already do it, and Chrome's own
  security panel reports `X25519MLKEM768` for the ledger in the SDK test. Every HTTPS response
  carries `zv-kx`, the key exchange of the connection it came on (the browser Quantum Lock reads
  it). It describes the ledger's own TLS connection. A proxy in front that ends TLS and talks to
  the ledger over plain http drops it (the lock reports why); one that opens a *new* HTTPS
  connection to the ledger passes on the header of that inner connection, so the lock would show
  the proxy-to-ledger hop, not the browser's. Terminate TLS at the ledger if you rely on the lock.
- **Rate-limit it.** The service itself trusts nothing it receives; every event carries its own authority.
- **Back up the log.** It *is* the ledger. Copy it anywhere: a copy can't be altered without
  breaking the chain.
- **Rotate the log.** `--rotate-every N` (off by default) seals the log every N events. At the
  boundary the server, still holding the lock, waits until everything staged is on disk, saves the
  state there as `LOG.base.snap` (and `LOG.snap`), and renames `LOG` to the read-only segment
  `LOG.seg.<first>-<last>`; a new `LOG` begins with a header naming the event and hash it
  continues from, so the chain runs unbroken across files. Every step is crash-safe: a restart
  finishes a rotation that had sealed the old log, or undoes one that hadn't (tested at each step).
  On start the server uses `LOG.snap`, or `LOG.base.snap` if `LOG.snap` is missing, fails its
  checks or is older; with neither, it replays every segment from genesis and checks they join up
  in order. `--full-replay` always does the latter.
- **What is safe to archive.** Sealed segments (`LOG.seg.*`) never change again. Once
  `LOG.snap` **and** `LOG.base.snap` are backed up, the segments can be moved off the server
  (deleted there); keep the archive, since `--full-replay`, a lost snapshot or an audit needs it.
  Never archive `LOG` itself. A server whose segments are gone and that has no usable snapshot
  refuses to start rather than begin a new chain; restore either and it starts. A tampered,
  missing, renamed or reordered segment is refused on any replay that reads it. Checkpoints in
  archived segments can't be re-checked from a snapshot start (the server says so); the one at
  the rotation point and every later one are.
- **Run a standby.** A second server copies the leader's log as it grows and can take over:
  ```
  openssl rand -hex 32 > repl.token; openssl rand -hex 32 > admin.token   # one copy on each machine
  zeptoverse ... --tls-cert cert.pem --tls-key key.pem --replication-token repl.token     # leader
  zeptoverse --deployment deployment.json --log standby.log --follow https://leader:8443 \
             --follow-token repl.token --pq-only --admin-token admin.token                # standby
  ```
  The standby long-polls `GET /v1/log` (lines after a given event, verbatim, with the durable
  position in `zv-durable`) over the same post-quantum HTTPS; `--pq-only` makes that link refuse
  anything but X25519MLKEM768, and `--follow-ca` trusts a private CA. Each line must continue the
  standby's own hash chain (its newest event is compared with the leader's at the same position),
  and then its event is re-applied through the proved step function with every signature checked,
  exactly as if a client had sent it. Only then is it written to the standby's own log and fsync'd.
  The standby keeps its own snapshots and rotations, serves every read, refuses events with 503
  (naming the leader), and starts from an empty log (it copies from genesis, from the leader's
  sealed segments and its live log) or from a copy of the leader's `LOG.base.snap` and `LOG`.
  `/health` on it shows `role`, `leader`, `following`, `leaderSeq` and `lag`. A leader whose log
  doesn't verify (an edited or reordered line, an event the rules refuse, a different deployment,
  a history that forked from the standby's) stops the copying for good: the standby keeps what
  verified, keeps serving reads, and `/health` says `ok: false` and why. Network trouble is retried.
  The token lets its holder read the whole history with its signatures, so guard it like the log;
  a server without `--replication-token` doesn't serve its log at all. A standby given
  `--replication-token` serves its own log to a standby of its own.
- **Replication is asynchronous.** The leader answers once an event is on *its* disk; the standby
  copies it a moment later (`lag`). If the leader's machine is lost, events it acknowledged that
  hadn't reached the standby aren't in the standby's history. Compare the standby's `seq` with the
  newest checkpoint you kept off the leader before promoting: anything between was acknowledged
  but not copied, and is only on the old leader's disk.
- **Promote on command.** `POST /v1/promote` with `Authorization: Bearer <admin token>` (only on a
  server started with `--admin-token`), or `kill -USR1` on the standby's machine. From then on no
  copied event lands and client events are accepted; if the advisor runs there and the newest
  event is a transfer it never assessed, it's assessed first. **Fence the old leader before you
  promote** (stop it, and take it out of the load balancer): the server can't see that another
  copy is still taking events, and two leaders make two histories. Restart a promoted server
  without `--follow`. An old leader that took events the new one never got refuses to follow it
  ("the logs have diverged") rather than silently fork; rejoin it as a standby from an empty log.
- **The admin console.** On a server started with `--admin-token`, open `/admin`, paste the token,
  and it shows what the server is doing, refreshed every 2 seconds:
  - health, the durable checkpoint (with a copy button), uptime;
  - on a standby: its leader, whether it's copying live, how far behind it is, and why it
    stopped if it did, with a **Promote** button (it asks you to confirm the old leader is stopped
    first);
  - on a leader: whether it serves its log, and when a standby last asked for it;
  - the ledger: clock, supply, accounts, queued and settled transfers, transfers the advisor is
    holding, frozen accounts;
  - the log on disk (sealed segments, size, snapshots), the server's settings, and the 20 newest
    events.

  It reads `GET /v1/admin/status`, which needs the token like `POST /v1/promote`. The token stays
  in the browser tab (sessionStorage) and is sent only to this server. The page is compiled into
  the binary and served with a Content-Security-Policy that allows only its own script, only
  requests to this server, and no framing. Without `--admin-token`, `/admin` is a 404. It
  changes nothing but promotion: freezes and the rest still need approvers' signatures.
- **Check the log yourself, offline.** `sdk/dist/verify.html` is one file: open it from disk in a
  browser, give it the deployment and the log (with its sealed segments, if it was rotated), and
  it replays every event from genesis with the server's own Rust compiled to WebAssembly: every
  hash link, every signature, every proved rule. It must reach the checkpoint the ledger shows
  (`/health`, or the console); any checkpoints you kept must be in it. It names the file and line
  of anything that doesn't verify, and also checks a single event or log line. Its
  Content-Security-Policy forbids every connection, so the log never leaves the machine. It is
  built reproducibly with the SDK (`sdk/build.sh`), so its sha256 can be checked against this
  repository.
- **Nonces must rise.** Submit a payer's transfers in nonce order: one that arrives after a
  higher nonce is refused, and is re-signed.
- **Not yet built:** automatic failover and synchronous replication (see above).

## Scale and performance

Measured on a 2-core machine with a real disk (`service/scripts/load.sh`, `tests/perf.rs`):

| | Before | Now |
|---|---|---|
| Accepted events/s, 16 clients | 4,804 | 12,598 |
| Accepted events/s, 64 clients | 4,302 | 12,431 |
| Accepted events/s, 1 client | 3,884 | 4,448 |
| One transfer, 100k accounts (engine) | 5.2 ms | 1.3 µs |
| One settle with 1M settled in history | 7.8 ms | 0.2 µs |
| `GET /v1/state`, 100k accounts | 9.4 MB, 0.31 s, under the lock | 9.6 KB, 0.4 ms |
| Transfers/s while 30 readers poll state | 0 | ~7,000–10,000 |
| Restart, 65k-event log, 100k accounts | 3.3 s | 1.9 s (from a snapshot) |

What changed:
- **Indexed engine.** The queue, recent settles and the account list are indexed, with exact
  running sums per payer and per velocity group (256-bit, so they match Lean's unbounded numbers). Still Rust == Lean on 120,000
  steps, and equal to a plain-scan reference engine (`tests/naive/`) on 240,000 random steps with
  extreme windows and sums past u128 (`tests/differential.rs`).
- **Group commit.** Events apply in order under the lock; whichever waiting request finds the disk
  idle writes everything staged with one write and one fsync. A request is answered only once its
  event is on disk. Reads (`/v1/state`) may show events a few milliseconds before they're durable;
  `durableSeq` says how far the disk has caught up, and `/health` checkpoints are always durable.
- **Signatures checked outside the lock.** A transfer with a bad signature is refused without
  touching it.
- **Snapshots.** `LOG.snap` every `--snapshot-every` events (100,000 by default). On start the
  whole log's hash chain is still checked, the snapshot must sit on it with the same head, and
  its state must conserve money and keep everyone solvent; only events after it are re-applied
  with signature checks. A snapshot that fails a check is ignored (full replay). A log shorter
  than its snapshot is refused: that's a rollback. `--full-replay` ignores snapshots.
  A snapshot skips signature checks for what it covers, so a start from one is checked before
  the server accepts anything. With a `--checkpoint SEQ:HASH:STATEHASH` for exactly the snapshot's
  event, its state must match that hash. Otherwise the server replays the log from genesis
  (read-only, every signature and rule) and compares the state there; meanwhile events, balance
  reads and promotion get 503 and `/health` says `"snapshotCheck": "checking"` (`ok: false`). A
  mismatch exits without having accepted an event. If the early segments are archived and no
  state checkpoint was given, it refuses to start and says what it needs; `--trust-snapshot`
  starts anyway, and `/health` shows `trustSnapshot: true`.
- **Bounded memory.** `--keep-settled N` (1,000,000 by default) keeps the newest settled
  transfers in memory; the log keeps all of them. On start the files replayed are read into
  memory whole: from a snapshot, just the active log (so `--rotate-every` bounds it); on a full
  replay, every sealed segment too. Streaming them isn't built yet.
- **Crash-tested.** `scripts/load.sh` kills the server with SIGKILL under load and checks that
  every acknowledged event is in the log after restart, also with `--rotate-every 5000` (kills at
  random points between rotations, and a full replay over every segment agrees). A standby killed
  three times while copying a leader under load ends with the leader's exact chain, and its own log
  replays to it from genesis.

**Limits that remain:** one writer at a time (a standby copies it asynchronously and takes over
only when told to); accounts are fixed at genesis; the
group velocity hold means a group's transfers wait longer when its total flow is high, by design;
with no groups configured that group is everyone, which at very large scale costs honest users time.

## Dependencies and upgrades

See [UPGRADING.md](UPGRADING.md). In short: Rust is pinned (`rust-toolchain.toml`), crates are
locked, CI runs `cargo deny` and `cargo audit`, Dependabot proposes updates, and crypto crates
are pinned against outside references (RFC 8032, OpenSSL, ethers.js, the BIP-322 spec,
bip322-js) in `tests/kat.rs` and `tests/eth.rs`. The December 2026 upgrade cleared four RustSec advisories and caught one API
change that would otherwise have accepted malleated wallet signatures.

## Neural nets: advise, never decide

Models can watch for fraud, but they never decide. A model gets a signing key, the **advisor**,
and the only thing that key can do is `advise`: hold one queued transfer for at most `maxAdvice`
ticks, once. Guarantees 11–14 prove that's all it can do. A wrong, poisoned or stolen model can
delay each transfer once, by at most the cap. It can't move money, freeze anyone, or stop anyone
receiving or queueing. Missing a theft is the safe failure: holds and freezes still apply.

```json
"advisor": { "id": 8000, "key": "<ed25519 public key>" }, "maxAdvice": 50
```

### The built-in advisor (`service/src/risk.rs`)

Run the server with the advisor's key and it scores every new transfer **before the request
returns**, so nobody can settle a risky transfer first (a small theft has no velocity hold, so an
advisor polling from outside would lose that race):

```sh
zeptoverse --advisor-key advisor.key --alert-ntfy https://ntfy.sh/your-long-random-topic
```

**Phone alerts, over HTTPS, with no shell in between:**

| Flag | What arrives |
|---|---|
| `--alert-ntfy URL` | an ntfy push: priority *urgent* for a held transfer, *default* for a heads-up |
| `--alert-pushover TOKEN:USER` | a Pushover push: high priority when held |
| `--alert-url URL` (repeatable) | the alert JSON, POSTed (your own webhook) |
| `--alert-cmd CMD` | the alert JSON on the command's stdin |
| `--alert-ca ca.pem` | an extra root to trust, for a webhook behind a private CA |

- Every destination has its own thread and its own queue of 1,024, so a slow or dead one delays only
  itself. Each POST gets a 15 s timeout and up to 3 tries (on 5xx or a network error).
- URLs must be `https://` (plain `http` only to localhost). The key exchange is X25519MLKEM768 when
  the receiver supports it, and with `--pq-only` an alert is never sent over anything else.
- Logs name only the host, never the path, because an ntfy topic or a webhook path is a secret.
- No score is ever sent: a thief who could read scores would learn where the line is.
- The same code (`zeptoverse::alerts`, behind the crate's `client` feature) sends checkout's and
  payguard's alerts. `zeptoverse::logship` and the `zv-logship` binary give their logs a standby
  copy over the same post-quantum HTTPS: see their READMEs.

- The model is a 10 → 64 → 32 → 1 neural net: about 3 µs a call, 27 µs with its features, on the CPU (no GPU).
- Features (`risk::FEATURES`): an unfamiliar payee (trust is earned over 3 payments and 500 ticks,
  so one "warm-up" payment earns a thief's address almost nothing); a payee address that copies
  both ends of one you've paid (address poisoning); size against your usual; share of the balance;
  bursts; a long-quiet account; a thin history; a payee that has never held money; and how much
  money recently left to barely-known payees (slow drips).
- `GET /v1/alerts?recent=1` answers at once, without a stream: the newest `hold` for each payee since
  the server started (up to 1,000). The MetaMask Snap ([`snap/`](snap/README.md)) reads it.
- A held transfer raises a `hold` alert: a line of JSON on the `--alert-cmd` command's stdin
  (push it to a phone), and an event on `GET /v1/alerts` (server-sent events). It says
  **DON'T TRUST THIS TRANSFER**, why, how long is left to cancel (`cancelBy`, `ticksLeft`, and
  in minutes with `--tick-unit`), and that the owner should cancel it if it wasn't them.
  Money to an address the payer has never paid raises a `notice` the same way, and is held too
  (signed advice in the same log write, for `--notice-hold` ticks, default `maxAdvice`), so the
  warning arrives before the money can move. Without an advisor there are no alerts and no such
  holds; the server says so at start.
- In the browser: `zv.watch({ account, onAlert })` and `Zeptoverse.alarm(alert, { onCancel })`,
  a full-screen warning whose "Cancel it" button signs the cancel with the owner's own key.
- Advice is an ordinary event in the log, so a restart replays it exactly and never re-runs the model.

**Training.** `python3 advisor/train.py` writes `advisor/model.json`, `service/src/risk_weights.rs`
and `service/tests/risk-vectors.json` (Rust must reproduce Python's features and scores; it does,
to 1e-9). The data is **synthetic**: rates and shapes from the generator in that file, not
measured fraud. Retrain on real labelled traffic before trusting the numbers it prints.

On held-out synthetic data, at 1% of ordinary transfers held (`advisor/model_v1.json` against the
current model, same data):

| | v1 | v2 (now) |
|---|---|---|
| Missed attacks, six known kinds | 9.5% | 4.9% (48% fewer) |
| Missed patient warm-ups (small payments past the trust period, then a drain) | 99.75% | 1.3% |
| False alarms on a brand-new user's first payment | 0.57% | 0.09% |

v2 added a "payee jump" feature (the amount against the most ever sent to that payee), examples
of brand-new users, the patient warm-up attack, and a bigger net. It still does **not** catch a
careful thief whose payment looks like a normal one (about 1–2%); nothing that only looks at
transfers can. For those the owner has to see it: every payment to an address the payer has
never paid raises a `notice` alert and is held until it can be acted on, and holds, freezes and two approvers still apply.

### Backups

`zv check-backup --key backup.key --id 111` checks that a backup is the key the deployment lists
for that id. Run it on every copy, and again now and then: a lost or broken backup was one of the
two largest risks in the custody simulation, and no model can fix it.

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

**Bitcoin wallets (Unisat, Xverse, Leather).** A `bc1q…` (P2WPKH) or `bc1p…` (P2TR) address can be
listed the same way:
```json
{ "id": 555, "bitcoinAddress": "bc1q…", "balance": "5000000" }
```
```js
const w = await Zeptoverse.BitcoinWallet.connect();     // or { wallet: 'leather', type: 'p2tr' }
await zv.pay({ key: w, payer: 555, payee: 222, amount: 500 });
```
The wallet signs with BIP-322 "simple". It moves no bitcoin: it only proves who holds the address.
- **What the person sees.** Wallets sign text, so the message is written out one field per line
  (`Zeptoverse Transfer`, then the deployment, payer, payee, amount and nonce). It holds the same
  fields as the EIP-712 form, so one message has exactly one text.
- **Checked against** the BIP-322 spec's own vectors and signatures made by bip322-js, and the Lean
  traces are replayed with real Bitcoin signatures.
- **Refused:** the old `signmessage` format, a signature by the same key's other address type, a
  changed field, high-s copies, loose encodings, and any sighash type but "everything".
- **One key per address.** Addresses that need a script (multisig, P2WSH, P2SH, a tapscript spend),
  old `1…` addresses and testnet are refused.
- **Limits.** One wallet seed gives both a `bc1q…` and a `bc1p…` address (and Ethereum ones), and
  nothing in the addresses shows they belong together: don't list two of one person's addresses as
  two approvers. Tested through the three wallets' published interfaces, with bip322-js signing
  behind them, not with the real extensions: try each before launch.

**Opening accounts from the browser.** A new person makes a key (Ed25519, ML-DSA, wallet or passkey),
signs an open request, and any approver co-signs it, in their own browser if they like:
```js
const key = Zeptoverse.Key.generate();              // or await Wallet.connect(), or await Passkey.create(…)
const id  = await Zeptoverse.accountId(key);        // the id this key opens
const req = await zv.requestOpen({ key });          // the new owner signs (includes the public key)
const ev  = await zv.approveOpen({ request: req, key: ap1, approver: 1 });   // an approver co-signs
await zv.open(ev);                                  // → { applied: true, account: id }
await zv.pay({ key, payer: id, payee: 222, amount: 100 });   // pays with its own key once funded
```
A page that already holds an opened account's key calls `zv.useAccount(key)` (signing does this
for you on first use). Tested in Chrome: Ed25519, ML-DSA, wallet and passkey accounts each open, receive and
pay; opening twice, a mismatched id, a missing or non-approver co-signature and passing
`maxAccounts` are all refused.

**Quantum Lock.** A page can insist that everything it sends and reads crosses post-quantum TLS:
```js
const zv = await Zeptoverse.connect({ server: 'https://ledger.example.com', deployment, pin, quantumLock: true });
zv.quantum                    // { locked: true, kx: 'X25519MLKEM768', reason: '', required: true }
Zeptoverse.quantumBadge(zv);  // a small corner badge: green "post-quantum (ML-KEM)", or red with the reason
```
- Page scripts can't see TLS details, so the lock reads `zv-kx`, which the ledger stamps on every
  response with the key exchange of *that* connection.
- `connect` refuses unless the first response came over X25519MLKEM768. After that, a single
  classical response breaks the lock for good: no more signing, sending or reading until you
  reconnect, and the badge turns red with the reason.
- It reports the ledger's word, so pair it with `--pq-only` on the server: then no classical
  connection can exist at all, and the lock is how the page knows. Behind a proxy that
  re-encrypts to the ledger, the word is about the proxy's hop, not the page's (see above).
- Tested in Chrome: a plain-http ledger is refused; the post-quantum ledger locks; a downgrade
  mid-session breaks the lock and stops the next transfer. Chrome's own security details match
  the badge.

**Post-quantum keys (ML-DSA).** The only kind a `pqSignaturesOnly` ledger takes. Signing runs in the
WebAssembly core:
```js
const key = Zeptoverse.MlDsaKey.generate();
const how = await key.save({ name: 'main' });        // keeps it in this browser, locked with a new passkey
if (how.warning) show(how.warning);                  // see below
const again = await Zeptoverse.MlDsaKey.load('main');   // asks for Face ID, a fingerprint or a PIN
await zv.pay({ key: again, payer: id, payee: 222, amount: 500 });
zv.pqSignaturesOnly                                  // does this ledger refuse everything else?
```
- **How it's kept.** The key's 32-byte seed is stored in IndexedDB, encrypted with AES-256-GCM under a
  key that comes out of the passkey (the WebAuthn PRF extension). Without the person's face,
  fingerprint or PIN, what is stored is useless.
- **Where that isn't available**, `save()` refuses and says so; nothing is stored. A page can pass
  `withoutPasskey: true` to accept less: the seed is then encrypted under a key the browser won't
  export, and `save()` returns a warning to show. That stops someone who copies only the encrypted
  record. It doesn't stop any script that runs on the site, or someone who can open the browser profile.
- **Weaker than a passkey in one way.** A passkey's own key never leaves secure hardware. This key is in
  the page's memory once loaded, so a script injected into the page could use it.
- **Back it up.** Clearing the site's data, or losing the passkey, loses the key for good. `exportSeed()`
  gives the seed to keep somewhere safe.
- **Tested in Chrome** with its virtual passkey device, with and without PRF: open an account, get
  funded, reload the page, unlock and pay; an altered record or an unverified person doesn't open it.
  Not tested: a real phone, or other browsers.

**Passkeys (Face ID, fingerprint, PIN, on iPhone, Android and desktop).** Any account, approver,
the clock or the advisor can be a passkey. The key lives in the device's secure hardware (Secure
Enclave, Android Keystore, Windows Hello, a security key) and can't be copied out. Every signature
needs the person's Face ID, fingerprint or PIN.
```js
const p = await Zeptoverse.Passkey.create({ rpId: 'pay.example.com', userName: 'dana' });
p.deploymentEntry(['https://pay.example.com'])   // → {"passkey": …} in deployment.json
await zv.pay({ key: p, payer: 444, payee: 222, amount: 500 });   // the phone asks for Face ID
```
A WebAuthn assertion counts as a signature on a Zeptoverse message only if all of these hold:
- its challenge is SHA-256 of that exact message;
- its type is `webauthn.get`, so a registration can't be passed off as an approval;
- the passkey belongs to the deployment's site (rpId);
- the page is one of the allowed origins, which are part of the fingerprint;
- the user was present **and verified**;
- the P-256 signature checks out.

Each condition has a test that tampers with it, and one changed byte anywhere is refused.

Not checked: the signature counter (synced passkeys always report 0, so it can't detect a copied
key) and `crossOrigin`/`topOrigin` (a page on an allowed origin embedded in another site's frame
still counts as that origin). Replays are stopped by nonces and epochs, not by the passkey; list
only origins you control, and send `frame-ancestors` in their Content-Security-Policy.

The browser test drives **Chrome's real WebAuthn stack**, through its virtual platform
authenticator over the DevTools protocol:
- a passkey payment is accepted, verifies offline and settles;
- a discoverable passkey works;
- `Passkey.create` registers a real P-256 key;
- a different passkey, another site's passkey, or a seed key for a passkey account are all refused
  before anything is sent.

Not yet tested: a physical iPhone or Android. On a phone this is the same WebAuthn API, so it
should behave the same, but try it on real devices before launch.

**Also available:**
- `cancel`, `settle`, `tick` (for a clock service), `advise` (for a risk advisor), `approveRelease` / `release`;
- `signPay`, for offline signing;
- `verify(event)`, which checks signatures against the deployment with no server involved;
- `Zeptoverse.verifyLog({ deployment, files, checkpoints })`, which replays a whole log offline
  (what `verify.html` runs) and returns its checkpoint, or the file and line where it stops
  verifying; and `Zeptoverse.verifyEvent({ deployment, event })` for one event or log line;
- `post(event)`, which sends any signed event.

**How it's built:**
- **The server's own code, compiled to WebAssembly.** `sdk/wasm` compiles `service/` (engine,
  crypto, wire format) with no server parts.
  - A payment signed in the browser is byte-identical to one signed by the `zv` CLI. The test
    checks exactly that.
  - The module has **no imports**: it can't reach the network, the page or storage. The build
    refuses a module that has any.
- **One file.** `sdk/build.sh` produces `sdk/dist/zeptoverse.js` (about 960 KB, 680 KB of
  it the WebAssembly core, which now includes the engine so a browser can replay a log). It holds
  the WebAssembly core, the WGSL kernel, the GPU module and the SDK. Serve it compressed. The same
  build writes `sdk/dist/verify.html`, the SDK and the verify page in one file.
- **Reproducible.** The same source and the same Rust (`rust-toolchain.toml`) build the same
  bytes on any machine: the core is built from a fixed path with the build machine's paths
  mapped out. CI rebuilds the bundle and fails if the committed one differs, so the file a page
  loads can be checked against this repository (`sha256sum sdk/dist/zeptoverse.js sdk/dist/verify.html`).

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
live ledger on another origin through real CORS. It runs 108 checks:
- byte-identical signatures with the CLI;
- pinning, HTTPS and CORS refusals;
- pay, settle and automatic nonces;
- wrong keys, altered and replayed events;
- a two-approver freeze and release, stale approvals, clock-only ticks;
- GPU jobs: a tampered result is not paid, an honest one is;
- wallets (EIP-712 and BIP-322) and passkeys (Chrome's real WebAuthn);
- the advisor's per-transfer hold, live alerts through `watch()`, and the DON'T TRUST alarm
  (its "Cancel it" signs with the owner's key; alert text is never parsed as HTML);
- key redaction.

A second page runs 27 checks on ML-DSA keys against a `pqSignaturesOnly` ledger: storage, a page
reload, paying, and that an Ed25519 signer is refused both in the page and by the server.

Then it opens `verify.html` from disk and gives it the logs those ledgers just wrote, through its
real file pickers (20 checks): they verify to each ledger's own checkpoint, whole or split into
segments in any order; a missing segment, one changed byte, a deleted event, a rewritten or
cut-short checkpoint and another deployment's log are each caught and named; a torn last line is
dropped as the server drops it; and the page makes no network request, even when its own code
tries.

I broke the SDK on purpose, and exactly the two affected checks failed.

**Limits:**
- **Seed keys (`Key`) in a web page are only as safe as the page.** A script injected into the page
  could sign with a seed it can reach. For people, use **passkeys** or **wallets**: the key never
  enters the page, and every signature needs the person's own approval on their device. Seed keys
  suit servers and tools. Never store seeds in `localStorage`.
- **Reads are trusted over TLS but not signed.** A state root would make them checkable; that's
  on the roadmap.

## MetaMask Snap (`snap/`)

Shows **DON'T TRUST this address** in MetaMask, with the reason, when a transaction goes to an address
your ledger has held a transfer to. It reads the ledger over HTTPS, never sees keys, and never tells
the ledger who you are paying. It warns but can't block, and isn't published yet. See
[snap/README.md](snap/README.md) for the setup and the limits.

## Supplier payment guard (`payguard/`)

A prototype that holds the first payment to a changed or never-paid supplier bank account until a
named approver confirms that exact payment with a passkey or an ML-DSA key. It uses Zeptoverse's signature checks, and
saves every decision to a hash-chained log that is replayed, signatures included, on restart. See
[payguard/README.md](payguard/README.md) for the rules, the attack tests and the limits.

## Protected checkout (`checkout/`)

A prototype of the service that decides when a stablecoin payment held in escrow goes to the shop:
at once for a familiar shop, or after a hold the buyer can cancel. It drives Coinbase's escrow
contract, tested on a local chain and run once on Base's public test network with test money. See [checkout/README.md](checkout/README.md) for the rules, the
attack tests and the limits.

## Build

```bash
lake build                                               # Zeptoverse + audit
lean Zeptoverse.lean                                     # Zeptoverse alone (also works in the Lean web editor)
lake env lean --run Conformance.lean 300 200 vectors.jsonl         # traces for the service
lake env lean --run Conformance.lean 300 200 vectors-pq.jsonl pq   # the same, post-quantum signatures only
cd service && ZV_VECTORS=../vectors.jsonl ZV_VECTORS_PQ=../vectors-pq.jsonl cargo test --release -- --nocapture && ./scripts/e2e.sh
node --test gpu/test/*.test.mjs && node gpu/test/run-browser.mjs   # GPU layer
./sdk/test/e2e.sh                                                   # browser SDK
./snap/test/run.sh                                                  # MetaMask Snap
```

A clean build prints:

```
✅ ATTACK TESTS: all 68 tests pass — every attack from ten red-team rounds fails; 300 random storms × 200 events, and 300 more with post-quantum keys only, no violation.
✅ ZEPTOVERSE MASTER GATE: all 479 declarations verified — standard axioms only, no swapped code, all attack tests and storms pass.
✅ ZEPTOVERSE AUDIT (external): 504 declarations verified; every guarantee pinned; 68 attack tests re-run; 400 fresh storms.
```

After editing Zeptoverse, run `sha256sum Zeptoverse.lean > Zeptoverse.sha256`.

**Upgrading a log from before per-transfer advice.** Advice used to name an account and an
epoch; it now names one transfer. A log that holds old-style `advise` events refuses to replay
(the server says which line). Nothing else in the log format changed, so a log with no `advise`
events replays as before.

## License

Apache License 2.0. See [LICENSE](LICENSE).
