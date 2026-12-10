# Spec: opening accounts after genesis

Status: agreed design, being built. Every part (Lean, Rust engine, service, SDK) implements
exactly this; the conformance test holds Rust to Lean step by step.

## Why

Accounts are fixed in the deployment (`Config.accounts`). A new user means a new deployment.

## Identity

- An account opened after genesis has an id derived from its public key:
  `id = u128 from the first 16 bytes (big-endian) of
   blake3::derive_key("zeptoverse account id v1", type_tag || key_bytes)`, with the top bit set
  (`id | 1 << 127`), so derived ids never collide with the small hand-picked ids genesis uses.
  `type_tag || key_bytes` is the same type-tagged encoding the v2 fingerprint uses (Ed25519,
  Ethereum address, passkey).
- Lean models signatures as a fixed `AuthScheme`: `verify id msg sig`. With derived ids that
  scheme is a fixed function ("the key whose derived id is `id` signed `msg`"); the service's
  registry that learns keys when accounts open is a cache of it, so the proofs keep applying.
- Genesis accounts, approvers, the clock and the advisor keep their configured ids and keys.

## Lean model changes (`Zeptoverse.lean`)

- `Config` gains `maxAccounts : Nat`. `configHash` appends `[maxAccounts]` only when
  `maxAccounts ≠ 0` (existing deployments keep their fingerprint). `maxAccounts = 0`: opening off.
- `State` gains `accounts : List Nat`, initialised to `cfg.accounts` at genesis.
- Every use of `s.cfg.accounts` in the step function and the invariant becomes `s.accounts`
  (submit's payer/payee check, freeze's account check, conservation, queue well-formedness).
- New message: `openMsg c k := [7, configHash c, k]`.
- New event: `open (k : Nat) (sig : S) (approver : Nat) (approval : S)`.
- `step` for `open k sig a ap`, accepted iff all hold:
  1. `k ∉ s.accounts`
  2. `k ∉ s.cfg.approvers ∧ k ≠ s.cfg.clockKey ∧ (s.cfg.maxAdvice = 0 ∨ k ≠ s.cfg.advisorKey)`
  3. `s.accounts.length < s.cfg.maxAccounts`
  4. `A.verify k (openMsg s.cfg k) sig` (the new key proves control)
  5. `a ∈ s.cfg.approvers ∧ A.verify a (openMsg s.cfg k) ap` (one approver co-signs)
  Effect: `accounts := s.accounts ++ [k]`, `bal := upd s.bal k 0`. Nothing else changes.
  (Setting the balance to 0 matters: `bal0` may be nonzero off the account list.)
- Invariant additions: `s.accounts.Nodup`; `s.cfg.accounts ⊆ s.accounts` (accounts only grow).
- Guarantees: every existing one restated over `s.accounts`; new ones:
  - **15. Opening moves no money**: an `open` leaves balances of all existing accounts,
    supply, queue, settled, frozen and time unchanged, and the new account holds 0.
  - **16. Only the owner plus an approver open an account, within the cap**: if an event adds
    `k` to `accounts`, it is `open k …` with conditions 1–5.
  - **17. Accounts are never removed**: `s.accounts ⊆ (step A s e).accounts`.
  - Guarantee 1 becomes `total (run …).accounts (run …).bal = total cfg.accounts bal0`.
- Attack tests (round 8): opening without the approver; without the owner's signature; with
  the signatures swapped; an existing id; an approver/clock/advisor id; past the cap; cap 0;
  another deployment's signatures; a replayed open; an opened account receiving, paying,
  freezing; opening not creating money when `bal0 k ≠ 0`.
- Storms: an `open` case with fresh and reused ids and forged signatures; `stepOK` adds
  "accounts never shrink" and "a newly opened account holds 0".
- `ZeptoverseAudit.lean`: pins for the restated and new guarantees, test copy, floor raised.
- `Conformance.lean`: header adds `maxAccounts`; state exports `accounts` and `bal`/`lastNonce`/
  `captures` over `s.accounts` (in that order); event JSON
  `{"t":"open","id":k,"sig":…,"approver":a,"approval":…}`. demoCfg/storms use `maxAccounts = 6`
  so opens are accepted and the cap is hit.

## Rust engine (`service/src/engine.rs`)

- `Config.max_accounts: N`; `hash_input` appends it when nonzero (mirror of `configHash`).
- `State.accounts: Vec<N>` (genesis order, then opened ones appended) with `account_set` kept in
  step; every `cfg.accounts` use in the step function becomes the state's accounts.
- `Event::Open { id, sig, approver, approval }`; `open_msg(c, k) = [7, fp, k]`; `explain` reasons.
- `tests/naive/engine.rs` and `tests/differential.rs` gain the same, so the reference
  comparison keeps covering everything.

## Service (`crypto.rs`, `wire.rs`, `journal.rs`, `bin/*`)

- Deployment: `maxAccounts` (default 0). The fingerprint covers it (only when nonzero).
- `crypto::account_id(&PublicKey) -> N` as above.
- Wire: `{"t":"open","id":"…","key":{…},"sig":"…","approver":"…","approval":"…"}` where `key`
  is `{"key":hex}` (Ed25519), `{"ethAddress":"0x…"}` or `{"passkey":{publicKey,rpId,origins}}`.
  The service refuses an open whose `id ≠ account_id(key)` before the engine sees it.
- The key registry becomes growable (`RwLock`); an accepted open registers the key. The journal
  stores the whole wire event, so replay registers keys in order; snapshots include opened keys.
- Signature pre-checks outside the lock keep working (read lock).
- `zv open --key new.key --approver-key ap1.key --approver 1` prints a signed open event;
  `zv account-id --key new.key` prints the derived id.
- `/v1/state` and `/v1/accounts/{id}` work for opened accounts.
- e2e: open an account, fund it, it pays, it's frozen; every refusal above over HTTP; restart
  and snapshot replay keep opened accounts and their keys; a passkey and a wallet account opened.

## SDK (`sdk/`)

- WASM: `zv_account_id(key)`, signing the open message for a Key, Wallet or Passkey.
- JS: `Zeptoverse.accountId(keyOrSpec)`, `client.requestOpen({ key })` (the new owner signs),
  `client.approveOpen({ request, key: approverKey, approver })`, `client.open(event)`.
- Tests in headless Chrome: a seed key, a wallet and a passkey each open an account and pay.
