# payguard

A prototype of the supplier bank-detail fraud guard, built on Zeptoverse's passkey checks.

**The problem.** A fake email says "our bank details have changed". Someone updates the supplier's
record, and the next payment goes to a scammer.

**What payguard does.**

- Reads the supplier list from the accounting system and notices new suppliers and changed bank details.
- Pays at once only to a supplier's confirmed account. A changed or never-paid account, a name that
  looks like another supplier's ("Acrne" for "Acme"), or an account shared with another supplier
  holds the payment.
- A held payment is released only when a named approver confirms that exact payment (amount,
  account, deadline) with a passkey: Face ID, a fingerprint or a PIN. Email replies don't count.
- No answer by the deadline cancels the payment. Time never releases money.
- Refusing cancels it and flags the account, so no supplier can be paid there.
- A supplier can change its own account with a signature from its registered key. That change is
  trusted without a hold: the start of a shared directory of verified accounts.
- Setup steps that could open a back door also need an approver's passkey: adding or removing an
  approver, marking an account as "paid before", and registering a supplier's signing key. Each
  approval names exactly that change (the supplier, the account or key, and a counter), so it can't
  be reused for another one.
- Every step goes into a hash-chained receipt log; editing, removing or reordering an entry is found.
- Everything survives a restart (`store`): each accepted command is saved to a log file and flushed
  to disk before it counts. Opening the log replays every command from the start and checks every
  passkey and supplier signature again, so someone who edits the file and recomputes every hash
  still can't make an approval say something it didn't.

## Try it

```bash
cargo run --release --example demo
```

Check a saved log without changing it:

```bash
cargo run --release --example verify -- payguard.log
```

## The log file

One JSON line per accepted command: `{"seq", "prev", "body", "hash"}`. Line 1 holds the approvers'
passkeys and the hold time. Each hash covers the line's number, the previous line's hash and the
command. Like the Zeptoverse journal: one writer at a time (a file lock), a torn last line from a
crash is dropped on open, and a refused command is never written. `verify` reads the log without
taking the lock or changing it, and reports the last line's hash: keep that somewhere else to spot
a rewrite later.

## Checks

```bash
cargo test --release
```

- `tests/guard.rs`: 20 tests, one per rule above.
- `tests/store.rs`: 10 tests: a restart keeps every supplier, payment and receipt; every command
  kind survives a restart; a refused command isn't written; an edited or removed line is found by
  its line number; a log rewritten with fresh hashes still fails its passkey checks; a torn last
  line is dropped; one writer at a time; `create` won't overwrite; `verify` changes nothing.
- `tests/attacks.rs`: a red army of scammers. Each round changes a supplier's bank details and then
  tries one of 14 ways to get the payment released without the real approver: their own passkey,
  replaying another payment's approval, an approval for a different amount, after the deadline, an
  unregistered approver slot, no user verification, a passkey for another site, adding their own
  approver, a forged supplier signature, waiting out the deadline, a refusal used as an approval,
  a look-alike supplier, marking the scam account as "paid before", and registering their own key
  as the supplier's. `PAYGUARD_ATTACKS` sets the number of rounds (default 20,000). Expect 0
  break-ins. A second test checks the honest owner's confirmation always pays.

Breaking a rule on purpose (no deadline check, a timeout that releases, no passkey check, flags
ignored, an unguarded "paid before" or supplier-key step, a replay that skips signature checks, no
hash check, no chain-position check, a torn line kept, no file lock) makes these tests fail.

## Limits

This is a library with a demo, not a product yet:

- No connector to a real accounting or payment system; `sync` takes the supplier list as data.
- No phone app; the passkey check is real (the same WebAuthn code as Zeptoverse), the alert is not.
- The log is a local file: no standby copy yet, unlike the Zeptoverse journal. Replay time grows
  with the log; there are no snapshots yet.
- Account ownership isn't checked against a bank; an approver registers each supplier's key.
- Look-alike names use simple rules (folded look-alike letters, company suffixes, edit distance ≤ 2),
  not a trained model.
- The rules are tested, not yet proved in Lean.

The plan this follows: "Supplier bank-detail fraud: one-page plan".
