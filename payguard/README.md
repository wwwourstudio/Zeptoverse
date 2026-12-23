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
- An approver can use an ML-DSA-65 (post-quantum) key instead: `ApproverKey::ml_dsa(&key, site)`, signing
  with `ApproverSig::ml_dsa(&key, site, &message)`. A browser ties a passkey to one site. Nothing does
  that for an ML-DSA key, so its signature names the site, and an approval from one install is worth
  nothing at another. Below, "passkey" means either kind of approver key.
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
keys and the hold time. Each hash covers the line's number, the previous line's hash and the
command. Like the Zeptoverse journal: one writer at a time (a file lock), a torn last line from a
crash is dropped on open, and a refused command is never written. `verify` reads the log without
taking the lock or changing it, and reports the last line's hash: keep that somewhere else to spot
a rewrite later.

## Snapshots, alerts and a standby

- **Snapshots.** `Store::open` writes `payguard.log.snap` every 10,000 lines (`Options::snapshot_every`)
  and starts from the newest one, re-checking signatures only for the lines after it, so a restart
  doesn't slow down as the log grows. Every line's hash chain is still checked. The checks match
  the Zeptoverse journal's:
  - the snapshot's content hash, and the receipt chain inside it;
  - that its first line is this log's (same approvers and settings);
  - that it sits on the log's chain at its line.
  A snapshot that fails its own checks or belongs to another log is ignored, with a warning, and
  the whole log is re-checked. A log that was rewritten or cut short behind a snapshot is refused.
  `Options { full_replay: true, .. }` ignores snapshots, and `verify` always does.
- **Phone alerts.** `store.set_alerts(Arc::new(Alerts::start("payguard", &cfg)?))`, with the same
  destinations as the Zeptoverse server: ntfy, Pushover, your own webhook or a command. Each
  destination has its own thread and queue. Every alert is urgent:
  - a held payment ("DON'T PAY YET");
  - changed bank details;
  - a look-alike name;
  - two suppliers on one account;
  - a payment stopped because the account was refused before.
  Alerts go out only for commands already on disk, never while replaying, and carry no score.
  `https://` only, and with `pq_only` nothing goes over anything but X25519MLKEM768.
- **A standby copy.** On the leader, serve the log read-only with
  `zv-logship --log payguard.log --token token.txt --tls-cert … --tls-key … --pq-only`. On the
  standby, `payguard::store::standby(path, "https://leader:8443", token, true, ca)` gives a copy
  whose `step` fetches new lines and re-checks each one exactly as a restart would (chain, rules,
  every signature) before writing and flushing it. A line that doesn't verify stops the copying for
  good and is never written. To take over, stop the old leader, then call
  `Store::open(&standby.promote())`.

## Checks

```bash
cargo test --release
```

- `tests/guard.rs`: 20 tests, one per rule above.
- `tests/store.rs`: 10 tests: a restart keeps every supplier, payment and receipt; every command
  kind survives a restart; a refused command isn't written; an edited or removed line is found by
  its line number; a log rewritten with fresh hashes still fails its passkey checks; a torn last
  line is dropped; one writer at a time; `create` won't overwrite; `verify` changes nothing.
- `tests/mldsa.rs`: 5 tests on ML-DSA approvers: they release and refuse; seven kinds of signature that
  doesn't fit release nothing; an approver moves from a passkey to ML-DSA; the log and snapshot keep
  the keys and re-check the signatures; a passkey is written to the log exactly as before.
- `tests/snapshot.rs`: 6 tests.
  - A restart starts from the newest snapshot and matches a full replay.
  - An edited, truncated or garbage snapshot is not used.
  - A snapshot of another log is not used.
  - A log rewritten or cut short behind its snapshot is refused.
  - `kill -9` of a writer, 5 times mid-stream, loses no command that `apply` returned for.
  - A log that was just closed can be reopened at once, even while other programs start.
- `tests/net.rs`: 4 tests over post-quantum HTTPS.
  - A standby copies, survives its own restart and promotes into a working store, identical to the
    leader.
  - A forged line (right hashes, wrong passkey signature) stops the standby before it's written; a
    wrong token or an untrusted certificate is refused.
  - `kill -9` of the standby mid-copy, 3 times, plus a torn half-line: it recovers to a byte-for-byte
    copy.
  - Alerts are urgent, reach the post-quantum receiver, never a classical-only one, and carry no
    score; replaying the log sends none.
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
- No phone app. The passkey check is real (the same WebAuthn code as Zeptoverse), and alerts reach a
  phone through ntfy or Pushover, but there's no app of its own to approve from.
- A snapshot is trusted like the machine it's on, like the Zeptoverse journal's. Someone who can
  edit it *and* recompute its content hash and receipt chain can change the state it covers. The
  log itself still can't be changed that way, and `verify` or a full replay re-checks everything.
- The standby is copied, not synchronous: a command the leader acknowledged in its last moments may
  not have reached the standby. Failover is by hand (stop the leader, then promote). The leader
  side re-reads the log file for each page, so a very long log is slow for a standby to catch up on.
- ML-DSA approvals are made with the Rust library. There's no button for them in a browser yet. Suppliers'
  own keys are still Ed25519.
- Account ownership isn't checked against a bank; an approver registers each supplier's key.
- Look-alike names use simple rules (folded look-alike letters, company suffixes, edit distance ≤ 2),
  not a trained model.
- The rules are tested, not yet proved in Lean.

The plan this follows: "Supplier bank-detail fraud: one-page plan".
