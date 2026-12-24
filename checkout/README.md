# checkout

Decides when a buyer's stablecoin payment, held in escrow, goes to the shop or back to the buyer.

**This is a prototype. It drives Coinbase's real escrow contract, tested on a local chain and run
once on Base's public test network with test money. It refuses to connect to a network that holds
real money.**

## Rules

| Situation | What happens |
|---|---|
| Familiar shop, under the daily limit | Paid at once |
| Shop whose refund deposit covers the order | Paid at once |
| First order from an unknown shop | Held until the buyer confirms delivery, or 7 days |
| Over $500 | Held 24 hours |
| Over the buyer's daily limit ($1,000) | Held 24 hours, even with a deposit |

- When several holds apply, the longest wins, so charging more never shortens the wait.
- A hold **pays the shop when it ends** unless someone cancels. The buyer has to cancel in time.
- The buyer or their guardian cancels with a passkey and the buyer gets everything back, no fee.
  Only the buyer can release early; a guardian can only cancel.
- Either of them can use an ML-DSA-65 (post-quantum) key instead of a passkey (`add_buyer_keys`). Its
  signature names the site, because no browser ties it to one. Below, "passkey" means either kind.
- A shop becomes familiar only after an order to it went through a hold and wasn't cancelled.
- A deposit backs a limited total: each instant order uses some of it for 7 days.
- The fee is 0.4% with a 0.5% cap written into the terms the buyer signs. These are test settings,
  not a price decision.
- If this service goes down, the buyer can take the money back once the escrow expires (8 days).
- If this service restarts, it carries on from its log (see below).
- If the network fails, an accepted cancel stays a cancel and is retried. A payment whose answer was
  lost is looked up on the chain, not guessed.
- Every step goes into a hash-chained receipt list.

## Restarts

`Service::create(path, config)` keeps a log on disk; `Service::reopen(path, &mut escrow)` starts again
from it. (`Service::new` keeps everything in memory, for tests and demos.)

- Every step is flushed to disk before money moves or anyone gets an answer. A cancel is on disk
  before the refund is requested, so a crash can't turn it into a payment to the shop.
- Starting again repeats the log, checks the rules and every passkey signature again, and refuses a
  line that was changed, removed or moved, naming its number.
- The next `tick`s ask the escrow about anything unfinished. Money that arrived just before the crash
  becomes an order, or goes back to the buyer if it's too late to open one.
- Buyers get back the time they couldn't cancel in: after an outage they have as long left as when it
  began, and at least an hour if the hold ended during it. A cancel signed before or during
  the outage still works. The extra time stops an hour before the escrow expires. Stops under 10
  minutes don't lengthen a hold that is still running. For this, a running service writes a line to
  the log about every 5 minutes.
- If the disk fails, the service stops acting until it's reopened. Watch `storage_error()`.

## Alerts and a standby

- **Phone alerts.** `svc.set_alerts(Arc::new(Alerts::start("checkout", &cfg)?))`, with the same
  destinations as the Zeptoverse server: ntfy, Pushover, your own webhook or a command. Each
  destination has its own thread and queue. An urgent alert goes out for every held order ("DON'T
  TRUST YET", with the amount, the shop, when the hold ends and why, and a reminder to cancel it
  with the passkey if it wasn't you), and for money that left the escrow without an order. Only
  steps already on disk raise alerts, never `reopen`; an order paid at once raises none.
  `https://` only, and with `pq_only` nothing goes over anything but X25519MLKEM768.
- **A standby copy.** On the leader, serve the log read-only with
  `zv-logship --log orders.log --token token.txt --tls-cert … --tls-key … --pq-only`. On the
  standby, `checkout::store::standby(path, "https://leader:8443", token, true, ca)` gives a copy
  whose `step` fetches new lines and re-checks each one exactly as `reopen` does (the hash chain,
  the rules, every passkey signature) before writing and flushing it. A line that doesn't verify
  stops the copying for good and is never written. To take over, stop the old leader, then call
  `Service::reopen(&standby.promote(), &mut escrow)`.

## The hold contract

`contracts/CheckoutHold.sol` keeps the waiting period on the chain, so a stolen service key can't skip
it. **It is built and tested on a local chain only. The service doesn't use it yet, so the limit about a
stolen key below still stands.**

It takes our key's place as the payment's "operator", the one address Coinbase's escrow lets pay the shop
or refund the buyer. Our key then only sends transactions, which anyone else could send too.

| Action | Who | When |
|---|---|---|
| Put a payment in | Anyone, with the buyer's signature | Until the quote runs out |
| Pay the shop | Anyone | Once the hold has ended |
| Pay the shop early | The buyer's wallet | During the hold |
| Cancel | The buyer's wallet or passkey, or their guardian's passkey | During the hold |
| Take the money back | The buyer's wallet, from Coinbase's contract | After the escrow expires, within 30 days |

- It works out the hold itself: 7 days for a first order from a shop, 24 hours over $500 or over the daily
  limit, otherwise none. It has no owner, can't be changed or paused, and never holds money.
- A passkey can only cancel, never pay a shop. A checkout page that was broken into could name its own
  passkey in the terms, and this way that passkey can only send the money back.
- A shop becomes familiar only once a whole hold has gone by. Paying early doesn't count, unlike in this
  service, so a thief can't buy something small, confirm it, and then buy something big.
- The daily limit fills up with each order and drains evenly over 24 hours, so midnight is no use to
  anyone. Two orders from a familiar shop that together stay under the limit are still paid at once.
- A shop's deposit doesn't shorten a hold, and an outage doesn't lengthen one: the contract can't check
  either.
- Terms it accepts: our token, our fee exactly, at least 12 hours left after the hold to pay the shop, and
  an expiry at most 30 days away.

Measured on the local chain, in gas (Coinbase's contract alone in brackets): pay in 161,000 (119,000),
pay the shop 116,000 (101,000), cancel from a wallet 108,000 or with a passkey 84,000 (98,000), pay in and
pay the shop at once 172,000.

What it doesn't fix: a broken-into checkout page that names its own shop (the buyer has 7 days to notice),
a shop that becomes familiar through tiny honest orders and then cheats, a stolen wallet, and mistakes in the contract itself. It hasn't been audited, and it can't be changed once
it is live, so it needs an outside audit before real money.

## Run it

```bash
cargo run --release --example demo
```

```bash
cargo test --release
```

Against the real contract on a local chain (needs Node):

```bash
npm ci --prefix contracts
```

```bash
cargo test --release --features chain --test chain
```

`examples/testnet.rs` makes two $1 purchases with test money on Base Sepolia, one cancelled and one
released, and checks the balances. Its header says what it needs.

## Checks

- `tests/rules.rs`: 25 tests, covering the rules above, network failures and the model escrow's
  guarantees.
- `tests/restart.rs`: 24 tests. One kills the service before and after each of the 12 escrow calls in
  a run of purchases, with and without a half-written line (48 crashes), restarts it, and checks every
  cent and receipt. One more, in `src/lib.rs`, makes the disk fail.
- `tests/mldsa.rs`: 5 tests on ML-DSA buyers and guardians, alone and mixed with passkeys: cancel, confirm,
  signatures that don't fit, a restart, and that passkeys are written to the log exactly as before.
- `tests/chain.rs`: 8 tests on Coinbase's `AuthCaptureEscrow`, compiled from its source. They cover
  hold, release, cancel, reclaim, a late confirmation, and attacks with a stranger's key, a stolen
  operator key, changed terms and forged signatures. One runs 400 random steps on the contract and
  on the model, and compares every answer and balance. One kills the service with
  `kill -9` 20 times in the middle of payments, then finds every payment ended once and every cent
  accounted for.
- `tests/hold.rs`: 21 tests of the hold contract in front of Coinbase's, with our service's key in the
  attacker's hands. Eleven are attacks: paying the shop a second early, paying twice, refunding without the
  buyer, going straight to Coinbase's contract, changed terms, reused signatures, faked familiarity, split
  orders and midnight, paying with a passkey, calling back in while money moves, and paying in too late.
  One takes 1,500 random steps (`HOLD_STEPS`) and compares every answer and balance with the rules written
  out plainly. The contract was also broken on purpose 41 ways, one rule at a time: the tests notice 38.
  The other three each remove one re-entry lock and change nothing, because a payment's record is cleared
  before money moves and Coinbase's contract has a lock of its own.
- `tests/traces.rs`: the proved Lean machine's traces, replayed as purchases through this service, on
  the model and on Coinbase's contract. All 300 (60,000 steps) pass: 1,630 payments went into escrow,
  871 were released and 532 refunded, and after each the money was where Lean says. 7,069 forged or
  unfunded payments that Lean refused were tried anyway and refused too. CI exports the traces from
  Lean on every push. Eight things broken on purpose were all caught.
- `tests/net.rs`: 4 tests over post-quantum HTTPS.
  - A standby copies, survives its own restart and promotes into a working service with every order
    and receipt.
  - A forged step (right hashes, another key's signature on a cancel) stops it before it's written;
    a wrong token is refused.
  - `kill -9` of the standby mid-copy, 3 times, plus a torn half-line: it recovers to a byte-for-byte
    copy.
  - Held orders raise urgent alerts to the post-quantum receiver, never a classical-only one, and an
    order paid at once raises none.
- `tests/attacks.rs`: 20,000 rounds over 14 strategies (`CHECKOUT_ATTACKS` sets the count). After
  each one, every cent is accounted for and nothing has reached the attacker.
- Ten checks broken on purpose (passkeys, fee cap, who may capture, quoted terms, hold end, both
  expiry checks, familiarity, daily limit) each made a test fail.
- Nine more in the chain adapter and the outage handling, the same way, and 27 in the restart code.

## The public test run

2026-12-22, Base Sepolia, with `examples/testnet.rs`, the escrow Coinbase published and Circle's test
USDC. All four transactions succeeded and used about 0.0000032 test ETH in fees.

| Step | Money moved | Transaction |
|---|---|---|
| Buyer pays | 1.000 into escrow | [0xfcff4a80](https://sepolia.basescan.org/tx/0xfcff4a8094d46e501626f4cdfafdf5817bb84517fcc109c31c5fc4aed8aeb6c3) |
| Buyer cancels | 1.000 back to the buyer | [0x30382413](https://sepolia.basescan.org/tx/0x303824134b7d58e2f9f672e2d4d3ac691df14556a767d00a5b9780e9d6f4c899) |
| Buyer pays again | 1.000 into escrow | [0xbe6d1b34](https://sepolia.basescan.org/tx/0xbe6d1b34911d0d2a26beafe19600308073c1ce0bcb38711117e81d7a64e45919) |
| Buyer confirms delivery | 0.996 to the shop, 0.004 fee | [0xd7f5aab4](https://sepolia.basescan.org/tx/0xd7f5aab43850fe059ff0af46bcf11a44d855289b174dd4fc141a9e3ac9ca09b0) |

## Limits

- The Lean traces check who can move money, where it goes and that it moves once. They don't check
  this service's own hold lengths, which differ from Lean's and aren't proved. Coinbase's contract has no
  holds: until the hold contract is in use, only this service keeps the operator key from releasing early.
- One public run, two purchases. The attack tests and the Lean traces run on a local chain, on the
  same contract compiled from source, with our own test dollar.
- One confirmation counts as final. Each step waits up to 60 seconds, one order at a time.
- The hold rules follow Zeptoverse's idea, but this code is tested against the Lean machine, not proved.
- Someone who steals the service's own key can pay the shop early or refund early. They can't send
  money anywhere else: the buyer's signed terms fix the shop, the fee cap and the expiry.
- Deposits are numbers the operator enters. Nothing checks they exist, and paying refunds out of
  them isn't built.
- If the service comes back less than an hour before an escrow expires, there is no room for extra
  time: the shop is paid at once. After it expires, the buyer is refunded. Extra time only covers this
  service being stopped, not the network or the buyer's phone being down.
- The standby is copied, not synchronous: a step the leader took in its last moments may not have
  reached the standby. Failover is by hand (stop the leader, then promote). With no standby, losing
  the disk loses the log, and buyers then take their money back after 8 days. Someone who can edit the file can cut off its end or change what no passkey signs, such
  as deposits; `log_head()`, kept elsewhere, shows if the end was cut off. `kill -9` was tested, a power
  cut wasn't. The settings are fixed when the log is created.
- Post-quantum keys protect the cancel and the early release. The payment itself doesn't become
  quantum-safe: the buyer's wallet, this service's key and the escrow contract are classical. ML-DSA
  signatures are made with the Rust library; there's no button for them in a browser yet.
- No shop plugin, subscriptions or AI agent budgets yet. Alerts reach a phone through ntfy or
  Pushover, not an app of its own.
- Not audited. Don't use it with real money.
