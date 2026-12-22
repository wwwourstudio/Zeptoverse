# checkout

Decides when a buyer's stablecoin payment, held in escrow, goes to the shop or back to the buyer.

**This is a prototype. It runs against a model escrow with test money. It has not touched a
blockchain, a testnet or a real escrow contract.**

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
- A shop becomes familiar only after an order to it went through a hold and wasn't cancelled.
- A deposit backs a limited total: each instant order uses some of it for 7 days.
- The fee is 0.4% with a 0.5% cap written into the terms the buyer signs. These are test settings,
  not a price decision.
- If this service goes down, the buyer can take the money back once the escrow expires (8 days).
- Every step goes into a hash-chained receipt list.

## Run it

```bash
cargo run --release --example demo
```

```bash
cargo test --release
```

## Checks

- `tests/rules.rs`: 19 tests, covering the rules above and the model escrow's guarantees.
- `tests/attacks.rs`: 20,000 rounds over 14 strategies (`CHECKOUT_ATTACKS` sets the count). After
  each one, every cent is accounted for and nothing has reached the attacker.
- Ten checks broken on purpose (passkeys, fee cap, who may capture, quoted terms, hold end, both
  expiry checks, familiarity, daily limit) each made a test fail.

## Limits

- `ModelEscrow` is written from the general shape of Coinbase's Commerce Payments Protocol, not from
  its contract code. A real adapter implements the `Escrow` trait and must be tested on a testnet.
- The hold rules follow Zeptoverse's, but this code is not covered by the Lean proofs, and the Lean
  traces have not been run against it.
- Someone who steals the service's own key can pay the shop early or refund early. They can't send
  money anywhere else: the buyer's signed terms fix the shop, the fee cap and the expiry.
- Deposits are numbers the operator enters. Nothing checks they exist, and paying refunds out of
  them isn't built.
- State is in memory: a restart loses it. No phone alerts, shop plugin, subscriptions or AI agent
  budgets yet.
- Not audited. Don't use it with real money.
