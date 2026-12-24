# Zeptoverse — Web4 standalone roadmap

Author: Uncle Ted.

## Mission
Build an independently verifiable, post-quantum-oriented trust and settlement infrastructure for digital assets, banks, payments and compute. Web4 is the vision; Zeptoverse is not an RMI feature, and a compatibility layer for existing financial rails is a practical adoption path rather than claiming to replace Web3 today. A safe decision must be independently checkable; AI may advise, not independently move funds.

## Baseline (2026-12-24)
Reviewed the root README, UPGRADING.md, payguard/README.md, checkout/README.md, snap/README.md and source of the Rust service and session experiment at main f5fe9a87b23ceef6a270d7009e270ab1d79d0d4d. GitHub push workflow succeeded. Prior evidence documented there includes the Lean state-machine invariants, 60,000 Rust/Lean conformance steps, 240,000 reference engine steps, hash-chained durable log and offline WASM verifier, asynchronous standby, hybrid X25519/ML-KEM transport, classical Ed25519/secp256k1/P-256 signatures and passkeys, bounded neural advisor, supplier payment guard and test-only escrow checkout, verified matrix multiplication payment workflow. These are repo-reported measurements, not a new independent rerun or proof that every deployment is secure.

## Priority 0 — cryptographic agility and verified authorization
- Inventory signatures, transport, key roles, messages, deployment fingerprint, replay and archival verification. Keep legacy log verification compatible; new policy must explicitly define permitted algorithms and prevent silent downgrade.
- Review official standards and maintained vetted libraries for ML-DSA and hybrid migration. Build a test-only versioned signature envelope, known-answer tests, negative tests, conformance and cross-language tests; measure size, throughput and CPU overhead. No custom cryptographic primitive. Do not claim quantum-safe transactions merely because transport negotiates hybrid encryption; external chains and signing devices have their own limitations.
- Design key lifecycle, explicit enrollment/rotation/revocation and recovery policies with the independent Lean model. Preserve authorizations, bounded approvals and replay protection. Production security profile should require explicit time units, authenticated private reads, durable checkpoints, rate controls, appropriate encrypted transport; never relax ledger checks.
- Stop and retain prior implementation if replay compatibility or proof obligations fail.

## Priority 1 — integrity, availability, independently checkable reads
- Formalize and test authenticated state roots/receipts, inclusion and non-inclusion semantics, independently persisted checkpoints and robust restoration. Current state reads trust TLS.
- Study quorum/fencing and synchronous replication semantics before implementing high availability: current standby is asynchronous, promotion manual, can lose acknowledged-but-not-replicated events. Compare RPO/RTO, durable latency, throughput, recovery benchmarks, split-brain safety; do not promise distributed consensus absent evidence.
- Verify cryptographic identities and privacy across banking/crypto boundaries. Protect sensitive balances, alerts and metadata; minimize retention. Keep independent app credentials and permissions.

## Priority 2 — customer-ready applications on existing rails
- Bank/supplier-payment pilot: read-only authorized accounting sandbox, supplier identity, exact approval binding, passkey confirmation, alerts, test workflow; account ownership and bank connector are still absent. Add independent replay, human authorization, audit receipts, synthetic success and false-positive measures. No unauthorized bank activity.
- Crypto wallet protection: test-only MetaMask Snap, documented coverage/limits, privacy-preserving lookups, test escrow and independent contract review. No mainnet deployment, live money, asset trading, or marketing as a guarantee.
- Protected checkout prototype: prove escrow hold/cancel/refund invariants independently and reconcile external confirmations. Existing local chain hold contract is not wired into the service; no deployment until rigorous review and explicit authorization.
- Agent/compute economy: existing GPU-check-before-payment prototype is a good starting point. Add an explicitly scoped test-only job manifest, independently verified outputs, budget reservations, approval limits, idempotent settlement intents and receipt replay. Formalize any escrow changes in Lean first. Keep real payment decisions with authorized users.

## Priority 3 — deterministic computation and network
- Keep ephemeral sync separate from money. Approved shader identity, authenticated bounded deltas, sequence/replay checks, recovery snapshots, real device compatibility and deterministic state; existing JSON bandwidth benchmark is not evidence of live latency.
- Fair framed comparisons, p50/p95/p99 latency, CPU, network loss/jitter, drift, recovery and performance at equal correctness. Preserve the ledger's ordered durability path. No assumption of instantaneous communication.

## Operating plan
Every 30 minutes, select one bounded step, test it, record a concise paper-style handoff with baseline and candidate, exact SHA, pinned environment/data, methods, outcomes, limitations, decision and rollback. Each Central day audit and rewrite the prioritized 48-checkpoint list from evidence, not from feature count. Push verified work non-force to main, never deploy, spend, transfer, publish credentials or use real funds without explicit owner authorization. Keep current project independent from WorkBenchQ, RMI and Axiom. A negative result is progress when it is reproducible. No guarantees about continuous compute or monotonic improvement. Security is a property of precise assumptions and tested boundaries, not a label.

## Web-wide adoption and interoperability
Implement a minimal open protocol before requiring adoption of any centralized application. Define independently versioned, canonical receipt and policy envelopes with issuer identity, context, exact action and result commitments, permitted authority, expiry, nonce, revocation status, signature algorithm and version. A receipt proves the specified authority and evidence under its assumptions, not universal truth. Four explicit interfaces: authorize, execute, attest, verify. The verifier must work offline with pinned trust roots and explicit freshness limits; no private keys in web pages, no user tracking. Publish test vectors, negative vectors and interoperability tests. A bank or institution may operate its own node; cross-organization verification uses explicit trust relationships and carefully defined settlement/finality rules, not automatic trust in every node. Start with voluntary adapters to existing payment rails and HTTP/TLS, local reference implementations and test-only receipts. Governance, migration, open licensing and independent implementation are necessary for adoption; do not claim universal adoption or a consensus protocol before tested.

## Daily task list — December 24, Central (current checkpoint)
- [x] Read current repository and audit CI, documented ledger assumptions, payment guard, checkout and wallet warning boundaries.
- [x] First standalone test-only hybrid authorization receipt, Ed25519 + ML-DSA-65 using maintained runtime; 7/7 local tests, 1,000 sign/verify smoke trials; see [experiment handoff](experiments/pq-auth/README.md). No production integration. Main 98f14f11aec67e00937ee223617fcb117e76b9ca.
- [ ] Define protocol test vectors and an independent second implementation; specify canonical encoding, key policy, signature upgrade, expiry and durable nonce semantics; prove authority constraints in Lean and check Rust conformance.
- [ ] Design portable Trust Passport using opt-in scoped, revocable claims and per-service identifiers; recovery without public personal data. No central identity or implicit cross-site tracking.
- [ ] Design embeddable Trust button and Trust Inspector: present exact recipient, intent, authority, expiry, policy and verified versus unverified evidence; local verification, explicit consent and honest failure states. Do not add UI until protocol passes interoperability gates.
- [ ] Prove a test-only supplier invoice/payment-redirection prevention workflow using existing payguard; verify exact approval/recipient, test rejection and receipts independently. Account ownership and bank connectivity remain separate prerequisites.
- [ ] Establish opt-in federated nodes, explicit trust root management, independent offline receipts, cross-implementation test suite, availability/replication and privacy safeguards; do not imply automatic trust or finality.
- [ ] Agent/compute settlement prototype under separately approved test budgets, verifiable job receipts and durable idempotency; no live funds.
- [ ] Commercial model: free open verification and implementation test suite, paid optional managed nodes/integration/audit services. Test value against actual user workflow; no claims about revenue or partnerships.
- [ ] Continue deterministic sync benchmarks as a separate optional layer after safety/authorization correctness.

Refresh this block once each Central day, replacing completed or obsolete items with evidence-backed next steps. Individual half-hour checkpoints select one item, record test/benchmark and commit; carry blockers without guessing or redundant commits.
