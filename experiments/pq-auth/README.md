# Hybrid Web4 authorization receipt — test-only checkpoint

Author: Uncle Ted.

Uses standardized ML-DSA-65 ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and Ed25519 via maintained [Node crypto](https://nodejs.org/api/crypto.html), no custom primitives. Both signatures are required over the same domain-separated canonical test intent. No existing money ledger, keys, network, deployment, or real transactions changed.

Run `node --test experiments/pq-auth/receipt.test.mjs` with Node 24.6+ and a runtime supporting ML-DSA. Actual Node v24.24.0 OpenSSL 3.5.10: 7/7 tests passed, including tampered authorization fields, wrong independently pinned context, wrong key, missing/altered signatures, unknown versions/fields, expiry, bounded in-memory replay gate. Two signature bytes: 64 + 3309. Local 1,000 receipt smoke measure: median sign 1.035 ms, p95 3.366 ms, p99 4.718 ms; median verify 0.489 ms, p95 1.076 ms, p99 2.051 ms. Serialized test receipt 5,085 bytes. Local single CPU environment, no network, no ledger persistence, no interoperability benchmark. Sign/verify use fresh local test keys and a fixed authorization. Timings are indicative, not production guarantees.

Limitations: digest values only bind external facts if trusted application validates the referenced artifacts; no actual transaction authority, settlement, identity enrollment or key lifecycle. Callers must independently pin exact intent and keys; verification of a signature does not enforce a business policy. Replay cache in-memory, expires with authorization, not restart or multi-node safe. No known-answer vectors or independent cryptographic audit yet; Node API support does not establish FIPS-validated deployment. No claim of quantum-proof security. Existing ledger signatures remain classical.

Next: independent standards-based implementation and test vectors, durable nonce/expiry/key-version policies with formal Lean invariants; versioned verified receipt framing and independent verifier; measure real overhead and backward compatibility without modifying existing service or any live payment path. Code and tests on main e9050bdc18405164591326b7a46d158551c106c0.
