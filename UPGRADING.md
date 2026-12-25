# Upgrading dependencies

Zeptoverse replays its log by re-verifying every signature, so a library that changes what it
accepts doesn't just break a build: it can stop an old log from replaying, or accept something it
used to refuse. Every upgrade goes through the same gates.

## What pins what

| Piece | Pinned by | Changes arrive as |
|---|---|---|
| Lean | `lean-toolchain` | a deliberate edit; one version at a time |
| Rust | `rust-toolchain.toml` (1.97.0) | a deliberate edit |
| Rust crates | `service/Cargo.lock`, `sdk/wasm/Cargo.lock`, `--locked` in CI | Dependabot pull requests (weekly) |
| Test tools (ethers, bip322-js, noble-post-quantum) | `sdk/test/eth/package-lock.json`, `sdk/test/btc/package-lock.json`, `sdk/test/pq/package-lock.json` | Dependabot (monthly) |
| MetaMask Snap | `snap/package-lock.json` | Dependabot (monthly) |
| CI actions | version tags | Dependabot (monthly) |

## The gates (all in CI)

1. **Proofs**: the Lean gate and the external audit.
2. **Conformance**: Rust equals the proved Lean machine at every one of 120,000 steps, half of them
   with only post-quantum signatures allowed.
3. **Reference engine**: the indexed engine equals the plain-scan reference on 240,000 random
   steps, with extreme windows and sums past u128.
4. **Crypto known answers** (`tests/kat.rs`, `tests/eth.rs`): RFC 8032 Ed25519 vectors; Ed25519 and
   P-256 vectors made by OpenSSL; secp256k1 vectors made by ethers.js; the BIP-322 spec's own vectors
   and ones made by bip322-js; NIST's ACVP vectors for ML-DSA-65 and more made by noble-post-quantum;
   malleated and degenerate
   signatures that must stay refused.
5. **End to end**, **load and crash** (`scripts/load.sh`), and the **browser SDK** in headless Chrome,
   and the **MetaMask Snap** in MetaMask's simulator.
6. **`cargo deny check`** (advisories, yanked crates, licenses, sources) and **`cargo audit`**.

## How an upgrade went (December 2026)

`cargo audit` found four advisories: `serde_json` (a stack overflow on untrusted JSON, which this
server parses, and a validation skip), `curve25519-dalek` (an AVX-512 arithmetic bug) and
`crypto-bigint` (timing). The fixes needed `ed25519-dalek` 2 → 3 and `k256`/`p256` 0.13 → 0.14.

Most of the API changes were renames, but one changed meaning: `normalize_s()` used to return
`Some` only for a high-s signature, and now always returns the low-s form. Our Ethereum check
"refuse high-s signatures" depended on the old meaning. A mechanical rename would have silently
accepted malleated signatures; `tests/eth.rs` fails on exactly that (checked by planting it). The
check is now `normalize_s() != s`.

After the upgrade every gate passed, and `cargo audit` reports nothing.

## Doing one

```sh
git checkout -b deps-<what>
# edit Cargo.toml (or let Dependabot), then:
cargo build --release --all-targets         # fix API changes; read each one for changed meaning
ZV_VECTORS=../vectors.jsonl cargo test --release
./scripts/e2e.sh && ./scripts/load.sh && ../sdk/test/e2e.sh
cargo deny check && cargo audit
```

Crypto crates are upgraded one at a time, so a behaviour change has one suspect. If a known-answer
test fails, the new version disagrees with an outside reference: stop and find out why before
changing the test.
