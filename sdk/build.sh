#!/usr/bin/env bash
# Builds sdk/dist/zeptoverse.js reproducibly: the same source and the same Rust (rust-toolchain.toml)
# give the same bytes on any machine, so anyone can check the published bundle against the source
# (CI does: it rebuilds and fails if sdk/dist differs). The WebAssembly core would otherwise carry
# the build machine's paths (in panic locations), so they're mapped to fixed names.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
# Cargo also hashes the absolute path of the local `zeptoverse` dependency into symbol names,
# which changes the layout. So the core is built from a copy of its sources at one fixed path.
FIXED=/tmp/zeptoverse-reproducible-build
rm -rf "$FIXED"; mkdir -p "$FIXED/service" "$FIXED/sdk"
cp -r "$ROOT/service/src" "$ROOT/service/Cargo.toml" "$ROOT/service/Cargo.lock" "$FIXED/service/"
mkdir -p "$FIXED/sdk/wasm"; cp -r "$ROOT/sdk/wasm/src" "$ROOT/sdk/wasm/Cargo.toml" "$ROOT/sdk/wasm/Cargo.lock" "$FIXED/sdk/wasm/"
cp "$ROOT/rust-toolchain.toml" "$FIXED/"
export RUSTFLAGS="--remap-path-prefix=$FIXED=/zeptoverse --remap-path-prefix=$CARGO_HOME=/cargo"
(cd "$FIXED/sdk/wasm" && CARGO_TARGET_DIR="$ROOT/sdk/wasm/target" cargo build --release --locked -q --target wasm32-unknown-unknown)
rm -rf "$FIXED"
node "$ROOT/sdk/build.mjs"
