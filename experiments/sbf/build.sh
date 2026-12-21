#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tools="$(cd "${PLATFORM_TOOLS:?Point PLATFORM_TOOLS at extracted v1.59}" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
curl -fsSL https://static.crates.io/crates/pinocchio/pinocchio-0.8.4.crate -o "$out/pin.crate"
echo "7c33b58567c11b07749cefbb8320ac023f3387c57807aeb8e3b1262501b6e9f0  $out/pin.crate" | sha256sum -c -
tar -xzf "$out/pin.crate" -C "$out"
# Rust 1.95 rejects no_mangle on the panic language item. Keep the entrypoint exported.
sed -i '/^[ ]*#\[no_mangle\]$/{N;/#\[panic_handler\]/s/.*\n//;}' "$out/pinocchio-0.8.4/src/entrypoint/mod.rs"
export PATH="$tools/llvm/bin:$PATH"
rust=("$tools/rust/bin/rustc" --edition=2021 --target sbpf-solana-solana -C opt-level=3 -C panic=abort)
"${rust[@]}" --crate-name pinocchio --crate-type rlib "$out/pinocchio-0.8.4/src/lib.rs" -o "$out/libpinocchio.rlib"
"${rust[@]}" --crate-type cdylib --extern "pinocchio=$out/libpinocchio.rlib" stage.rs -o "$out/stage.so"
mkdir -p ../../target/local-sbf
cp "$out/stage.so" ../../target/local-sbf/stage.so
