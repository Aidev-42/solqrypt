#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tools="$(cd "${PLATFORM_TOOLS:?Point PLATFORM_TOOLS at extracted v1.59}" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
fetch() {
    if [[ -n ${SQ_ARCHIVES:-} ]]; then
        cp "$SQ_ARCHIVES/$1" "$out/$1"
    else
        curl --retry 3 -fsSL "$2" -o "$out/$1"
    fi
}
fetch pin.crate https://static.crates.io/crates/pinocchio/pinocchio-0.8.4.crate
echo "7c33b58567c11b07749cefbb8320ac023f3387c57807aeb8e3b1262501b6e9f0  $out/pin.crate" | sha256sum -c -
tar -xzf "$out/pin.crate" -C "$out"
# Rust 1.95 rejects no_mangle on the panic language item. Keep the entrypoint exported.
sed -i '/^[ ]*#\[no_mangle\]$/{N;/#\[panic_handler\]/s/.*\n//;}' "$out/pinocchio-0.8.4/src/entrypoint/mod.rs"
export PATH="$tools/llvm/bin:$PATH"
target=sbpf-solana-solana
name=stage
extra=()
cpu=v1
flags=()
if (( $# > 1 )); then exit 1; fi
if [[ ${1:-} == --verify || ${1:-} == --candidate ]]; then
    target=sbpfv1-solana-solana
    name=verify
    if [[ $1 == --candidate ]]; then
        target=sbpfv2-solana-solana
        name=candidate
        cpu=v2
        flags=(-DSQ_SERIAL)
    fi
    fetch ml.tar.gz https://codeload.github.com/pq-code-package/mldsa-native/tar.gz/refs/tags/v2.1.0
    echo "6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f  $out/ml.tar.gz" | sha256sum -c -
    tar -xzf "$out/ml.tar.gz" -C "$out"
    "$tools/llvm/bin/clang" -target sbf -mcpu="$cpu" "${flags[@]}" -O3 -ffreestanding \
        -isystem "$tools/llvm/sbpf/include" -I "$out/mldsa-native-2.1.0/mldsa" \
        -fvisibility=hidden -ffunction-sections -c low.c -o "$out/low.o" 2>&1 | tee "$out/clang.log"
    extra=(--cfg local_verify -C lto=fat -C "link-arg=$out/low.o")
elif [[ $# != 0 ]]; then
    echo "Usage: bash build.sh [--verify|--candidate]" >&2
    exit 1
fi
rust=("$tools/rust/bin/rustc" --edition=2021 --target "$target" -C opt-level=3 -C panic=abort)
"${rust[@]}" --crate-name pinocchio --crate-type rlib "$out/pinocchio-0.8.4/src/lib.rs" -o "$out/libpinocchio.rlib"
"${rust[@]}" --crate-type cdylib --extern "pinocchio=$out/libpinocchio.rlib" "${extra[@]}" stage.rs -o "$out/stage.so" 2>&1 | tee "$out/rust.log"
if grep -Eiq 'maximum allowed frame|stack offset|stack frame size|^error:' "$out"/*.log; then
    echo "Blocked by compiler diagnostics" >&2
    exit 2
fi
mkdir -p ../../target/local-sbf
if [[ $name == candidate ]]; then
    # Compare before installing. Never replace the reference verifier.
    SQ_CANDIDATE="$out/stage.so" node compare.mjs
fi
cp "$out/stage.so" "../../target/local-sbf/$name.so"
