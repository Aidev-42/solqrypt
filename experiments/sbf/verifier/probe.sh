#!/usr/bin/env bash
# Build in a fresh directory so cached artifacts cannot hide stack diagnostics.
set -euo pipefail
cd "$(dirname "$0")"
tools="$(cd "${PLATFORM_TOOLS:?Set PLATFORM_TOOLS to the extracted Anza v1.59 directory}" && pwd)"
export PATH="$tools/rust/bin:$tools/llvm/bin:$PATH"
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
cargo build --locked --lib --release --target sbpf-solana-solana --target-dir "$out" 2>&1 | tee "$out/log"
if grep -Eiq 'maximum allowed frame|stack offset|stack frame size|^error:' "$out/log"; then
    echo 'BLOCKED: compiler diagnostics prohibit execution.' >&2
    exit 2
fi
test -s "$out/sbpf-solana-solana/release/solqrypt_sbf_probe.so"
echo 'Compilation check passed. Runtime feasibility remains untested.'
