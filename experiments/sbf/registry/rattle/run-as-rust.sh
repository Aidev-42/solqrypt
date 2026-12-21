#!/usr/bin/env bash
# Runs registry.rt as ORDINARY RUST (rustc), not with Rattle: the dialect directive is
# removed in a temporary copy, as experiments/rattle/demo.mjs --rust does. This checks the
# model's transcript and assertions, but it is not formal verification and says nothing
# about what the Rattle compiler would prove.
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sed '/^#!\[dialect(Rust)\]$/d' "$src/registry.rt" > "$work/main.rs"
cp "$src/../registry_policy.rs" "$work/registry_policy.rs"
rustc --edition 2021 -O -o "$work/model" "$work/main.rs"
"$work/model" > "$work/output"
diff -u "$src/registry.expected" "$work/output"
echo "registry.rt executed as ordinary Rust; output matches registry.expected."
