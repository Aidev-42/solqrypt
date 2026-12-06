#!/usr/bin/env bash
# Fails if handwritten `unsafe` code appears anywhere in the workspace sources.
#
# The Node.js addon (packages/node) is the only crate allowed to use
# `unsafe_code = "deny"` instead of `forbid`, and only because the napi-rs macros
# generate code containing `#[allow(unsafe_code)]`. That exception is safe only
# while no one writes `unsafe` by hand. `deny` already rejects handwritten blocks
# at compile time; this script is a second, independent check that also covers
# attempts to silence the lint.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

status=0

# Code (not comment) occurrences of the `unsafe` keyword or of the lint name.
pattern='(^|[^A-Za-z0-9_"])(unsafe[[:space:]]*(\{|fn|impl|trait|extern)|unsafe_code)'

while IFS= read -r file; do
  # Drop line comments and doc comments before matching.
  if sed -E 's@^[[:space:]]*//.*$@@' "$file" | grep -En "$pattern" >/dev/null; then
    echo "ERROR: handwritten unsafe code or a lint override in $file:" >&2
    sed -E 's@^[[:space:]]*//.*$@@' "$file" | grep -En "$pattern" >&2 || true
    status=1
  fi
done < <(find packages -type f -name '*.rs' -not -path '*/target/*' | sort)

if [ "$status" -eq 0 ]; then
  echo "OK: no handwritten unsafe code in packages/."
fi
exit "$status"
