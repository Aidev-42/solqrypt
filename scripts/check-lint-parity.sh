#!/usr/bin/env bash
# Verifies the lint policy of every crate.
#
#   * Every crate inherits `[workspace.lints]`, except the crates listed in
#     EXCEPTIONS below.
#   * An exception copies `[workspace.lints.rust]` and `[workspace.lints.clippy]`
#     exactly, with one allowed difference: `unsafe_code = "deny"` instead of
#     `"forbid"`. Anything else fails, so the exception cannot silently grow.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Crates that are allowed to deviate (decision D7, Milestone 2).
EXCEPTIONS=("packages/node")

# Prints the key/value lines of one TOML table, without comments or blank lines.
table() {
  local file="$1" header="$2"
  # Manifests edited on Windows may use CRLF line endings, so strip carriage returns.
  awk -v header="[$header]" '
    { sub(/\r$/, "") }
    $0 == header { in_table = 1; next }
    /^\[/ { in_table = 0 }
    in_table && $0 !~ /^[[:space:]]*(#|$)/ { print }
  ' "$file"
}

is_exception() {
  local candidate="$1" entry
  for entry in "${EXCEPTIONS[@]}"; do
    [ "$entry" = "$candidate" ] && return 0
  done
  return 1
}

status=0

for manifest in packages/*/Cargo.toml; do
  crate="$(dirname "$manifest")"

  if is_exception "$crate"; then
    for group in rust clippy; do
      expected="$(table Cargo.toml "workspace.lints.$group" | grep -v '^unsafe_code' || true)"
      actual="$(table "$manifest" "lints.$group" | grep -v '^unsafe_code' || true)"
      if [ "$expected" != "$actual" ]; then
        echo "ERROR: $manifest [lints.$group] differs from [workspace.lints.$group]" >&2
        diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
        status=1
      fi
    done

    if [ "$(table "$manifest" lints.rust | grep '^unsafe_code' || true)" != 'unsafe_code = "deny"' ]; then
      echo 'ERROR: '"$manifest"' must set unsafe_code = "deny" and nothing else' >&2
      status=1
    fi
  else
    if [ "$(table "$manifest" lints)" != 'workspace = true' ]; then
      echo "ERROR: $manifest must contain [lints] workspace = true" >&2
      status=1
    fi
  fi
done

if [ "$(table Cargo.toml workspace.lints.rust | grep '^unsafe_code' || true)" != 'unsafe_code = "forbid"' ]; then
  echo 'ERROR: [workspace.lints.rust] must keep unsafe_code = "forbid"' >&2
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "OK: lint policy is consistent (exceptions: ${EXCEPTIONS[*]})."
fi
exit "$status"
