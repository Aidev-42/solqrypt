#!/usr/bin/env bash
# Run only in a dedicated trusted upstream checkout with the compiler bootstrapped.
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
cd "${RATTLE_ROOT:?Set RATTLE_ROOT to the upstream rattle/ directory}"
test "$(git rev-parse HEAD)" = 3237c1496bb7566637d2bacf51c67d8c984d4e56
test -x build/rattle
command -v bazel >/dev/null
work=$(mktemp -d "$PWD/solqrypt_XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
pkg=${work##*/}
for name in counter receiver; do
  dir="$work/$name"
  mkdir -p "$dir/src"
  cp "$src/$name.rt" "$dir/src/main.rt"
  if [[ "$name" == counter ]]; then cp "$src/policy.rs" "$dir/src/policy.rs"; fi
  if [[ "$name" == receiver ]]; then cp "$src/receiver.rs" "$dir/src/receiver.rs"; fi
  cat > "$dir/BUILD.bazel" <<'BUILD'
load("//bazel:rules.bzl", "rattle_binary")
rattle_binary(name = "probe", deps = ["//library/std"])
BUILD
  bazel build --define checked=on "//$pkg/$name:probe"
  "bazel-bin/$pkg/$name/probe" > "$dir/output"
done
diff -u "$src/counter.hex" "$work/counter/output"
printf '%s\n' 'receiver: 4 accepted, 112 rejected, 3309 bytes sealed' | diff -u - "$work/receiver/output"
echo 'Rattle targets built and both outputs matched.'
