#!/usr/bin/env bash
# Builds and runs registry.rt with the real Rattle compiler (checked build), following
# experiments/rattle/check-rattle.sh. Run only in a dedicated trusted upstream checkout
# with the compiler bootstrapped (rattle/README.md) and Bazel installed.
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
cd "${RATTLE_ROOT:?Set RATTLE_ROOT to the upstream rattle/ directory}"
test "$(git rev-parse HEAD)" = 3237c1496bb7566637d2bacf51c67d8c984d4e56
test -x build/rattle || { echo "BLOCKED: build/rattle is missing (bootstrap the compiler first)" >&2; exit 3; }
command -v bazel >/dev/null || { echo "BLOCKED: bazel is not installed" >&2; exit 3; }
work=$(mktemp -d "$PWD/solqrypt_registry_XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
pkg=${work##*/}
mkdir -p "$work/src"
cp "$src/registry.rt" "$work/src/main.rt"
cp "$src/../registry_policy.rs" "$work/src/registry_policy.rs"
cat > "$work/BUILD.bazel" <<'BUILD'
load("//bazel:rules.bzl", "rattle_binary")
rattle_binary(name = "probe", deps = ["//library/std"])
BUILD
bazel build --define checked=on "//$pkg:probe"
"bazel-bin/$pkg/probe" > "$work/output"
diff -u "$src/registry.expected" "$work/output"
echo "Rattle target built and output matched registry.expected."
