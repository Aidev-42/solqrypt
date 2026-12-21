#!/usr/bin/env bash
# M5.5 key registry build. Experimental and local only: the outputs are LiteSVM test
# programs, never deployable and never part of a distribution artifact.
#
# Uses the pinned archives, digests and compiler flags of experiments/sbf/build.sh, and
# compiles ../precompute/precompute.c (M5.4.1) unchanged. Outputs in target/local-sbf/:
#   registry-reference.so          sBPF v1, MLD_CONFIG_REDUCE_RAM  (acceptance)
#   registry-candidate.so          sBPF v2, serial FIPS 202        (acceptance)
#   registry-<variant>-altnet.so   --cfg network_alt: network identity A5..A5 (diagnostic,
#                                  used only to show cross-network replay rejection)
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
if [[ $# != 0 ]]; then
    echo "Usage: bash experiments/sbf/registry/build.sh" >&2
    exit 1
fi
fetch pin.crate https://static.crates.io/crates/pinocchio/pinocchio-0.8.4.crate
echo "7c33b58567c11b07749cefbb8320ac023f3387c57807aeb8e3b1262501b6e9f0  $out/pin.crate" | sha256sum -c -
fetch ml.tar.gz https://codeload.github.com/pq-code-package/mldsa-native/tar.gz/refs/tags/v2.1.0
echo "6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f  $out/ml.tar.gz" | sha256sum -c -
tar -xzf "$out/pin.crate" -C "$out"
tar -xzf "$out/ml.tar.gz" -C "$out"
# Same edit as experiments/sbf/build.sh, for the bundled rustc 1.95.
sed -i '/^[ ]*#\[no_mangle\]$/{N;/#\[panic_handler\]/s/.*\n//;}' "$out/pinocchio-0.8.4/src/entrypoint/mod.rs"
export PATH="$tools/llvm/bin:$PATH"
dest=../../../target/local-sbf
mkdir -p "$dest"
for variant in reference candidate; do
    if [[ $variant == reference ]]; then
        target=sbpfv1-solana-solana; cpu=v1; flags=()
    else
        target=sbpfv2-solana-solana; cpu=v2; flags=(-DSQ_SERIAL)
    fi
    dir="$out/$variant"
    mkdir -p "$dir"
    "$tools/llvm/bin/clang" -target sbf -mcpu="$cpu" "${flags[@]}" -O3 -ffreestanding \
        -isystem "$tools/llvm/sbpf/include" -I "$out/mldsa-native-2.1.0/mldsa" \
        -fvisibility=hidden -ffunction-sections -c ../precompute/precompute.c -o "$dir/precompute.o" 2>&1 | tee "$dir/clang.log"
    rust=("$tools/rust/bin/rustc" --edition=2021 --target "$target" -C opt-level=3 -C panic=abort)
    "${rust[@]}" --crate-name pinocchio --crate-type rlib "$out/pinocchio-0.8.4/src/lib.rs" -o "$dir/libpinocchio.rlib"
    for flavor in "" altnet; do
        cfg=()
        [[ $flavor == altnet ]] && cfg=(--cfg network_alt)
        name="registry-$variant${flavor:+-$flavor}"
        "${rust[@]}" --crate-type cdylib --extern "pinocchio=$dir/libpinocchio.rlib" -C lto=fat "${cfg[@]}" \
            -C "link-arg=$dir/precompute.o" program.rs -o "$dir/$name.so" 2>&1 | tee "$dir/rust-$name.log"
        if grep -Eiq 'maximum allowed frame|stack offset|stack frame size|^error' "$dir"/*.log; then
            echo "Blocked by compiler diagnostics ($name)" >&2
            exit 2
        fi
        cp "$dir/$name.so" "$dest/$name.so"
        sha256sum "$dest/$name.so"
    done
done
