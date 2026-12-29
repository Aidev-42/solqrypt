#!/usr/bin/env bash
# M5.6 sBPF v3 build of the key registry. Experimental: LiteSVM and, only after explicit
# approval, Devnet. Never Mainnet: there is no Mainnet network identity in this build.
#
# Pinned inputs (SHA-256 checked): platform-tools v1.59 (PLATFORM_TOOLS), mldsa-native
# v2.1.0, Pinocchio 0.10.2 and its six dependency crates (exact versions of a cargo
# resolution for target sbpfv3-solana-solana with features ["cpi"], no default features).
# Archives come from SQ_ARCHIVES when set, otherwise from static.crates.io / GitHub.
#
# Outputs in target/local-sbf/ (all sBPF v3):
#   registry-v3-localnet.so     acceptance build, network identity 01..01 (LiteSVM, local)
#   registry-v3-devnet.so       network identity = Devnet genesis hash (--cfg sq_network_devnet)
#   registry-v3-altnet.so       diagnostic: network identity A5..A5 (cross-network rejection)
#   registry-v3-guard.so        diagnostic: scratch guard pattern and zeroization check
#   registry-v3-boundprobe.so   diagnostic: reads one byte past the 32 KiB heap (must fault)
set -euo pipefail
cd "$(dirname "$0")"
tools="$(cd "${PLATFORM_TOOLS:?Point PLATFORM_TOOLS at extracted platform-tools v1.59}" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
if [[ $# != 0 ]]; then
    echo "Usage: bash experiments/sbf/registry-v3/build.sh" >&2
    exit 1
fi
fetch() { # file url sha256
    if [[ -n ${SQ_ARCHIVES:-} ]]; then
        cp "$SQ_ARCHIVES/$1" "$out/$1"
    else
        curl --retry 3 -fsSL "$2" -o "$out/$1"
    fi
    echo "$3  $out/$1" | sha256sum -c - >/dev/null
    echo "verified $1"
}
crate() { # name version sha256
    fetch "$1-$2.crate" "https://static.crates.io/crates/$1/$1-$2.crate" "$3"
    tar -xzf "$out/$1-$2.crate" -C "$out"
}
crate pinocchio 0.10.2 c06810dac15a4ef83d3dabdb4f2f22fb39c9adff669cd2781da4f716510a647c
crate solana-account-view 1.0.0 f37ca34c37f92ee341b73d5ce7c8ef5bb38e9a87955b4bd343c63fa18b149215
crate solana-address 2.10.0 eb9545648a9ea12d28272087d8eea2fc98b4eb31195025b28a112174dc3010ab
crate solana-define-syscall 4.0.1 57e5b1c0bc1d4a4d10c88a4100499d954c09d3fecfae4912c1a074dff68b1738
crate solana-define-syscall 5.4.0 8506988b0997022c4f2801985d9c4dccfb18c16e6a38f30390a47d54efeca805
crate solana-instruction-view 1.0.0 60147e4d0a4620013df40bf30a86dd299203ff12fcb8b593cd51014fce0875d8
crate solana-program-error 3.0.1 4f04fa578707b3612b095f0c8e19b66a1233f7c42ca8082fcb3b745afcc0add6
fetch ml.tar.gz https://codeload.github.com/pq-code-package/mldsa-native/tar.gz/refs/tags/v2.1.0 \
    6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f
tar -xzf "$out/ml.tar.gz" -C "$out"
export PATH="$tools/llvm/bin:$PATH"
target=sbpfv3-solana-solana
lib="$out/lib"
mkdir -p "$lib"
# The temporary directory name must not reach the binaries (panic locations): remap it.
rust=("$tools/rust/bin/rustc" --edition=2021 --target "$target" -C opt-level=3 -C panic=abort
    --remap-path-prefix="$out=/sq-build")
dep() { # crate-name source-dir metadata [extra args...]
    local name=$1 dir=$2 meta=$3
    shift 3
    "${rust[@]}" --crate-name "$name" --crate-type rlib -C metadata="$meta" -C extra-filename="-$meta" \
        --cap-lints allow -L "$lib" "$@" "$out/$dir/src/lib.rs" --out-dir "$lib"
}
# Dependency order of the pinned resolution (features as cargo enables them).
dep solana_program_error solana-program-error-3.0.1 pe301
dep solana_define_syscall solana-define-syscall-4.0.1 ds401
dep solana_define_syscall solana-define-syscall-5.4.0 ds540
dep solana_address solana-address-2.10.0 ad2100 --cfg 'feature="error"' --cfg 'feature="syscalls"' \
    --extern solana_define_syscall="$lib/libsolana_define_syscall-ds540.rlib" \
    --extern solana_program_error="$lib/libsolana_program_error-pe301.rlib"
dep solana_account_view solana-account-view-1.0.0 av100 \
    --extern solana_address="$lib/libsolana_address-ad2100.rlib" \
    --extern solana_program_error="$lib/libsolana_program_error-pe301.rlib"
dep solana_instruction_view solana-instruction-view-1.0.0 iv100 --cfg 'feature="cpi"' \
    --extern solana_account_view="$lib/libsolana_account_view-av100.rlib" \
    --extern solana_address="$lib/libsolana_address-ad2100.rlib" \
    --extern solana_define_syscall="$lib/libsolana_define_syscall-ds401.rlib" \
    --extern solana_program_error="$lib/libsolana_program_error-pe301.rlib"
dep pinocchio pinocchio-0.10.2 pin0102 --cfg 'feature="cpi"' \
    --extern solana_account_view="$lib/libsolana_account_view-av100.rlib" \
    --extern solana_address="$lib/libsolana_address-ad2100.rlib" \
    --extern solana_define_syscall="$lib/libsolana_define_syscall-ds401.rlib" \
    --extern solana_instruction_view="$lib/libsolana_instruction_view-iv100.rlib" \
    --extern solana_program_error="$lib/libsolana_program_error-pe301.rlib"

cc() { # object-name [defines...]
    local obj=$1
    shift
    "$tools/llvm/bin/clang" -target sbf -mcpu=v3 "$@" -O3 -ffreestanding -ffile-prefix-map="$out=/sq-build" \
        -isystem "$tools/llvm/sbpf/include" -I "$out/mldsa-native-2.1.0/mldsa" \
        -fvisibility=hidden -ffunction-sections -c precompute_v3.c -o "$out/$obj.o" 2>&1 | tee "$out/clang-$obj.log"
}
cc acceptance
cc guard -DSQK_SCRATCH_GUARD
cc boundprobe -DSQK_HEAP_BOUND_PROBE

dest=../../../target/local-sbf
mkdir -p "$dest"
variant() { # output-name object [rustc cfg args...]
    local name=$1 obj=$2
    shift 2
    "${rust[@]}" --crate-type cdylib -L "$lib" \
        --extern pinocchio="$lib/libpinocchio-pin0102.rlib" -C lto=fat "$@" \
        -C "link-arg=$out/$obj.o" program.rs -o "$out/$name.so" 2>&1 | tee "$out/rust-$name.log"
    if grep -Eiq 'maximum allowed frame|stack offset|stack frame size|overflows|^error' "$out"/clang-*.log "$out/rust-$name.log"; then
        echo "Blocked by compiler diagnostics ($name)" >&2
        exit 2
    fi
    cp "$out/$name.so" "$dest/$name.so"
    sha256sum "$dest/$name.so"
}
variant registry-v3-localnet acceptance
variant registry-v3-devnet acceptance --cfg sq_network_devnet
variant registry-v3-altnet acceptance --cfg network_alt
variant registry-v3-guard guard --cfg sq_scratch_guard
variant registry-v3-boundprobe boundprobe --cfg sq_heap_bound_probe
