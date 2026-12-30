#!/usr/bin/env bash
# M5.6 P5: prerequisite detection for the Devnet tooling (Linux or WSL2) — read-only.
#
#   bash sdk/registry/devnet/check-prereqs.sh [KEYS_DIR]
#
# Prints PASS / WARN / FAIL per item; exit code 1 if any FAIL. Makes no network request.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
fails=0
pass() { echo "PASS $*"; }
warn() { echo "WARN $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }

if grep -qi microsoft /proc/version 2>/dev/null; then pass "running in WSL2"; else pass "running on Linux"; fi
if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    [[ ${VERSION_ID:-} == 24.04 ]] && pass "Ubuntu 24.04" || warn "OS ${PRETTY_NAME:-unknown} (tested: Ubuntu 24.04)"
fi
case "$root" in /mnt/*) warn "repository on the Windows file system ($root); clone inside WSL2 for Linux-native node_modules" ;; *) pass "repository on the Linux file system" ;; esac
for tool in git sha256sum od stat; do command -v "$tool" >/dev/null && pass "$tool" || fail "$tool missing"; done
if command -v node >/dev/null; then
    v="$(node --version)"; major="${v#v}"; major="${major%%.*}"
    [[ $major -ge 22 ]] && pass "node $v" || fail "node $v (need ^22.13, ^24 or >=26)"
else fail "node missing"; fi
command -v npm >/dev/null && pass "npm $(npm --version)" || fail "npm missing"
if command -v solana >/dev/null; then
    v="$(solana --version)"
    [[ $v == "solana-cli 4.4.2 (src:1def29ed"* ]] && pass "$v" || warn "$v (validated: 4.4.2 src:1def29ed)"
else fail "Agave CLI (solana) missing: install v4.4.2"; fi
command -v solana-keygen >/dev/null && pass "solana-keygen" || fail "solana-keygen missing"
[[ -d $root/node_modules ]] && pass "npm ci done" || fail "run npm ci"
[[ -f $root/sdk/registry/dist/index.js ]] && pass "packages built" || fail "run npm run build:node && npm run build"
so="$root/target/local-sbf/registry-v3-devnet.so"
if [[ -f $so ]]; then
    sha="$(sha256sum "$so" | cut -d' ' -f1)"
    [[ $sha == a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324 ]] && pass "Devnet build present and reproducible ($sha)" || fail "Devnet build hash $sha differs from the reproducible build"
else fail "Devnet build missing: bash experiments/sbf/registry-v3/build.sh"; fi
if [[ -n ${1:-} ]]; then
    keys="$1"
    [[ -d $keys ]] || fail "keys directory $keys missing"
    case "$(cd "$keys" 2>/dev/null && pwd)" in "$root"*) fail "keys inside the repository" ;; esac
    [[ $(stat -c %a "$keys" 2>/dev/null) == 700 ]] && pass "keys directory mode 700" || fail "keys directory must be mode 700"
    for k in deployer upgrade-authority program-id buffer owner-a relayer owner-b; do
        f="$keys/$k.json"
        if [[ -f $f ]]; then
            [[ $(stat -c %a "$f") == 600 ]] && pass "$k.json mode 600 ($(solana-keygen pubkey "$f" 2>/dev/null))" || fail "$k.json must be mode 600"
        else fail "$k.json missing"; fi
    done
fi
[[ $fails == 0 ]] && echo "All prerequisites met." || echo "$fails prerequisite(s) missing."
exit $(( fails > 0 ))
