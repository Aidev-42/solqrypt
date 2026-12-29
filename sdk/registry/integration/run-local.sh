#!/usr/bin/env bash
# M5.6 P4: @solqrypt/registry against a real local Agave validator (Linux or WSL2).
# Local validator only: no Devnet, no Mainnet, no external funding.
#
# Requires:
#   - Agave v4.4.2 (tag commit 1def29ed73e3b6ab84dae0a0df02658b412ae67a), AGAVE_BIN = its bin/;
#   - target/local-sbf/registry-v3-localnet.so built by experiments/sbf/registry-v3/build.sh;
#   - `npm ci && npm run build:node && npm run build` (the scripts import the built packages).
#
# Steps: start a fresh solana-test-validator (temporary ledger); deploy the sBPF v3 localnet
# program with a fresh program keypair (raw CLI output is never stored: Solana CLI can print
# recovery phrases); check the dumped program against the local build; run the requested
# integration script(s) through the real @solana/kit RPC adapter; stop the validator and delete
# the temporary ledger and keypairs.
#
# Modes: acceptance (native backend; acceptance.json), acceptance-wasm (acceptance-wasm.json),
# interop (native/WASM interoperability; interop.json), demo (demo.json), demo-wasm
# (demo-wasm.json), all (every mode, one validator). WASM modes need sdk/typescript/wasm/
# (`npm run build:wasm`); its SHA-256 is recorded in wasm-module.sha256.
#
# Usage: AGAVE_BIN=... bash sdk/registry/integration/run-local.sh EVIDENCE_DIR [MODE]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
bin="${AGAVE_BIN:?Point AGAVE_BIN at the bin/ directory of Agave v4.4.2}"
out="${1:?Usage: run-local.sh EVIDENCE_DIR [MODE]}"
mode="${2:-all}"
[[ "$mode" =~ ^(acceptance|acceptance-wasm|interop|demo|demo-wasm|all)$ ]] || { echo "unknown mode" >&2; exit 1; }
port="${RPC_PORT:-8899}"
faucet_port="${FAUCET_PORT:-9900}"
[[ "$port" =~ ^[1-9][0-9]{0,4}$ && "$faucet_port" =~ ^[1-9][0-9]{0,4}$ ]] || exit 1
url="http://127.0.0.1:$port"
program_so="$root/target/local-sbf/registry-v3-localnet.so"
expected_so_sha256="66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc" # P1 build
if [[ -e "$out" ]]; then
    echo "Use a new evidence directory" >&2
    exit 1
fi
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
keys="$work/keys"
mkdir -p "$keys"
chmod 700 "$work" "$keys"
cleanup() {
    if [[ -n ${validator_pid:-} ]]; then kill "$validator_pid" 2>/dev/null || true; wait "$validator_pid" 2>/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
log() { echo "$*" | tee -a "$out/run.log"; }
sol() { "$bin/solana" -u "$url" "$@"; }

: > "$out/run.log"
"$bin/solana" --version | tee "$out/version.txt"
"$bin/solana-test-validator" --version | tee -a "$out/version.txt"
grep -q "solana-cli 4.4.2 (src:1def29ed" "$out/version.txt" || { log "ERROR: Agave v4.4.2 (src:1def29ed) required"; exit 1; }
grep -q "solana-test-validator 4.4.2 (src:1def29ed" "$out/version.txt" || exit 1
built=$(sha256sum "$program_so" | cut -d' ' -f1)
echo "$built  registry-v3-localnet.so" | tee "$out/binary.sha256"
[[ $built == "$expected_so_sha256" ]] || { log "ERROR: registry-v3-localnet.so differs from the P1 build"; exit 1; }
node --version | tee "$out/node-version.txt"
if [[ $mode == all || $mode == *wasm* || $mode == interop ]]; then
    (cd "$root/sdk/typescript/wasm" && sha256sum solqrypt_wasm.js solqrypt_wasm_bg.wasm) | tee "$out/wasm-module.sha256"
fi

"$bin/solana-test-validator" --reset --ledger "$work/ledger" --rpc-port "$port" --faucet-port "$faucet_port" \
    --quiet > "$work/validator-stdout.log" 2>&1 &
validator_pid=$!
for _ in $(seq 1 120); do
    kill -0 "$validator_pid" 2>/dev/null || { log "ERROR: validator stopped"; exit 1; }
    sol cluster-version >/dev/null 2>&1 && break
    sleep 1
done
kill -0 "$validator_pid"
sol cluster-version | tee "$out/cluster-version.txt"
sol genesis-hash | tee "$out/genesis-hash.txt"
sol feature status B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g | tee "$out/feature-status.txt"
grep -q "B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g | active" "$out/feature-status.txt" \
    || { log "ERROR: SIMD-0500 is not active on this validator"; exit 1; }

# Throw-away deployment keys, only in the temporary directory (deleted on exit).
for k in deployer program; do
    "$bin/solana-keygen" new --no-bip39-passphrase --silent --force -o "$keys/$k.json" >/dev/null 2>&1
done
sol airdrop 100 "$keys/deployer.json" -k "$keys/deployer.json" >/dev/null 2>&1
# Solana CLI may print a recovery phrase on either stream, even on success: discard all raw
# output and record a fixed status line only.
if sol -k "$keys/deployer.json" program deploy --program-id "$keys/program.json" "$program_so" >/dev/null 2>&1; then
    printf '%s\n' 'Deployment succeeded (raw CLI output withheld)' > "$out/deploy.log"
else
    printf '%s\n' 'Deployment failed (raw CLI output withheld)' > "$out/deploy.log"
    log "ERROR: deployment failed"
    exit 1
fi
program=$("$bin/solana-keygen" pubkey "$keys/program.json")
echo "$program" > "$out/program-id.txt"
sol -k "$keys/deployer.json" program show "$program" | tee "$out/program-show.txt"
sol -k "$keys/deployer.json" program dump "$program" "$work/dump.so" >/dev/null 2>&1
dumped=$(sha256sum "$work/dump.so" | cut -d' ' -f1)
echo "dumped $dumped built $built" | tee "$out/program-hash.txt"
[[ $dumped == "$built" ]] || { log "ERROR: deployed program differs from the local build"; exit 1; }
log "deployed registry-v3-localnet.so as $program"

run() { # script output-name backend
    log "running $1 (backend $3)"
    local rc
    set +e
    node "$here/$1" --url "$url" --program "$program" --program-sha256 "$built" --out "$out/$2.json" \
        --backend "$3" --network localnet 2>&1 | tee "$out/$2.log"
    rc=${PIPESTATUS[0]}
    set -e
    log "$1: exit $rc"
    return "$rc"
}
status=0
if [[ $mode == acceptance || $mode == all ]]; then run acceptance.ts acceptance native || status=1; fi
if [[ $mode == acceptance-wasm || $mode == all ]]; then run acceptance.ts acceptance-wasm wasm || status=1; fi
if [[ $mode == interop || $mode == all ]]; then run interop.ts interop native || status=1; fi
if [[ $mode == demo || $mode == all ]]; then run demo.ts demo native || status=1; fi
if [[ $mode == demo-wasm || $mode == all ]]; then run demo.ts demo-wasm wasm || status=1; fi

kill "$validator_pid"; wait "$validator_pid" 2>/dev/null || true; validator_pid=""
log "validator stopped; temporary ledger and keypairs deleted on exit"
# Repository text conventions (.editorconfig): no trailing whitespace, one final newline.
for f in "$out"/*.txt "$out"/*.log; do
    sed -i -e 's/[[:space:]]*$//' "$f"
    printf '%s\n' "$(cat "$f")" > "$f.tmp" && mv "$f.tmp" "$f"
done
exit "$status"
