#!/usr/bin/env bash
# M5.6 P2 local validator evidence (Linux or WSL2). Local only: no Devnet, no Mainnet.
#
# Requires the pinned Agave release v4.4.2 (tag commit 1def29ed73e3b6ab84dae0a0df02658b412ae67a):
#   https://github.com/anza-xyz/agave/releases/download/v4.4.2/solana-release-x86_64-unknown-linux-gnu.tar.bz2
# extracted, with AGAVE_BIN pointing at its bin/ directory; the registry binaries built by
# ../build.sh and ../../registry/build.sh; Python with solders 0.29.0; the m55-signer tool.
#
# Steps: start a fresh solana-test-validator; record version, genesis hash and the status of
# SIMD-0500 and SIMD-0385; deploy the M5.5 sBPF v1 and v2 binaries (expected: rejected by
# SIMD-0500); close the buffers those failed deployments leave (listed by address); deploy
# the sBPF v3 acceptance binary; compare the dumped program with the local build; run the
# registry workflow over JSON-RPC (validator_workflow.py); stop the validator.
#
# Usage: AGAVE_BIN=... SIGNER=... bash run_local_validator.sh EVIDENCE_DIR [IDENTITIES]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../.." && pwd)"
sbf="$root/target/local-sbf"
bin="${AGAVE_BIN:?Point AGAVE_BIN at the bin/ directory of Agave v4.4.2}"
signer="${SIGNER:?Point SIGNER at the m55-signer binary}"
python="${PYTHON:-python3}"
out="${1:?Usage: run_local_validator.sh EVIDENCE_DIR [IDENTITIES]}"
count="${2:-2}"
port="${RPC_PORT:-8899}"
[[ "$port" =~ ^[1-9][0-9]{0,4}$ && "$port" -lt 65535 ]] || exit 1
url="http://127.0.0.1:$port"
if [[ -e "$out" ]]; then
    echo "Use a new evidence directory" >&2
    exit 1
fi
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
keys="$work/keys"
mkdir -p "$keys"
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
grep -q "solana-test-validator 4.4.2 (src:1def29ed" "$out/version.txt" || exit 1
grep -q "solana-cli 4.4.2 (src:1def29ed" "$out/version.txt" || { log "ERROR: Agave v4.4.2 (src:1def29ed) required"; exit 1; }
(cd "$sbf" && sha256sum registry-v3-localnet.so registry-reference.so registry-candidate.so) | tee "$out/binaries.sha256"

"$bin/solana-test-validator" --reset --ledger "$work/ledger" --rpc-port "$port" --quiet > "$out/validator-stdout.log" 2>&1 &
validator_pid=$!
for _ in $(seq 1 120); do
    kill -0 "$validator_pid" 2>/dev/null || { log "ERROR: validator stopped"; exit 1; }
    sol cluster-version >/dev/null 2>&1 && break
    sleep 1
done
kill -0 "$validator_pid"
sol cluster-version | tee "$out/cluster-version.txt"
sol genesis-hash | tee "$out/genesis-hash.txt"
sol feature status B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL \
    | tee "$out/feature-status.txt"
grep -q "B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g | active" "$out/feature-status.txt" \
    || { log "ERROR: SIMD-0500 is not active on this validator"; exit 1; }

for k in deployer v1 v2 v3; do "$bin/solana-keygen" new --no-bip39-passphrase --silent --force -o "$keys/$k.json" >/dev/null; done
sol airdrop 500 "$keys/deployer.json" -k "$keys/deployer.json" > "$out/airdrop.txt"

deploy() { # name keypair binary
    # Solana CLI may print a recovery phrase on either stream, even on success.
    # Discard all raw output. Emit only fixed status strings, never captured text.
    local rc=0
    local reason="Deployment failed (raw CLI output withheld)"
    if sol -k "$keys/deployer.json" program deploy --program-id "$keys/$2.json" "$3" 2>&1 |
        awk 'index($0, "Detected sbpf_version required by the executable which are not enabled") {
            seen = 1
        } END { if (seen) print "Detected sbpf_version required by the executable which are not enabled" }' \
        > "$out/deploy-$1.log"; then
        printf '%s\n' 'Deployment succeeded (raw CLI output withheld)' > "$out/deploy-$1.log"
    else
        local statuses=("${PIPESTATUS[@]}")
        rc=${statuses[0]}
        if [[ ${statuses[1]} != 0 ]]; then
            log "ERROR: deployment log filter failed"
            exit 1
        fi
        if [[ ! -s "$out/deploy-$1.log" ]]; then
            printf '%s\n' "$reason" > "$out/deploy-$1.log"
        fi
    fi
    echo "$rc" > "$out/deploy-$1.exit"
    log "deploy $1 ($(basename "$3")): exit $rc"
}
deploy m55-sbpf-v1 v1 "$sbf/registry-reference.so"
deploy m55-sbpf-v2 v2 "$sbf/registry-candidate.so"
for name in m55-sbpf-v1 m55-sbpf-v2; do
    if [[ $(cat "$out/deploy-$name.exit") == 0 ]] || ! grep -q "Detected sbpf_version required by the executable which are not enabled" "$out/deploy-$name.log"; then
        log "ERROR: $name was not rejected by SIMD-0500"
        exit 1
    fi
done
log "SIMD-0500 enforced: both legacy binaries rejected"
# Close exactly the buffers left by the two rejected deployments (listed, then closed by address).
sol -k "$keys/deployer.json" program show --buffers | tee "$out/buffers-before.txt"
grep -oE '^[1-9A-HJ-NP-Za-km-z]{32,44} ' "$out/buffers-before.txt" | tr -d ' ' > "$out/buffers-closed.txt" || true
[[ $(wc -l < "$out/buffers-closed.txt") == 2 ]] || { log "ERROR: expected exactly 2 buffers from the rejected deployments"; exit 1; }
while read -r buffer; do
    sol -k "$keys/deployer.json" program close "$buffer" --recipient "$keys/deployer.json" >> "$out/buffers-close.log" 2>&1
done < "$out/buffers-closed.txt"
sol -k "$keys/deployer.json" program show --buffers | tee "$out/buffers-after.txt"
if grep -qE '^[1-9A-HJ-NP-Za-km-z]{32,44} ' "$out/buffers-after.txt"; then log "ERROR: buffers remain"; exit 1; fi
log "closed the 2 buffers left by the rejected deployments: $(paste -sd' ' "$out/buffers-closed.txt")"

deploy registry-v3 v3 "$sbf/registry-v3-localnet.so"
[[ $(cat "$out/deploy-registry-v3.exit") == 0 ]] || { log "ERROR: v3 deployment failed"; exit 1; }
program=$("$bin/solana-keygen" pubkey "$keys/v3.json")
echo "$program" > "$out/program-id.txt"
sol -k "$keys/deployer.json" program show "$program" | tee "$out/program-show.txt"
sol program dump "$program" "$work/dump.so" > /dev/null
dumped=$(sha256sum "$work/dump.so" | cut -d' ' -f1)
built=$(sha256sum "$sbf/registry-v3-localnet.so" | cut -d' ' -f1)
echo "dumped $dumped built $built" | tee "$out/program-hash.txt"
[[ $dumped == "$built" ]] || { log "ERROR: deployed program differs from the local build"; exit 1; }

"$python" -B "$here/validator_workflow.py" "$url" "$program" "$signer" "$out/workflow.json" "$count" | tee "$out/workflow-summary.json"
log "local validator evidence complete"
# Repository text conventions (.editorconfig): no trailing whitespace, one final newline.
for f in "$out"/*; do
    sed -i -e 's/[[:space:]]*$//' "$f"
    printf '%s\n' "$(cat "$f")" > "$f.tmp" && mv "$f.tmp" "$f"
done
