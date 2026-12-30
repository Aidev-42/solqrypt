#!/usr/bin/env bash
# M6.3 private developer preview. Two fresh, loopback-only validators; no real wallets.
set -euo pipefail
set -o noclobber
umask 077

root="$(cd "$(dirname "$0")/.." && pwd)"
p2="$(realpath "${1:?P2 evidence directory required}")"
out="${2:?new output directory required}"
manifest_hash="${3:?P2 manifest SHA-256 required}"
p2_tree="${4:?P2 source tree required}"
test "$#" -eq 4
[[ "$manifest_hash" =~ ^[a-f0-9]{64}$ && "$p2_tree" =~ ^[a-f0-9]{40}$ ]]
bin="$(realpath "${AGAVE_BIN:?Agave bin directory required}")"
export npm_execpath="${npm_execpath:?absolute npm CLI required}"
export npm_config_offline=true npm_config_audit=false npm_config_fund=false CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
unset NODE_PATH NODE_OPTIONS NODE_USE_ENV_PROXY HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
cd "$root"
so="$root/target/local-sbf/registry-v3-localnet.so"
hash="66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc"
printf '%s  %s\n' "$hash" "$so" | sha256sum -c -
printf '%s  %s\n' "$manifest_hash" "$p2/bundle/preview-manifest.json" | sha256sum -c -
test ! -e "$out"
test ! -L "$out"
out="$(realpath -m "$out")"
case "$out/" in "$root/"*) echo "STOP: evidence must be outside source checkout"; exit 1 ;; esac
mkdir -m 700 "$out"
"$bin/solana" --version | tee "$out/cli-version.txt"
"$bin/solana-test-validator" --version | tee "$out/validator-version.txt"
grep -Fq 'solana-cli 4.4.2 (src:1def29ed' "$out/cli-version.txt"
grep -Fq 'solana-test-validator 4.4.2 (src:1def29ed' "$out/validator-version.txt"
# Refuse rather than start on defaults if the pinned binary lacks explicit bind support.
"$bin/solana-test-validator" --help > "$out/validator-help.txt"
grep -Fq -- '--bind-address' "$out/validator-help.txt"

run_mode() (
    set -euo pipefail
    local mode="$1" port="$2" faucet="$3"
    local url="http://127.0.0.1:$port"
    local evidence="$out/$mode"
    mkdir -m 700 "$evidence"
    local work
    work="$(mktemp -d "$out/.temp-$mode-XXXXXXXX")"
    local validator_pid=""
    cleanup() {
        local rc=$?
        if [[ -n "$validator_pid" ]]; then
            kill "$validator_pid" 2>/dev/null || true
            wait "$validator_pid" 2>/dev/null || true
        fi
        # The path is created by mktemp above, never a path supplied by a caller.
        if [[ "$work" == "$out"/.temp-"$mode"-* && -d "$work" && ! -L "$work" ]]; then
            rm -rf -- "$work"
        else
            echo "STOP: refusing unexpected cleanup path" >&2
            exit 1
        fi
        test ! -e "$work" || exit 1
        printf '%s\n' 'Temporary validator ledger, keys and consumer removed.' > "$evidence/cleanup.txt"
        exit "$rc"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    mkdir -m 700 "$work/consumer" "$work/keys"

    # No validator is running for this mode during the offline crypto example.
    node "$root/scripts/prepare-developer-preview-consumer.mjs" "$p2" "$mode" "$work/consumer" "$manifest_hash" "$p2_tree" |
        tee "$evidence/install.log"
    (cd "$work/consumer"; node crypto.mjs "$mode") | tee "$evidence/crypto.json"

    # Refuse occupied TCP ports; never silently connect to a preexisting server.
    python3 -I - "$port" "$faucet" <<'PY'
import socket, sys
ports = [int(sys.argv[1]), int(sys.argv[1]) + 1, int(sys.argv[2])]
sockets = []
try:
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sockets.append(sock)
        sock.bind(("127.0.0.1", port))
finally:
    for sock in sockets:
        sock.close()
PY

    local keys="$work/keys"
    for role in deployer program; do
        "$bin/solana-keygen" new --no-bip39-passphrase --silent -o "$keys/$role.json" >/dev/null 2>&1
    done
    # Explicit, temporary CLI configuration; never change the user's global config.
    cat > "$work/cli.yml" <<YAML
---
json_rpc_url: "$url"
websocket_url: "ws://127.0.0.1:$((port + 1))"
keypair_path: "$keys/deployer.json"
address_labels: {}
commitment: confirmed
YAML
    sol() { "$bin/solana" --config "$work/cli.yml" --url "$url" --keypair "$keys/deployer.json" "$@"; }

    "$bin/solana-test-validator" --bind-address 127.0.0.1 --reset --ledger "$work/ledger" \
        --rpc-port "$port" --faucet-port "$faucet" --quiet > "$work/validator.log" 2>&1 &
    validator_pid=$!
    local ready=0
    for _ in $(seq 1 120); do
        kill -0 "$validator_pid" 2>/dev/null || { echo "STOP: local validator exited"; exit 1; }
        if sol cluster-version >/dev/null 2>&1; then ready=1; break; fi
        sleep 1
    done
    test "$ready" -eq 1
    kill -0 "$validator_pid"
    local genesis
    genesis="$(sol genesis-hash)"
    [[ "$genesis" =~ ^[1-9A-HJ-NP-Za-km-z]{32,44}$ ]]
    case "$genesis" in
        EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG|5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d|4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY)
            echo "STOP: public cluster genesis"; exit 1 ;;
    esac
    printf '%s\n' "$genesis" > "$evidence/genesis-hash.txt"
    sol feature status B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g > "$evidence/feature-status.txt"
    grep -Fq 'B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g | active' "$evidence/feature-status.txt"

    # Only the owned, freshly created validator's local test faucet and program.
    test "$(sol genesis-hash)" = "$genesis"
    sol airdrop 100 "$keys/deployer.json" >/dev/null 2>&1
    test "$(sol genesis-hash)" = "$genesis"
    if ! sol program deploy --program-id "$keys/program.json" "$so" >/dev/null 2>&1; then
        echo "STOP: disposable local deployment failed (raw CLI output withheld)"
        exit 1
    fi
    local program
    program="$("$bin/solana-keygen" pubkey "$keys/program.json")"
    printf '%s\n' "$program" > "$evidence/program-id.txt"
    sol program show "$program" > "$evidence/program-show.txt"
    sol program dump "$program" "$work/dump.so" >/dev/null 2>&1
    printf '%s  %s\n' "$hash" "$work/dump.so" | sha256sum -c - >/dev/null
    printf '%s\n' "$hash" > "$evidence/program-sha256.txt"
    echo "PASS $mode: fresh loopback validator, pinned local program"

    (cd "$work/consumer"; timeout 600 node registry.mjs "$mode" "$url" "$program" "$hash" "$genesis" "$evidence/registry.json") |
        tee "$evidence/registry.log"
    test -s "$evidence/registry.json"
    test "$(sol genesis-hash)" = "$genesis"
    printf '%s  %s\n' "$hash" "$so" | sha256sum -c -
    echo "PASS $mode: installed-consumer lifecycle"
)
run_mode wasm 18899 19900
run_mode native 18999 19901
test "$(cat "$out/wasm/program-id.txt")" != "$(cat "$out/native/program-id.txt")"

# Assert only the selected evidence, not raw CLI output or secret material.
python3 -I - "$out" "$manifest_hash" <<'PY'
import json, pathlib, sys, re
root = pathlib.Path(sys.argv[1])
reports = []
for mode, runtime in (("wasm", "wasm"), ("native", "node-native")):
    p = root / mode
    crypto = json.loads((p / "crypto.json").read_text())
    registry = json.loads((p / "registry.json").read_text())
    assert crypto["runtime"] == registry["runtime"] == runtime
    assert crypto["verified"] is True and crypto["changedMessageRejected"] is True
    assert crypto["signatureBytes"] == 3309 and crypto["publicKeyBytes"] == 1952
    assert registry["cluster"] == "localnet"
    assert registry["commitment"] == "confirmed"
    assert registry["programId"] == (p / "program-id.txt").read_text().strip()
    assert registry["genesisHash"] == (p / "genesis-hash.txt").read_text().strip()
    assert registry["programSha256"] == (p / "program-sha256.txt").read_text().strip()
    assert registry["final"] == {
        "identityStatus": "revoked", "sequence": "3", "counter": "1",
        "keyAndPrecomputeClosed": True, "stagesClosed": True,
    }
    steps = registry["steps"]
    assert [s["step"] for s in steps[:5]] == ["enroll", "create-counter", "increment", "revoke", "close-revoked"]
    assert [steps[i]["nonce"] for i in (0, 2, 3)] == ["0", "1", "2"]
    assert all(steps[i]["outcome"] == "confirmed" for i in (0, 2, 3))
    assert all(steps[i]["observation"]["status"] == "observed" for i in (0, 2, 3))
    assert steps[2]["observation"]["counter"] == "1"
    assert int(steps[4]["netRentRecoveredLamports"]) > 0
    assert (p / "cleanup.txt").is_file()
    for name in ("crypto.json", "registry.json", "registry.log", "program-show.txt"):
        text = (p / name).read_text()
        assert not re.search(r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]|seed phrase|recovery phrase|mnemonic|BEGIN [A-Z ]*PRIVATE KEY", text, re.I)
    reports.append({"runtime": runtime, "programId": registry["programId"], "crypto": "pass", "registry": "pass", "cleanup": "pass"})
assert not any(root.glob(".temp-*"))
with (root / "p3-results.json").open("x") as f:
    json.dump({"manifestHash": sys.argv[2], "reports": reports}, f, indent=2)
    f.write("\n")
print("PASS two independent installed-consumer local workflows")
PY
