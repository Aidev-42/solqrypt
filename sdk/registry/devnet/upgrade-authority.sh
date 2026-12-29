#!/usr/bin/env bash
# M5.6 P5: upgrade-authority procedures — read-only by default. Prepared, not executed in Phase 0.
#
#   bash sdk/registry/devnet/upgrade-authority.sh show     --keys DIR --intent FILE [--url URL]
#   bash sdk/registry/devnet/upgrade-authority.sh transfer --keys DIR --intent FILE [--url URL] \
#        --new-authority NEW_AUTHORITY_KEYPAIR.json
#
# FILE is the deployment intent (deploy-intent.json). Endpoint, complete genesis hash and endpoint
# host are re-checked against it, and the program must be in state "deployed" (exactly the build,
# with this run's upgrade authority) before anything is shown or changed.
# show      read-only: current upgrade authority, ProgramData address, last deploy slot.
# transfer  hands the upgrade authority to another disposable keypair held by the owner. The new
#           authority must SIGN (its keypair file is required), so the authority can never be sent
#           to an address nobody controls. Phrase:
#           "TRANSFER UPGRADE AUTHORITY OF <ID> TO <NEW> IN <CLUSTER> AT <host>".
# Decision E9: the Devnet program stays upgradeable with a disposable authority. Making it
# immutable (`--final`) is irreversible and is deliberately not offered by any script.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
action="${1:-}"; shift || true
url=""; keys=""; intent=""; new=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --url) url="$2"; shift 2 ;;
        --keys) keys="$2"; shift 2 ;;
        --intent) intent="$2"; shift 2 ;;
        --new-authority) new="$2"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
fail() { echo "REFUSED: $*" >&2; exit 1; }
[[ $action =~ ^(show|transfer)$ ]] || fail "action must be show or transfer"
[[ -n $keys && -f $intent ]] || fail "--keys and --intent are required"
field() { node -e 'const v=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))[process.argv[2]]; if(typeof v!=="string")process.exit(1); console.log(v)' "$intent" "$1"; }
mode="$(field mode)" || fail "malformed intent"
if [[ -z $url && $mode == devnet ]]; then url="https://api.devnet.solana.com"; fi
[[ -n $url ]] || fail "--url is required for a rehearsal intent"
shopt -s nocasematch; [[ $url != *mainnet* ]] || fail "the URL names Mainnet"; shopt -u nocasematch
program="$(field programId)"
report="$(node "$here/recovery.ts" inspect --url "$url" --intent "$intent")" || fail "could not classify the chain state"
state="$(node -e 'console.log(JSON.parse(process.argv[1]).state)' "$report")"
[[ $state == deployed ]] || fail "state is $state, not deployed"
sol() { solana -u "$url" -k "$keys/deployer.json" "$@"; }
case "$action" in
    show)
        sol program show "$program"
        echo "Nothing was changed." ;;
    transfer)
        [[ -f $new && $(stat -c %a "$new") == 600 ]] || fail "--new-authority must be a keypair file with mode 600"
        current="$(solana-keygen pubkey "$keys/upgrade-authority.json")"
        [[ $current == "$(field upgradeAuthority)" ]] || fail "the key directory does not hold this intent's upgrade authority"
        next="$(solana-keygen pubkey "$new")"
        [[ $next != "$current" ]] || fail "the new authority equals the current one"
        [[ -t 0 ]] || fail "approval requires an interactive terminal"
        phrase="$(node "$here/gate.ts" approval-phrase --mode "$mode" --url "$url" --action "TRANSFER UPGRADE AUTHORITY OF $program TO $next")"
        read -r -p "Type exactly: $phrase > " answer
        [[ $answer == "$phrase" ]] || fail "approval phrase not given"
        sol program set-upgrade-authority "$program" \
            --upgrade-authority "$keys/upgrade-authority.json" \
            --new-upgrade-authority "$new" >/dev/null 2>&1 || fail "transfer failed (output withheld)"
        sol program show "$program" ;;
esac
