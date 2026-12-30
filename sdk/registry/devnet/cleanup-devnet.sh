#!/usr/bin/env bash
# M5.6 P5: Devnet cleanup and interrupted-deployment recovery — read-only by default.
# Prepared, not executed against Devnet in Phase 0.
#
#   bash sdk/registry/devnet/cleanup-devnet.sh plan             --keys DIR --intent FILE [--url URL]
#   bash sdk/registry/devnet/cleanup-devnet.sh recover-evidence --keys DIR --intent FILE --evidence-dir DIR [--url URL]
#   bash sdk/registry/devnet/cleanup-devnet.sh close-buffer     --keys DIR --intent FILE [--url URL] BUFFER_ADDRESS
#   bash sdk/registry/devnet/cleanup-devnet.sh close-program    --keys DIR --intent FILE [--url URL] PROGRAM_ID
#
# FILE is the deployment intent written by deploy-devnet.sh BEFORE anything was sent
# (<evidence-dir>/deploy-intent.json, copy in the key directory as deploy-intent-<ID>-<UTC time>.json): no
# deployment evidence is needed, so an interrupted deployment can always be recovered (F13).
# Every action first re-checks the endpoint (no Mainnet; https, or loopback for a rehearsal
# intent), the complete genesis hash and the endpoint host against the intent, and classifies the
# chain state with recovery.ts (an RPC error is never taken as absence):
#
# plan              read-only: state (not-started, buffer-partial, buffer-complete,
#                   buffer-inconsistent, deployed, foreign), buffer owner/authority/chunks,
#                   program hash and authority, and the safe next step.
# recover-evidence  read-only: the program is deployed with exactly the build but the evidence was
#                   never written (interrupted after the deployment): writes deploy-evidence.json
#                   into the evidence directory; an existing file is never overwritten.
# close-buffer      closes THIS run's buffer only (address = the intent's buffer = buffer.json;
#                   owner loader-v3; authority one of this run's keys); rent to the deployer.
#                   Phrase: "CLOSE BUFFER <ADDRESS> IN <CLUSTER> AT <host>".
# close-program     closes the program and its ProgramData (rent to the deployer). IRREVERSIBLE for
#                   the program ID. Requires state "deployed" and the upgrade authority of the run.
#                   Phrase: "CLOSE PROGRAM <ID> PERMANENTLY IN <CLUSTER> AT <host>".
# Registry accounts are cleaned up by the acceptance scenario itself (CloseRevoked, CloseStage,
# Cancel). This script never runs `--final` and never acts on Mainnet. In a rehearsal intent the
# approval may come from SOLQRYPT_REHEARSAL_APPROVAL.
set -euo pipefail
set -o noclobber
here="$(cd "$(dirname "$0")" && pwd)"
action="${1:-}"; shift || true
url=""; keys=""; intent=""; evidence=""; target=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --url) url="$2"; shift 2 ;;
        --keys) keys="$2"; shift 2 ;;
        --intent) intent="$2"; shift 2 ;;
        --evidence-dir) evidence="$2"; shift 2 ;;
        --*) echo "unknown argument: $1" >&2; exit 2 ;;
        *) target="$1"; shift ;;
    esac
done
fail() { echo "REFUSED: $*" >&2; exit 1; }
[[ $action =~ ^(plan|recover-evidence|close-buffer|close-program)$ ]] || fail "action must be plan, recover-evidence, close-buffer or close-program"
[[ -n $keys && -f $intent ]] || fail "--keys and --intent are required"
field() { node -e 'const v=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))[process.argv[2]]; if(typeof v!=="string")process.exit(1); console.log(v)' "$intent" "$1"; }
mode="$(field mode)" || fail "malformed intent"
if [[ -z $url && $mode == devnet ]]; then url="https://api.devnet.solana.com"; fi
[[ -n $url ]] || fail "--url is required for a rehearsal intent"
shopt -s nocasematch; [[ $url != *mainnet* ]] || fail "the URL names Mainnet"; shopt -u nocasematch
rehearsal=0; [[ $mode == devnet ]] || rehearsal=1
[[ $rehearsal == 1 || -z ${SOLQRYPT_REHEARSAL_APPROVAL:-} ]] || fail "rehearsal approvals are refused for a Devnet intent"
program="$(field programId)"; buffer="$(field buffer)"; deployer="$(field deployer)"; authority="$(field upgradeAuthority)"
pk() { solana-keygen pubkey "$keys/$1.json"; }
[[ "$(pk deployer)" == "$deployer" && "$(pk upgrade-authority)" == "$authority" && "$(pk buffer)" == "$buffer" && "$(pk program-id)" == "$program" ]] \
    || fail "the key directory does not belong to this intent"
inspect() { node "$here/recovery.ts" inspect --url "$url" --intent "$intent"; }
approve() {
    local phrase answer
    phrase="$(node "$here/gate.ts" approval-phrase --mode "$mode" --url "$url" --action "$1")"
    if [[ $rehearsal == 1 && -n ${SOLQRYPT_REHEARSAL_APPROVAL:-} ]]; then
        answer="$SOLQRYPT_REHEARSAL_APPROVAL"
    else
        [[ -t 0 ]] || fail "approval requires an interactive terminal"
        read -r -p "Type exactly: $phrase > " answer
    fi
    [[ $answer == "$phrase" ]] || fail "approval phrase not given"
}
sol() { solana -u "$url" -k "$keys/deployer.json" --commitment finalized "$@"; }
# Re-reads the state until no transaction is settling (at most about 60 s).
settled() {
    local r st
    for _ in $(seq 1 60); do
        r="$(inspect)" || return 1
        st="$(node -e 'console.log(JSON.parse(process.argv[1]).state)' "$r")"
        [[ $st == pending ]] || { echo "$r"; return 0; }
        sleep 1
    done
    return 1
}
report="$(inspect)" || fail "could not classify the chain state (no action taken)"
state="$(node -e 'console.log(JSON.parse(process.argv[1]).state)' "$report")"
case "$action" in
    plan)
        echo "$report"
        case "$state" in
            not-started) echo "next: nothing on-chain; deploy-devnet.sh can start (a new evidence directory is not needed if this one holds only the intent)" ;;
            buffer-partial|buffer-complete) echo "next: resume with deploy-devnet.sh --resume, or close-buffer $buffer" ;;
            buffer-inconsistent) echo "next: close-buffer $buffer (never resumed)" ;;
            deployed) echo "next: recover-evidence if deploy-evidence.json is missing" ;;
            pending) echo "next: wait until the last transaction is finalized, then run plan again" ;;
            foreign) echo "next: none — the addresses hold accounts this run did not create; investigate" ;;
        esac
        echo "Nothing was changed." ;;
    recover-evidence)
        [[ -n $evidence ]] || fail "--evidence-dir is required"
        [[ $state == deployed ]] || fail "state is $state, not deployed"
        [[ ! -e $evidence/deploy-evidence.json ]] || fail "$evidence/deploy-evidence.json exists; existing evidence is preserved"
        mkdir -p "$evidence"
        node "$here/deploy-record.ts" --url "$url" --intent "$intent" --out "$evidence/deploy-evidence.json" ;;
    close-buffer)
        [[ $target == "$buffer" ]] || fail "$target is not this run's buffer ($buffer)"
        auth="$(node -e 'console.log(JSON.parse(process.argv[1]).buffer.authority ?? "")' "$report")"
        if [[ $auth == "$deployer" ]]; then keyfile="$keys/deployer.json"
        elif [[ $auth == "$authority" ]]; then keyfile="$keys/upgrade-authority.json"
        else fail "buffer authority '$auth' is not a key of this run"; fi
        node "$here/recovery.ts" check-close-buffer --url "$url" --intent "$intent" --buffer "$target" --authority "$auth" || exit 1
        approve "CLOSE BUFFER $target"
        sol program close "$target" --recipient "$deployer" --authority "$keyfile" >/dev/null 2>&1 || fail "close failed (output withheld)"
        after="$(settled)" || fail "closed, but the state could not be re-read"
        [[ "$(node -e 'console.log(JSON.parse(process.argv[1]).buffer.exists)' "$after")" == false ]] || fail "the buffer still exists"
        echo "buffer $target closed; rent returned to $deployer" ;;
    close-program)
        [[ $target == "$program" ]] || fail "$target is not the program of this intent"
        [[ $state == deployed ]] || fail "state is $state, not deployed"
        echo "WARNING: closing a program is irreversible for its ID; it can never be redeployed at $program."
        approve "CLOSE PROGRAM $program PERMANENTLY"
        sol program close "$program" --recipient "$deployer" --authority "$keys/upgrade-authority.json" --bypass-warning >/dev/null 2>&1 || fail "close failed (output withheld)"
        echo "program $program closed; rent returned to $deployer" ;;
esac
