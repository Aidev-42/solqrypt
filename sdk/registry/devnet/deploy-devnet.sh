#!/usr/bin/env bash
# M5.6 P5: deploy the reproducible Devnet build of the registry program — STATE-CHANGING.
# Run by the owner, on the owner's machine (Linux or WSL2), only after separate approval.
#
#   bash sdk/registry/devnet/deploy-devnet.sh --keys ~/.config/solqrypt-devnet/<run> \
#     --preflight preflight.json --evidence-dir <DIR> [--url https://api.devnet.solana.com] \
#     [--resume] [--rehearsal-devnet-elf]
#
# Gates (each must pass; any failure stops before anything is sent):
#   1. Agave CLI v4.4.2 (the release validated locally; override only with SOLQRYPT_ALLOW_CLI).
#   2. URL: no "mainnet", https (loopback only with --rehearsal-devnet-elf), no credentials.
#   3. Genesis hash (complete) = Devnet EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
#      (rehearsal: a local validator; Devnet, Mainnet and testnet refused).
#   4. Binary: target/local-sbf/registry-v3-devnet.so, SHA-256 = reproducible Devnet build,
#      ELF e_flags = 3 (sBPF v3); the localnet build is refused.
#   5. Keys: deployer, upgrade-authority, program-id, buffer, owner-a, relayer, owner-b keypairs,
#      mode 600, in a mode-700 directory outside the repository.
#   6. Preflight: purpose "deploy", ready, same mode, endpoint host, genesis, binary, program ID
#      and all four role addresses; a valid UTC timestamp, not in the future, at most 60 minutes
#      old (gate.ts check-preflight).
#   7. Chain state, read at finalized (an RPC error is never taken as absence): a first
#      deployment needs no buffer and no program at the run's addresses; --resume needs this
#      run's deployment intent and a buffer of this run whose written chunks all equal the build.
#   8. Approval: the operator types "DEPLOY <PROGRAM_ID> IN DEVNET AT <host>" (or "RESUME DEPLOY
#      …"), bound to the action, the cluster and the endpoint.
# Before anything is sent, the deployment intent (public data: mode, endpoint host, genesis,
# program ID, buffer, deployer, upgrade authority, binary) is written to the evidence directory
# and next to the keys, so an interrupted deployment can be recovered without deployment evidence
# (cleanup-devnet.sh). Then: solana program deploy with the owner's buffer keypair (so the CLI
# never generates a buffer key or prints a recovery phrase), --max-len = binary size, finalized
# commitment; only "Program Id:" and "Signature:" lines of the CLI output are kept. Afterwards
# the program is dumped and its hash compared with the build, and the public deployment evidence
# is written (never overwriting an existing file). Never runs --final, never closes anything.
#
# --rehearsal-devnet-elf: the same script against a local validator (loopback URL, non-public
# genesis), deploying the actual Devnet build. The approval may then come from
# SOLQRYPT_REHEARSAL_APPROVAL, and the interruption hooks used by the recovery tests are
# honoured: SOLQRYPT_TEST_STOP_AFTER_INTENT=1 (stop after the intent), SOLQRYPT_TEST_STOP_AFTER_DEPLOY=1
# (stop after a successful deployment, before the evidence). Hooks are refused outside rehearsal.
set -euo pipefail
# F17: evidence files are created exclusively; ">" never replaces an existing file.
set -o noclobber
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
CLI_VERSION="solana-cli 4.4.2 (src:1def29ed"

url="https://api.devnet.solana.com"
keys=""
preflight=""
evidence=""
mode="devnet"
resume=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --url) url="$2"; shift 2 ;;
        --keys) keys="$2"; shift 2 ;;
        --preflight) preflight="$2"; shift 2 ;;
        --evidence-dir) evidence="$2"; shift 2 ;;
        --resume) resume=1; shift ;;
        --rehearsal-devnet-elf) mode="rehearsal-devnet-elf"; shift ;;
        --rehearsal-localnet) echo "REFUSED: deploy-devnet.sh deploys the Devnet build only; use --rehearsal-devnet-elf" >&2; exit 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
fail() { echo "REFUSED: $*" >&2; exit 1; }
step() { echo "== $*"; }
gate() { node "$here/gate.ts" "$@"; }
# Read-only commands that need a default signer use the deployer key (nothing is signed).
solk() { solana -u "$url" -k "$keys/deployer.json" "$@"; }
rehearsal=0
[[ $mode == devnet ]] || rehearsal=1
if [[ $rehearsal == 0 && ( -n ${SOLQRYPT_TEST_STOP_AFTER_INTENT:-} || -n ${SOLQRYPT_TEST_STOP_AFTER_DEPLOY:-} || -n ${SOLQRYPT_REHEARSAL_APPROVAL:-} ) ]]; then
    fail "test hooks and rehearsal approvals are refused outside a rehearsal"
fi
so="$root/target/local-sbf/registry-v3-devnet.so"
[[ -z ${SOLQRYPT_DEVNET_SO:-} || $rehearsal == 1 ]] || fail "SOLQRYPT_DEVNET_SO is a rehearsal-only override"
so="${SOLQRYPT_DEVNET_SO:-$so}"

[[ -n $keys && -n $preflight && -n $evidence ]] || fail "--keys, --preflight and --evidence-dir are required"
if [[ $resume == 0 ]]; then
    [[ ! -e $evidence ]] || fail "use a new evidence directory (or --resume an interrupted deployment)"
else
    [[ -f $evidence/deploy-intent.json ]] || fail "--resume needs the evidence directory of the interrupted deployment"
    [[ ! -e $evidence/deploy-evidence.json ]] || fail "this deployment already has evidence"
fi

step "1 Agave CLI"
command -v solana >/dev/null && command -v solana-keygen >/dev/null || fail "Agave CLI not on PATH"
version="$(solana --version)"
if [[ $version != "$CLI_VERSION"* && -z ${SOLQRYPT_ALLOW_CLI:-} ]]; then
    fail "expected $CLI_VERSION…, found $version (set SOLQRYPT_ALLOW_CLI=1 to accept another release; record why)"
fi
echo "$version"

step "2 URL"
shopt -s nocasematch
[[ $url != *mainnet* ]] || fail "the URL names Mainnet"
shopt -u nocasematch
[[ $url != *@* ]] || fail "credentials in the URL are not accepted"
host="$(node -e 'console.log(new URL(process.argv[1]).host)' "$url")"
hostname="$(node -e 'console.log(new URL(process.argv[1]).hostname)' "$url")"
if [[ $rehearsal == 1 ]]; then
    [[ $hostname == 127.0.0.1 || $hostname == localhost ]] || fail "rehearsal requires a loopback URL"
else
    [[ $url == https://* ]] || fail "Devnet requires an https URL"
fi

step "3 genesis hash"
genesis="$(solana -u "$url" genesis-hash)" || fail "could not read the genesis hash"
gate check-genesis --mode "$mode" --genesis "$genesis" || exit 1
echo "$genesis"

step "4 binary"
[[ -f $so ]] || fail "missing $so (bash experiments/sbf/registry-v3/build.sh)"
sha="$(sha256sum "$so" | cut -d' ' -f1)"
[[ $sha != "66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc" ]] || fail "this is the localnet build; it is never deployed to Devnet"
[[ $sha == "a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324" ]] || fail "SHA-256 $sha differs from the reproducible Devnet build"
flags="$(od -An -t u4 -j 48 -N 4 "$so" | tr -d ' ')"
[[ $flags == 3 ]] || fail "ELF e_flags $flags, expected 3 (sBPF v3)"
size="$(stat -c %s "$so")"
echo "$sha  $(basename "$so") ($size bytes, sBPF v3)"

step "5 keys"
case "$(cd "$keys" && pwd)" in "$root"*) fail "keypairs must live outside the repository" ;; esac
[[ $(stat -c %a "$keys") == 700 ]] || fail "$keys must have mode 700"
for k in deployer upgrade-authority program-id buffer owner-a relayer owner-b; do
    f="$keys/$k.json"
    [[ -f $f ]] || fail "missing $f (run new-identities.sh)"
    [[ $(stat -c %a "$f") == 600 ]] || fail "$f must have mode 600"
done
pk() { solana-keygen pubkey "$keys/$1.json"; }
deployer="$(pk deployer)"; authority="$(pk upgrade-authority)"; program="$(pk program-id)"; buffer="$(pk buffer)"
echo "deployer $deployer; upgrade authority $authority; program $program; buffer $buffer"

step "6 preflight"
gate check-preflight --preflight "$preflight" --purpose deploy --mode "$mode" --url "$url" \
    --genesis "$genesis" --sha256 "$sha" --program-id "$program" --deployer "$deployer" \
    --owner-a "$(pk owner-a)" --relayer "$(pk relayer)" --owner-b "$(pk owner-b)" || exit 1

step "7 chain state"
intent_new="$(mktemp)"
trap 'rm -f "$intent_new"' EXIT
node -e '
const [file, mode, host, genesis, program, buffer, deployer, authority, sha, size] = process.argv.slice(1);
require("fs").writeFileSync(file, JSON.stringify({
  tool: "solqrypt-devnet-deploy-intent", version: 1, time: new Date().toISOString(), mode,
  endpointHost: host, genesisHash: genesis, programId: program, buffer, deployer,
  upgradeAuthority: authority, binarySha256: sha, binaryBytes: Number(size),
}, null, 2) + "\n");' "$intent_new" "$mode" "$host" "$genesis" "$program" "$buffer" "$deployer" "$authority" "$sha" "$size"
if [[ $resume == 1 ]]; then
    node -e '
const [a, b] = process.argv.slice(1).map((f) => JSON.parse(require("fs").readFileSync(f, "utf8")));
const keys = ["mode","endpointHost","genesisHash","programId","buffer","deployer","upgradeAuthority","binarySha256","binaryBytes"];
const d = keys.filter((k) => a[k] !== b[k]);
if (d.length) { console.error(`REFUSED: the recorded intent differs in ${d.join(", ")}`); process.exit(1); }' \
        "$evidence/deploy-intent.json" "$intent_new"
    node "$here/recovery.ts" check-resume --url "$url" --intent "$evidence/deploy-intent.json" || exit 1
    action="RESUME DEPLOY $program"
else
    state="$(node "$here/recovery.ts" inspect --url "$url" --intent "$intent_new" | node -e 'let s="";process.stdin.on("data",(c)=>s+=c).on("end",()=>console.log(JSON.parse(s).state))')" \
        || fail "could not read the chain state (RPC error; absence not confirmed)"
    [[ $state == not-started ]] || fail "chain state is $state: a first deployment needs no buffer and no program (see cleanup-devnet.sh plan)"
    action="DEPLOY $program"
fi

step "8 approval"
phrase="$(gate approval-phrase --mode "$mode" --url "$url" --action "$action")"
echo "About to deploy $(basename "$so") ($sha) as $program"
echo "  cluster $mode at $host (genesis $genesis), upgrade authority $authority, fee payer $deployer, buffer $buffer"
if [[ $rehearsal == 1 && -n ${SOLQRYPT_REHEARSAL_APPROVAL:-} ]]; then
    answer="$SOLQRYPT_REHEARSAL_APPROVAL"
else
    [[ -t 0 ]] || fail "approval requires an interactive terminal"
    read -r -p "Type exactly: $phrase > " answer
fi
[[ $answer == "$phrase" ]] || fail "approval phrase not given"

mkdir -p "$evidence" || fail "cannot create the evidence directory $evidence"
[[ -d $evidence && -w $evidence ]] || fail "evidence directory $evidence is not a writable directory"
if [[ $resume == 0 ]]; then
    # Exclusive creation (noclobber): an existing intent or evidence file is never replaced.
    cat "$intent_new" > "$evidence/deploy-intent.json"
    keycopy="$keys/deploy-intent-$program-$(date -u +%Y%m%dT%H%M%SZ).json"
    cat "$intent_new" > "$keycopy"
    chmod 600 "$keycopy"
else
    n=1; while [[ -e $evidence/deploy-resume-$n.json ]]; do n=$((n + 1)); done
    cat "$intent_new" > "$evidence/deploy-resume-$n.json"
fi
echo "deployment intent recorded in $evidence/deploy-intent.json"
if [[ $rehearsal == 1 && -n ${SOLQRYPT_TEST_STOP_AFTER_INTENT:-} ]]; then
    echo "TEST HOOK: stopped after the intent" >&2; exit 3
fi
# Deployer balance before (read-only JSON-RPC getBalance at finalized), for the cost record.
balance_before=""
if [[ $resume == 0 ]]; then
    balance_before="$(node -e 'fetch(process.argv[1],{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"getBalance",params:[process.argv[2],{commitment:"finalized"}]})}).then(r=>r.json()).then(j=>{if(j.result===undefined)process.exit(1);console.log(j.result.value)})' "$url" "$deployer")" \
        || fail "could not read the deployer balance"
fi

step "deploy"
set +e
solana -u "$url" --commitment finalized program deploy \
    --keypair "$keys/deployer.json" \
    --program-id "$keys/program-id.json" \
    --upgrade-authority "$keys/upgrade-authority.json" \
    --buffer "$keys/buffer.json" \
    --max-len "$size" \
    "$so" 2>&1 | grep --line-buffered -E '^(Program Id|Signature): [1-9A-HJ-NP-Za-km-z]{32,90}$' >> "$evidence/deploy-cli-whitelisted.txt"
statuses=("${PIPESTATUS[@]}")
set -e
if [[ ${statuses[0]} != 0 ]]; then
    echo "Deployment failed (raw CLI output withheld). Inspect and recover with:" >&2
    echo "  bash sdk/registry/devnet/cleanup-devnet.sh plan --keys $keys --intent $evidence/deploy-intent.json" >&2
    exit 1
fi
if [[ $rehearsal == 1 && -n ${SOLQRYPT_TEST_STOP_AFTER_DEPLOY:-} ]]; then
    echo "TEST HOOK: stopped after the deployment, before the evidence" >&2; exit 3
fi
grep -q "^Program Id: $program$" "$evidence/deploy-cli-whitelisted.txt" || fail "CLI did not report the expected program ID"
signatures="$(sed -n 's/^Signature: //p' "$evidence/deploy-cli-whitelisted.txt" | paste -sd, -)"

step "verify"
solk program dump "$program" "$evidence/dumped.so" >/dev/null 2>&1
dumped="$(sha256sum "$evidence/dumped.so" | cut -d' ' -f1)"
rm -f "$evidence/dumped.so"
[[ $dumped == "$sha" ]] || fail "deployed program $dumped differs from the build $sha"
solk program show "$program" --output json > "$evidence/program-show.json"
extra=()
[[ -z $balance_before ]] || extra=(--balance-before "$balance_before")
node "$here/deploy-record.ts" --url "$url" --intent "$evidence/deploy-intent.json" \
    --signatures "$signatures" --out "$evidence/deploy-evidence.json" "${extra[@]}"
echo "$sha  deployed=$dumped" > "$evidence/program-hash.txt"
echo "Deployed $program; evidence in $evidence. Next: preflight --purpose accept, then acceptance-devnet.ts."
