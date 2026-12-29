#!/usr/bin/env bash
# M5.6 P5: full rehearsal of the Devnet tooling on a LOCAL validator (Linux or WSL2).
# Nothing here contacts Devnet or Mainnet: the validator is solana-test-validator on loopback,
# every keypair is a throw-away file in a temporary directory (deleted on exit), and SOL comes
# from the local validator's own faucet.
#
#   AGAVE_BIN=/path/to/solana-release/bin bash sdk/registry/devnet/rehearse-local.sh EVIDENCE_DIR
#
# Part A, the actual Devnet build with Devnet-domain messages (mode rehearsal-devnet-elf; F11):
#   identities; deploy preflight; gate refusals of deploy-devnet.sh; an interruption after the
#   intent (state not-started); a deployment killed during the upload, inspected and resumed
#   (F13); acceptance preflight; acceptance D1–D8 with the native and with the WASM backend on
#   that same program; D8 re-verification (single-program topology); public reports.
# Part B, recovery (F13): a deployment killed during the upload and its buffer closed (rent
#   returned); a deployment stopped after success but before its evidence, recovered with
#   recover-evidence, and a second recovery refused (existing evidence preserved).
# Part C, refusals before any write (F12): acceptance against an undeployed program and with a
#   wrong approval phrase; no balance changes.
# Part D, evidence verification (F14): verify-evidence fails on empty and on mismatched evidence.
# Part E, the P4 configuration (mode rehearsal-localnet): the localnet build deployed separately,
#   acceptance with localnet-domain messages, verified as an explicit two-program rehearsal.
# Part F, binding and preservation (F16, F17): the report refuses a verification record of
#   other files; acceptance and verification refuse existing outputs, which stay unchanged.
# Part G, final operational checks: outputs in a missing directory or under a file are refused
#   before anything is sent; an acceptance killed (SIGKILL) during the enrollment leaves every
#   confirmed signature in its reserved evidence file; evidence whose step labels were swapped
#   between enrollment and increment transactions fails verification.
# Part H, fail closed (F-R4-03): the signature journal or the evidence snapshot starts failing
#   once the first transaction of the enrollment is confirmed; nothing is broadcast after the
#   failure, and recover-signatures reconciles every recorded signature. After a journal failure
#   recovery reports evidence completeness NOT ESTABLISHED (exit 3) while still reconciling every
#   readable signature; the never-broadcast signature stays expired-inclusion-unknown (never
#   concluded as not landed). After a snapshot failure the journal is complete (COMPLETE, exit 0).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
bin="${AGAVE_BIN:?Point AGAVE_BIN at the bin/ directory of Agave v4.4.2}"
out="${1:?Usage: rehearse-local.sh EVIDENCE_DIR}"
[[ ! -e $out ]] || { echo "Use a new evidence directory" >&2; exit 1; }
mkdir -p "$out"; out="$(cd "$out" && pwd)"
export PATH="$bin:$PATH"
url="http://127.0.0.1:${RPC_PORT:-8899}"
work="$(mktemp -d)"; chmod 700 "$work"
cleanup() {
    if [[ -n ${validator_pid:-} ]]; then kill "$validator_pid" 2>/dev/null || true; wait "$validator_pid" 2>/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
status=0
log() { echo "$*" | tee -a "$out/rehearsal.log"; }
check() { # name condition-command...
    local name="$1"; shift
    if "$@"; then log "PASS $name"; else log "FAIL $name"; status=1; fi
}
expect_refusal() { # name command...
    local name="$1"; shift
    if "$@" > "$out/refusal-$name.log" 2>&1; then log "FAIL gate $name: not refused"; status=1; return 0; fi
    if grep -q REFUSED "$out/refusal-$name.log"; then
        log "PASS gate $name refused: $(grep REFUSED "$out/refusal-$name.log" | head -1)"
    else
        log "FAIL gate $name: unexpected failure"; status=1
    fi
}
: > "$out/rehearsal.log"
solana --version | tee "$out/version.txt"

# The test validator keeps only ~10,000 shreds of history by default; D8 re-fetches every
# transaction of the run, so the history is kept for the whole rehearsal.
solana-test-validator --reset --ledger "$work/ledger" --rpc-port "${RPC_PORT:-8899}" --faucet-port "${FAUCET_PORT:-9900}" \
    --limit-ledger-size 50000000 --quiet > /dev/null 2>&1 &
validator_pid=$!
for _ in $(seq 1 120); do solana -u "$url" cluster-version >/dev/null 2>&1 && break; sleep 1; done
solana -u "$url" genesis-hash | tee "$out/genesis-hash.txt"

new_run() { # run-id → creates keys in $work/keys/<run-id>, funds the paying roles locally
    SOLQRYPT_DEVNET_KEYS="$work/keys" bash "$here/new-identities.sh" "$1" > "$out/new-identities-$1.log" 2>&1
    cp "$work/keys/$1/public-addresses.json" "$out/public-addresses-$1.json"
    local k="$work/keys/$1"
    for role in deployer owner-a relayer owner-b; do
        # Local validator faucet only; the fee-payer flag is required by the CLI.
        solana -u "$url" -k "$k/$role.json" airdrop 10 "$(solana-keygen pubkey "$k/$role.json")" --commitment finalized > /dev/null
    done
}
pkof() { solana-keygen pubkey "$work/keys/$1/$2.json"; }
preflight() { # run-id purpose out [extra...]
    local r="$1" purpose="$2" file="$3"; shift 3
    node "$here/preflight.ts" --rehearsal-devnet-elf --purpose "$purpose" --url "$url" \
        --program-id "$(pkof "$r" program-id)" --deployer "$(pkof "$r" deployer)" \
        --owner-a "$(pkof "$r" owner-a)" --relayer "$(pkof "$r" relayer)" --owner-b "$(pkof "$r" owner-b)" \
        --out "$file" "$@"
}
deploy() { # run-id evidence-dir [extra...]  (approval phrase for this run supplied)
    local r="$1" ev="$2"; shift 2
    local action="DEPLOY"
    [[ " $* " != *" --resume "* ]] || action="RESUME DEPLOY"
    SOLQRYPT_REHEARSAL_APPROVAL="$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "$action $(pkof "$r" program-id)")" \
        bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --keys "$work/keys/$r" \
        --preflight "$out/preflight-deploy-$r.json" --evidence-dir "$ev" "$@"
}
plan_state() { # run-id intent → state
    bash "$here/cleanup-devnet.sh" plan --url "$url" --keys "$work/keys/$1" --intent "$2" > "$out/plan-$1-$3.log" 2>&1
    node -e 'const t=require("fs").readFileSync(process.argv[1],"utf8"); const j=JSON.parse(t.slice(t.indexOf("{"), t.lastIndexOf("}")+1)); console.log(j.state)' "$out/plan-$1-$3.log"
}
kill_during_upload() { # run-id evidence-dir → starts a deployment and kills the CLI once the buffer exists
    local r="$1" ev="$2" buffer
    buffer="$(pkof "$r" buffer)"
    deploy "$r" "$ev" > "$out/deploy-killed-$r.log" 2>&1 &
    local dpid=$!
    for _ in $(seq 1 600); do
        if solana -u "$url" -k "$work/keys/$r/deployer.json" account "$buffer" >/dev/null 2>&1; then
            pkill -KILL -f "program deploy --keypair $work/keys/$r/deployer.json" || true
            break
        fi
        sleep 0.1
    done
    wait "$dpid" || true
    # Wait for the interrupted state to settle (plan reports "pending" until it is finalized).
    for _ in $(seq 1 120); do
        [[ "$(plan_state "$r" "$ev/deploy-intent.json" settle)" != pending ]] && break
        sleep 0.5
    done
}
accept() { # run-id backend out-name [extra...]
    local r="$1" backend="$2" name="$3"; shift 3
    local program; program="$(pkof A program-id)"
    node "$here/acceptance-devnet.ts" --rehearsal-devnet-elf --url "$url" --program "$program" \
        --approve "$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "RUN ACCEPTANCE ON $program")" \
        --owner-a "$work/keys/$r/owner-a.json" --relayer "$work/keys/$r/relayer.json" \
        --owner-b "$work/keys/$r/owner-b.json" --allow-landed-failures --backend "$backend" \
        --out "$out/$name.json" "$@"
}

# ------------------------------------------------------------------ Part A: Devnet-ELF run
log "== Part A: actual Devnet build, Devnet-domain messages (rehearsal-devnet-elf)"
new_run A
preflight A deploy "$out/preflight-deploy-A.json" | tee "$out/preflight-deploy-A.log"
check "deploy preflight ready (all roles, funded, program ID unused)" \
    node -e 'const p=require(process.argv[1]); process.exit(p.ready===true && p.purpose==="deploy" && p.programIdState==="unused" ? 0 : 1)' "$out/preflight-deploy-A.json"
preflight A info "$out/preflight-info-A.json" > /dev/null
k="$work/keys/A"
cp "$out/preflight-deploy-A.json" "$work/stale.json"
node -e 'const f=process.argv[1]; const p=JSON.parse(require("fs").readFileSync(f)); p.time=new Date(Date.now()-61*60000).toISOString(); require("fs").writeFileSync(f, JSON.stringify(p))' "$work/stale.json"
cp "$out/preflight-deploy-A.json" "$work/future.json"
node -e 'const f=process.argv[1]; const p=JSON.parse(require("fs").readFileSync(f)); p.time=new Date(Date.now()+10*60000).toISOString(); require("fs").writeFileSync(f, JSON.stringify(p))' "$work/future.json"
args=(--keys "$k" --evidence-dir "$work/never")
expect_refusal mainnet-url bash "$here/deploy-devnet.sh" --url https://api.mainnet.solana.com --preflight "$out/preflight-deploy-A.json" "${args[@]}"
expect_refusal localnet-binary env SOLQRYPT_DEVNET_SO="$root/target/local-sbf/registry-v3-localnet.so" bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --preflight "$out/preflight-deploy-A.json" "${args[@]}"
expect_refusal localnet-mode bash "$here/deploy-devnet.sh" --rehearsal-localnet --url "$url" --preflight "$out/preflight-deploy-A.json" "${args[@]}"
expect_refusal devnet-mode-on-local bash "$here/deploy-devnet.sh" --url "$url" --preflight "$out/preflight-deploy-A.json" "${args[@]}"
expect_refusal hook-outside-rehearsal env SOLQRYPT_TEST_STOP_AFTER_DEPLOY=1 bash "$here/deploy-devnet.sh" --url https://api.devnet.solana.com --preflight "$out/preflight-deploy-A.json" "${args[@]}"
expect_refusal informational-preflight bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --preflight "$out/preflight-info-A.json" "${args[@]}"
expect_refusal stale-preflight bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --preflight "$work/stale.json" "${args[@]}"
expect_refusal future-preflight bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --preflight "$work/future.json" "${args[@]}"
expect_refusal other-endpoint bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "http://localhost:${RPC_PORT:-8899}" --preflight "$out/preflight-deploy-A.json" "${args[@]}"
expect_refusal no-approval bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --preflight "$out/preflight-deploy-A.json" "${args[@]}" < /dev/null
expect_refusal approval-for-devnet env SOLQRYPT_REHEARSAL_APPROVAL="DEPLOY $(pkof A program-id) IN DEVNET AT api.devnet.solana.com" bash "$here/deploy-devnet.sh" --rehearsal-devnet-elf --url "$url" --preflight "$out/preflight-deploy-A.json" "${args[@]}"
check "no gate refusal sent anything (program ID and buffer still unused)" \
    bash -c "! solana -u '$url' -k '$k/deployer.json' account '$(pkof A program-id)' >/dev/null 2>&1 && ! solana -u '$url' -k '$k/deployer.json' account '$(pkof A buffer)' >/dev/null 2>&1"

log "-- interruption 1: stopped after the intent"
set +e; SOLQRYPT_TEST_STOP_AFTER_INTENT=1 deploy A "$out/deploy-A-intent-only" > "$out/deploy-A-intent-only.log" 2>&1; rc=$?; set -e
check "stopped after the intent (exit 3), intent written before anything was sent" test "$rc" = 3 -a -f "$out/deploy-A-intent-only/deploy-intent.json"
check "state after interruption 1 is not-started" test "$(plan_state A "$out/deploy-A-intent-only/deploy-intent.json" 1)" = not-started

log "-- interruption 2: killed during the upload, then resumed"
kill_during_upload A "$out/deploy-A"
stateA="$(plan_state A "$out/deploy-A/deploy-intent.json" 2)"
log "state after the kill: $stateA"
check "state after interruption 2 is resumable (buffer-partial or buffer-complete)" bash -c "[[ $stateA == buffer-partial || $stateA == buffer-complete ]]"
check "a new deployment over the interrupted one is refused" bash -c "! bash '$here/deploy-devnet.sh' --rehearsal-devnet-elf --url '$url' --keys '$k' --preflight '$out/preflight-deploy-A.json' --evidence-dir '$work/again' > '$out/refusal-redeploy.log' 2>&1 && grep -q 'chain state is' '$out/refusal-redeploy.log'"
deploy A "$out/deploy-A" --resume > "$out/deploy-A-resume.log" 2>&1 || { log "FAIL resumed deployment A"; status=1; }
check "resumed deployment recorded with evidence" test -f "$out/deploy-A/deploy-evidence.json"
check "state after the resume is deployed" test "$(plan_state A "$out/deploy-A/deploy-intent.json" 3)" = deployed

preflight A accept "$out/preflight-accept-A.json" > "$out/preflight-accept-A.log"
check "acceptance preflight ready (exactly this build deployed)" \
    node -e 'const p=require(process.argv[1]); process.exit(p.ready===true && p.programIdState==="deployed-with-this-build" ? 0 : 1)' "$out/preflight-accept-A.json"

log "-- acceptance D1–D8 on the Devnet build: native backend"
set +e
accept A native evidence-devnet-elf-native 2>&1 | tee "$out/acceptance-native.log"; [[ ${PIPESTATUS[0]} == 0 ]] || status=1
log "-- acceptance D1–D8 on the Devnet build: WASM backend (second set of owners)"
new_run W
accept W wasm evidence-devnet-elf-wasm 2>&1 | tee "$out/acceptance-wasm.log"; [[ ${PIPESTATUS[0]} == 0 ]] || status=1
for b in native wasm; do
    node "$here/verify-evidence.ts" --url "$url" --evidence "$out/evidence-devnet-elf-$b.json" \
        --deploy "$out/deploy-A/deploy-evidence.json" --out "$out/verification-devnet-elf-$b.json" 2>&1 | tee "$out/verification-devnet-elf-$b.log"
    [[ ${PIPESTATUS[0]} == 0 ]] || status=1
    node "$here/report-devnet.ts" --evidence "$out/evidence-devnet-elf-$b.json" --deploy "$out/deploy-A/deploy-evidence.json" \
        --verification "$out/verification-devnet-elf-$b.json" > "$out/DEVNET-EVIDENCE-rehearsal-devnet-elf-$b.md" || status=1
done
set -e
check "single-program topology for both backends" bash -c "grep -q 'single-program' '$out/verification-devnet-elf-native.log' && grep -q 'single-program' '$out/verification-devnet-elf-wasm.log'"

# ------------------------------------------------------------------ Part B: recovery
log "== Part B: recovery of interrupted deployments"
new_run C
preflight C deploy "$out/preflight-deploy-C.json" > /dev/null
kill_during_upload C "$out/deploy-C"
stateC="$(plan_state C "$out/deploy-C/deploy-intent.json" 1)"
log "state after the kill: $stateC"
check "killed deployment C is resumable or closable" bash -c "[[ $stateC == buffer-partial || $stateC == buffer-complete ]]"
before="$(solana -u "$url" balance "$(pkof C deployer)" --lamports | cut -d' ' -f1)"
expect_refusal close-other-buffer env SOLQRYPT_REHEARSAL_APPROVAL=x bash "$here/cleanup-devnet.sh" close-buffer --url "$url" --keys "$work/keys/C" --intent "$out/deploy-C/deploy-intent.json" "$(pkof A buffer)"
expect_refusal close-buffer-wrong-phrase env SOLQRYPT_REHEARSAL_APPROVAL="CLOSE BUFFER $(pkof C buffer)" bash "$here/cleanup-devnet.sh" close-buffer --url "$url" --keys "$work/keys/C" --intent "$out/deploy-C/deploy-intent.json" "$(pkof C buffer)"
SOLQRYPT_REHEARSAL_APPROVAL="$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "CLOSE BUFFER $(pkof C buffer)")" \
    bash "$here/cleanup-devnet.sh" close-buffer --url "$url" --keys "$work/keys/C" --intent "$out/deploy-C/deploy-intent.json" "$(pkof C buffer)" > "$out/close-buffer-C.log" 2>&1 \
    || { log "FAIL close-buffer C"; status=1; }
after="$(solana -u "$url" balance "$(pkof C deployer)" --lamports | cut -d' ' -f1)"
log "deployer C: $before → $after lamports after closing the buffer"
stateC2="$(plan_state C "$out/deploy-C/deploy-intent.json" 2)"
check "buffer closed, rent returned, state back to not-started" bash -c "[[ $after -gt $before && $stateC2 == not-started ]]"

new_run D
preflight D deploy "$out/preflight-deploy-D.json" > /dev/null
set +e; SOLQRYPT_TEST_STOP_AFTER_DEPLOY=1 deploy D "$out/deploy-D" > "$out/deploy-D-stopped.log" 2>&1; rc=$?; set -e
check "stopped after the deployment, before the evidence (exit 3, no evidence)" test "$rc" = 3 -a ! -e "$out/deploy-D/deploy-evidence.json"
check "state after the stop is deployed" test "$(plan_state D "$out/deploy-D/deploy-intent.json" 1)" = deployed
bash "$here/cleanup-devnet.sh" recover-evidence --url "$url" --keys "$work/keys/D" --intent "$out/deploy-D/deploy-intent.json" --evidence-dir "$out/deploy-D" > "$out/recover-D.log" 2>&1 \
    || { log "FAIL recover-evidence D"; status=1; }
check "evidence recovered with every deployment transaction" node -e 'const d=require(process.argv[1]); process.exit(d.transactions.length>=d.minimumTransactions && d.costMeasured===false && d.deployedSha256===d.expectedSha256 ? 0 : 1)' "$out/deploy-D/deploy-evidence.json"
sha_before="$(sha256sum "$out/deploy-D/deploy-evidence.json" | cut -d' ' -f1)"
expect_refusal recover-twice bash "$here/cleanup-devnet.sh" recover-evidence --url "$url" --keys "$work/keys/D" --intent "$out/deploy-D/deploy-intent.json" --evidence-dir "$out/deploy-D"
check "existing evidence preserved" test "$sha_before" = "$(sha256sum "$out/deploy-D/deploy-evidence.json" | cut -d' ' -f1)"

# ------------------------------------------------------------------ Part C: no writes on refusal
log "== Part C: refusals before any write"
bal() { for role in owner-a relayer owner-b; do solana -u "$url" balance "$(pkof W "$role")" --lamports; done | paste -sd' '; }
b0="$(bal)"
set +e
node "$here/acceptance-devnet.ts" --rehearsal-devnet-elf --url "$url" --program "$(pkof C program-id)" \
    --approve "$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "RUN ACCEPTANCE ON $(pkof C program-id)")" \
    --owner-a "$work/keys/W/owner-a.json" --relayer "$work/keys/W/relayer.json" --owner-b "$work/keys/W/owner-b.json" \
    --out "$out/refused-undeployed.json" > "$out/refusal-acceptance-undeployed.log" 2>&1; rc=$?
set -e
check "acceptance against an undeployed program stops at D1 (exit 2, no transactions)" \
    node -e 'const e=require(process.argv[1]); process.exit(process.argv[2]==="2" && e.transactions.length===0 && /D1 not ready/.test(e.refused) ? 0 : 1)' "$out/refused-undeployed.json" "$rc"
expect_refusal acceptance-wrong-phrase node "$here/acceptance-devnet.ts" --rehearsal-devnet-elf --url "$url" --program "$(pkof A program-id)" \
    --approve "RUN ACCEPTANCE ON $(pkof A program-id) IN DEVNET AT api.devnet.solana.com" \
    --owner-a "$work/keys/W/owner-a.json" --relayer "$work/keys/W/relayer.json" --owner-b "$work/keys/W/owner-b.json" --out "$work/x.json"
check "no balance changed by the refused runs" test "$b0" = "$(bal)"

# ------------------------------------------------------------------ Part D: verification fails
log "== Part D: evidence verification failures"
node -e 'const f=process.argv[1]; const e=JSON.parse(require("fs").readFileSync(f)); e.transactions=[]; require("fs").writeFileSync(process.argv[2], JSON.stringify(e))' "$out/evidence-devnet-elf-native.json" "$work/empty.json"
check "verify-evidence fails on empty evidence" bash -c "! node '$here/verify-evidence.ts' --url '$url' --evidence '$work/empty.json' --deploy '$out/deploy-A/deploy-evidence.json' > '$out/verify-empty.log' 2>&1"
check "verify-evidence fails when the deployment names another program" bash -c "! node '$here/verify-evidence.ts' --url '$url' --evidence '$out/evidence-devnet-elf-native.json' --deploy '$out/deploy-D/deploy-evidence.json' > '$out/verify-other-program.log' 2>&1"

# ------------------------------------------------------------------ Part E: P4 configuration
log "== Part E: localnet build, localnet-domain messages (explicit two-program rehearsal)"
solana-keygen new --no-bip39-passphrase --silent --outfile "$work/l-program.json" >/dev/null 2>&1
solana-keygen new --no-bip39-passphrase --silent --outfile "$work/l-buffer.json" >/dev/null 2>&1
localnet_so="$root/target/local-sbf/registry-v3-localnet.so"
solana -u "$url" -k "$k/deployer.json" --commitment finalized program deploy \
    --program-id "$work/l-program.json" --upgrade-authority "$k/deployer.json" \
    --buffer "$work/l-buffer.json" --max-len "$(stat -c %s "$localnet_so")" "$localnet_so" 2>&1 \
    | grep -E '^(Program Id|Signature): [1-9A-HJ-NP-Za-km-z]{32,90}$' > "$out/localnet-deploy-whitelisted.txt" \
    || { log "FAIL localnet-build deployment"; exit 1; }
lprog="$(solana-keygen pubkey "$work/l-program.json")"
new_run L
set +e
node "$here/acceptance-devnet.ts" --rehearsal-localnet --url "$url" --program "$lprog" \
    --approve "$(node "$here/gate.ts" approval-phrase --mode rehearsal-localnet --url "$url" --action "RUN ACCEPTANCE ON $lprog")" \
    --owner-a "$work/keys/L/owner-a.json" --relayer "$work/keys/L/relayer.json" --owner-b "$work/keys/L/owner-b.json" \
    --allow-landed-failures --out "$out/evidence-localnet.json" 2>&1 | tee "$out/acceptance-localnet.log"
[[ ${PIPESTATUS[0]} == 0 ]] || status=1
node "$here/verify-evidence.ts" --url "$url" --evidence "$out/evidence-localnet.json" \
    --deploy "$out/deploy-A/deploy-evidence.json" --out "$out/verification-localnet.json" 2>&1 | tee "$out/verification-localnet.log"
[[ ${PIPESTATUS[0]} == 0 ]] || status=1
node "$here/report-devnet.ts" --evidence "$out/evidence-localnet.json" --deploy "$out/deploy-A/deploy-evidence.json" \
    --verification "$out/verification-localnet.json" > "$out/DEVNET-EVIDENCE-rehearsal-localnet.md" || status=1
set -e
check "localnet run verified as an explicit two-program rehearsal" grep -q 'two-program-rehearsal' "$out/verification-localnet.log"

# ------------------------------------------------------------------ Part F: F16, F17
log "== Part F: verification binding and evidence preservation"
check "report refuses the native evidence with the localnet verification record" bash -c "! node '$here/report-devnet.ts' --evidence '$out/evidence-devnet-elf-native.json' --deploy '$out/deploy-A/deploy-evidence.json' --verification '$out/verification-localnet.json' > '$work/mismatched.md' 2> '$out/refusal-report-mismatched.log' && grep -q 'mismatched verification record' '$out/refusal-report-mismatched.log'"
check "report refuses a verification record of the WASM run for the native evidence" bash -c "! node '$here/report-devnet.ts' --evidence '$out/evidence-devnet-elf-native.json' --deploy '$out/deploy-A/deploy-evidence.json' --verification '$out/verification-devnet-elf-wasm.json' > '$work/mismatched2.md' 2> '$out/refusal-report-wasm-record.log' && grep -q 'evidenceSha256' '$out/refusal-report-wasm-record.log'"
before_native="$(sha256sum "$out/evidence-devnet-elf-native.json" "$out/verification-devnet-elf-native.json")"
expect_refusal acceptance-existing-output node "$here/acceptance-devnet.ts" --rehearsal-devnet-elf --url "$url" --program "$(pkof A program-id)" \
    --approve "$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "RUN ACCEPTANCE ON $(pkof A program-id)")" \
    --owner-a "$work/keys/W/owner-a.json" --relayer "$work/keys/W/relayer.json" --owner-b "$work/keys/W/owner-b.json" \
    --out "$out/evidence-devnet-elf-native.json"
expect_refusal verify-existing-output node "$here/verify-evidence.ts" --url "$url" --evidence "$out/evidence-devnet-elf-native.json" \
    --deploy "$out/deploy-A/deploy-evidence.json" --out "$out/verification-devnet-elf-native.json"
check "existing acceptance and verification evidence unchanged" test "$before_native" = "$(sha256sum "$out/evidence-devnet-elf-native.json" "$out/verification-devnet-elf-native.json")"

# ------------------------------------------------------------------ Part G: final checks
log "== Part G: output readiness, signature journal, step correspondence"
new_run K
k_before="$(solana -u "$url" balance "$(pkof K owner-a)" --lamports --commitment finalized)"
accept_k() { # out [extra env via caller]
    node "$here/acceptance-devnet.ts" --rehearsal-devnet-elf --url "$url" --program "$(pkof A program-id)" \
        --approve "$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "RUN ACCEPTANCE ON $(pkof A program-id)")" \
        --owner-a "$work/keys/K/owner-a.json" --relayer "$work/keys/K/relayer.json" --owner-b "$work/keys/K/owner-b.json" \
        --allow-landed-failures --out "$1"
}
expect_refusal acceptance-missing-directory accept_k "$out/no-such-directory/evidence.json"
: > "$out/plain-file"
expect_refusal acceptance-parent-is-file accept_k "$out/plain-file/evidence.json"
expect_refusal verify-missing-directory node "$here/verify-evidence.ts" --url "$url" --evidence "$out/evidence-devnet-elf-native.json" \
    --deploy "$out/deploy-A/deploy-evidence.json" --out "$out/no-such-directory/verification.json"
check "nothing created and nothing sent for refused outputs" bash -c "[[ ! -e '$out/no-such-directory' && -f '$out/plain-file' && ! -s '$out/plain-file' ]] && [[ \$(solana -u '$url' balance '$(pkof K owner-a)' --lamports --commitment finalized) == '$k_before' ]]"
set +e
SOLQRYPT_TEST_KILL_AFTER_CONFIRMED=4 accept_k "$out/evidence-killed.json" > "$out/acceptance-killed.log" 2>&1
killed_status=$?
set -e
check "acceptance killed by SIGKILL during the enrollment (exit $killed_status)" test "$killed_status" = 137
node "$here/recover-signatures.ts" --url "$url" --evidence "$out/evidence-killed.json" --expect-confirmed 4 \
    > "$out/recover-signatures-killed.log" 2>&1 && recovered=0 || recovered=$?
check "killed run left every confirmed signature in its evidence file, each finalized on chain (outcome COMPLETE)" \
    bash -c "[[ $recovered == 0 ]] && grep -q '^evidence completeness: VERIFIED' '$out/recover-signatures-killed.log' && grep -q '^outcome: COMPLETE' '$out/recover-signatures-killed.log'"
check "the recovered signatures came from the journal (the enrollment never returned its result)" \
    node -e 'const e = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.exit(e.incomplete === true && e.transactions.length === 0 && e.journal.filter((j) => j.event === "confirmed").length >= 4 ? 0 : 1)' "$out/evidence-killed.json"
check "the append-only signature journal holds the 4 confirmed signatures, no damaged record" \
    node --input-type=module -e "import { readJournal } from '$here/evidence-io.ts'; const j = readJournal(process.argv[1]); process.exit(j.invalidLines.length === 0 && j.records.filter((r) => r.event === 'confirmed').length >= 4 ? 0 : 1);" "$out/evidence-killed.json.journal"
# The journal header names its evidence file, so the copy keeps the same file name.
mkdir "$out/journal-only"
cp "$out/evidence-killed.json.journal" "$out/journal-only/evidence-killed.json.journal"
node "$here/recover-signatures.ts" --url "$url" --evidence "$out/journal-only/evidence-killed.json" --expect-confirmed 4 \
    > "$out/recover-signatures-journal-only.log" 2>&1 && recovered=0 || recovered=$?
check "the signatures are recovered from the journal alone (no snapshot, outcome COMPLETE)" \
    bash -c "[[ $recovered == 0 ]] && grep -q 'snapshot readable: false' '$out/recover-signatures-journal-only.log' && grep -q '^outcome: COMPLETE' '$out/recover-signatures-journal-only.log'"
# Swapped step labels, per-step counts unchanged: "kinds" swaps the D3 activation with a D4
# increment; "order" swaps two signature fragments of the same kind between D3 and D4;
# "replay" swaps the last D5 replay fragment with the first D6 revocation fragment.
swap_steps() { # mode out
    node -e '
const fs = require("fs");
const e = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const at = (step, label) => e.transactions.findIndex((t) => t.step === step && t.label === label);
const [a, b] = process.argv[3] === "kinds"
  ? [at("D3 enrollment", "activate (proof of possession)"), at("D4 increments", "increment")]
  : process.argv[3] === "replay"
    ? [at("D5 replay staging", "replay fragment 4/4 (old nonce)"), at("D6 revocation", "stage fragment 1/4")]
    : [at("D3 enrollment", "stage fragment 1/4"), at("D4 increments", "stage fragment 1/4")];
if (a < 0 || b < 0) process.exit(1);
const s = e.transactions[a].step; e.transactions[a].step = e.transactions[b].step; e.transactions[b].step = s;
fs.writeFileSync(process.argv[2], JSON.stringify(e, null, 2) + "\n", { flag: "wx" });
' "$out/evidence-devnet-elf-native.json" "$2" "$1"
}
swap_steps kinds "$out/evidence-swapped-kinds.json"
swap_steps order "$out/evidence-swapped-order.json"
swap_steps replay "$out/evidence-swapped-replay.json"
for v in kinds order replay; do
    set +e
    node "$here/verify-evidence.ts" --url "$url" --evidence "$out/evidence-swapped-$v.json" \
        --deploy "$out/deploy-A/deploy-evidence.json" --out "$out/verification-swapped-$v.json" > "$out/verify-swapped-$v.log" 2>&1
    swapped_status=$?
    set -e
    check "evidence with swapped enrollment/increment step labels ($v) fails verification" \
        bash -c "[[ $swapped_status == 1 ]] && grep -q 'step \"\|belong to step' '$out/verify-swapped-$v.log'"
done

# ------------------------------------------------------------------ Part H: fail closed
log "== Part H: persistence failure during a multi-transaction operation (fail closed)"
for fault in journal snapshot; do
    r="F${fault:0:1}"; r="${r^^}"
    new_run "$r"
    set +e
    SQ_FAULT="$fault" SQ_FAULT_LOG="$out/fault-$fault.json" node --import "$here/../test/helpers/persistence-fault-preload.mjs" \
        "$here/acceptance-devnet.ts" --rehearsal-devnet-elf --url "$url" --program "$(pkof A program-id)" \
        --approve "$(node "$here/gate.ts" approval-phrase --mode rehearsal-devnet-elf --url "$url" --action "RUN ACCEPTANCE ON $(pkof A program-id)")" \
        --owner-a "$work/keys/$r/owner-a.json" --relayer "$work/keys/$r/relayer.json" --owner-b "$work/keys/$r/owner-b.json" \
        --allow-landed-failures --out "$out/evidence-$fault-failure.json" > "$out/acceptance-$fault-failure.log" 2>&1
    fault_status=$?
    set -e
    check "acceptance with a $fault failure stops (exit $fault_status) with the fail-closed refusal" \
        bash -c "[[ $fault_status == 2 ]] && grep -q 'request refused (fail closed)' '$out/acceptance-$fault-failure.log'"
    sleep 5
    node --input-type=module -e '
import { readFileSync, writeFileSync } from "node:fs";
import { createSolanaRpc, address } from "@solana/kit";
const [url, ownerA, logPath, journalPath, outPath] = process.argv.slice(1);
const kit = createSolanaRpc(url);
const f = JSON.parse(readFileSync(logPath, "utf8"));
const paid = [];
for (const s of await kit.getSignaturesForAddress(address(ownerA), { commitment: "finalized" }).send()) {
  const t = await kit.getTransaction(s.signature, { commitment: "finalized", maxSupportedTransactionVersion: 0, encoding: "json" }).send();
  if (t && t.transaction.message.accountKeys[0] === ownerA) paid.push({ sig: s.signature, slot: t.slot });
}
const durable = new Set([...readFileSync(journalPath, "utf8").matchAll(/"signature":"([1-9A-HJ-NP-Za-km-z]+)"/g)].map((m) => m[1]));
const failing = paid.find((p) => p.sig === f.signature);
const ref = failing?.slot ?? paid.filter((p) => durable.has(p.sig)).reduce((m, p) => (p.slot > m ? p.slot : m), 0n);
const after = paid.filter((p) => p.slot > ref).length;
const unjournaled = paid.filter((p) => !durable.has(p.sig)).length;
writeFileSync(outPath, JSON.stringify({ fault: f.mode, failingSignature: f.signature, failingLanded: failing !== undefined, landed: paid.length, landedAfterFailure: after, landedWithoutDurableRecord: unjournaled }) + "\n");
' "$url" "$(pkof "$r" owner-a)" "$out/fault-$fault.json" "$out/evidence-$fault-failure.json.journal" "$out/broadcasts-after-$fault-failure.json"
    log "   $(cat "$out/broadcasts-after-$fault-failure.json")"
    check "no transaction broadcast after the first $fault failure, and every landed transaction was journaled before its broadcast" \
        node -e 'const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.exit(r.landedAfterFailure === 0 && r.landedWithoutDurableRecord === 0 && r.landed >= 1 ? 0 : 1)' "$out/broadcasts-after-$fault-failure.json"
    node "$here/recover-signatures.ts" --url "$url" --evidence "$out/evidence-$fault-failure.json" --wait-seconds 180 \
        > "$out/recover-signatures-$fault-failure.log" 2>&1 && recovered=0 || recovered=$?
    if [[ $fault == journal ]]; then
        # The journal failed: its completeness cannot be established (exit 3). Every readable
        # signature is still reconciled; the never-broadcast one (recorded only in the snapshot)
        # can no longer land, and its historical outcome is left unresolved
        # (expired-inclusion-unknown, Rev7 F-R6-01): every unresolved signature is of that kind,
        # and the history indicators are printed as diagnostics only.
        check "after the journal failure: evidence completeness NOT ESTABLISHED (exit 3); the only unresolved signatures are expired-inclusion-unknown" \
            bash -c "[[ $recovered == 3 ]] && grep -q '^outcome: EVIDENCE_INCOMPLETE' '$out/recover-signatures-$fault-failure.log' && grep -qE 'unresolved ([1-9][0-9]*) \(expired-inclusion-unknown \1,' '$out/recover-signatures-$fault-failure.log' && grep -q '^history diagnostics (not proof of inclusion or non-inclusion)' '$out/recover-signatures-$fault-failure.log' && ! grep -q 'not-included' '$out/recover-signatures-$fault-failure.log'"
    else
        check "after the snapshot failure: the journal is complete and every recorded signature is resolved (COMPLETE)" \
            bash -c "[[ $recovered == 0 ]] && grep -q '^evidence completeness: VERIFIED' '$out/recover-signatures-$fault-failure.log' && grep -q '^outcome: COMPLETE' '$out/recover-signatures-$fault-failure.log'"
    fi
done

log "rehearsal finished: status $status (0 = every step and gate as expected)"
exit "$status"
