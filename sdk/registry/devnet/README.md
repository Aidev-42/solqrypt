# SolQrypt registry — Devnet runbook (M5.6 P5)

This directory holds the tools that take the registry program from the local validator (P4) to
Devnet. **Phase 0 only prepares them**: nothing here has been run against Devnet. Every
state-changing step is run by the owner, on the owner's machine, after independent review, and
every such step asks for an explicit typed approval bound to the action, the cluster and the
endpoint host.

Mainnet is refused everywhere: by URL (any URL naming Mainnet), by the complete genesis hash
(Mainnet and testnet), by the authorizers (the Mainnet network id is never signed) and by the
pinned Devnet build. No tool requests an airdrop on Devnet or moves funds between accounts.

| File                                   | Kind            | What it does                                                                                                                                           |
| -------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `check-prereqs.ps1`                    | read-only       | Windows side: WSL2, Ubuntu-24.04, git, node, npm, Agave inside WSL2                                                                                    |
| `check-prereqs.sh`                     | read-only       | Linux/WSL2 side: tools, Agave v4.4.2, Devnet build hash, key directory permissions                                                                     |
| `new-identities.sh`                    | local files     | Creates the disposable keypairs on the owner's machine (no phrase printed, mode 700/600)                                                               |
| `preflight.ts`                         | read-only       | `--purpose info / deploy / accept`: endpoint, genesis, version, features, ELF/loader/program ID, live rent, fees, roles and balances, readiness        |
| `gate.ts`                              | offline         | Approval phrases, genesis check and stored-preflight validation for the shell scripts                                                                  |
| `deploy-devnet.sh`                     | **state**       | Deploys the Devnet build behind 8 gates; writes the deployment intent first; `--resume` for an interrupted upload                                      |
| `deploy-record.ts`                     | read-only       | Public deployment evidence from the intent: every deployment transaction at `finalized`, sizes, deployer cost; never overwrites                        |
| `recovery.ts`                          | read-only       | Classifies an interrupted deployment from its intent alone (not-started, buffer-partial/complete/inconsistent, deployed, pending, foreign)             |
| `acceptance-devnet.ts`                 | **state**       | Scenario D1–D8 at `finalized`; stops before any write if D1, D2 or the network binding fails                                                           |
| `recover-signatures.ts`                | read-only       | Interrupted acceptance run: evidence completeness first, then reconciliation of every readable signature; outcome and exit code (COMPLETE … EMPTY_RUN) |
| `network-binding.ts`                   | library         | Proves, before any write, that each ML-DSA key is bound to the build's network                                                                         |
| `verify-evidence.ts`                   | read-only       | D8: completeness and identity rules, then every signature re-fetched at `finalized` (slot, fee, CU, size, result, program, step instructions)          |
| `evidence-rules.ts`                    | library         | Offline completeness, outcome and identity rules for scenario and deployment evidence                                                                  |
| `scenario-instructions.ts`             | library         | Transaction-to-step correspondence against the registry instructions executed on chain, and the scenario order                                         |
| `broadcast-guard.ts`                   | library         | Wraps every RPC transport of the acceptance tool: journals each signature before its first broadcast; refuses everything after a persistence failure   |
| `report-devnet.ts`                     | offline         | Public Markdown report with Solana Explorer links; refuses incomplete Devnet evidence and secret-shaped input                                          |
| `cleanup-devnet.sh`                    | **state** (opt) | `plan` (read-only), `recover-evidence` (read-only), `close-buffer`, `close-program` — from the intent, each behind its own phrase                      |
| `upgrade-authority.sh`                 | **state** (opt) | `show` (read-only), `transfer` (new authority must sign); never `--final`                                                                              |
| `rehearse-local.sh`                    | local only      | Runs all of the above, interruptions included, against a local validator on loopback                                                                   |
| `devnet-elf-rpc.ts`                    | rehearsal only  | Lets the client run the actual Devnet build on a loopback validator (see Rehearsal)                                                                    |
| `common.ts`, `estimate.ts`, `chain.ts` | library         | Run profiles, constants, ELF check, Mainnet rejection, approval phrases, keypair loading, exact SOL estimate, chain reads                              |

See also: [`SECURITY-CHECKLIST.md`](SECURITY-CHECKLIST.md),
[`WINDOWS-WSL2.md`](WINDOWS-WSL2.md),
[`CLEANUP-AND-UPGRADE-AUTHORITY.md`](CLEANUP-AND-UPGRADE-AUTHORITY.md) and the readiness
assessment in
[`experiments/sbf/registry-v3/DEVNET-READINESS.md`](../../../experiments/sbf/registry-v3/DEVNET-READINESS.md).

## Run profiles

D8 validates URL syntax before accessing evidence. The exact endpoint and genesis policy is
then bound to the assessed evidence's run profile; no profile is selected solely from a URL.
The verification path remains read-only. An explicitly supplied URL must have exactly one value.

| Mode (flag)                                       | Endpoint      | Genesis                | Build    | Message network | Explorer links |
| ------------------------------------------------- | ------------- | ---------------------- | -------- | --------------- | -------------- |
| `devnet` (default)                                | https         | Devnet                 | Devnet   | Devnet          | yes            |
| `rehearsal-devnet-elf` (`--rehearsal-devnet-elf`) | loopback only | local (Devnet refused) | Devnet   | Devnet          | no             |
| `rehearsal-localnet` (`--rehearsal-localnet`)     | loopback only | local (Devnet refused) | localnet | localnet        | no             |

The authorization network of every ML-DSA key equals the build's network and is explicit:
`acceptance-devnet.ts` derives it from the mode, the P4 integration scripts carry it in
`Args.network` (`--network localnet|devnet`, validated, `localnet` when omitted as in P4), and a key bound to another network refuses to sign. Before any
transaction, the acceptance tool proves the binding of both keys: an inert probe (expiry slot 0)
is signed for the build's network and refused for the other network and for Mainnet.

## Procedure (owner, after review)

All commands run from the repository root, inside WSL2 or Linux.

```bash
# 0. Prerequisites and build (the build must reproduce the pinned Devnet hash)
bash sdk/registry/devnet/check-prereqs.sh
bash experiments/sbf/registry-v3/build.sh
sha256sum target/local-sbf/registry-v3-devnet.so
#   a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324

# 1. Disposable identities (local files only; prints public addresses)
bash sdk/registry/devnet/new-identities.sh            # → ~/.config/solqrypt-devnet/<RUN>/
K=~/.config/solqrypt-devnet/<RUN>
bash sdk/registry/devnet/check-prereqs.sh "$K"
pk() { solana-keygen pubkey "$K/$1.json"; }
ROLES=(--program-id "$(pk program-id)" --deployer "$(pk deployer)" --owner-a "$(pk owner-a)" \
       --relayer "$(pk relayer)" --owner-b "$(pk owner-b)")

# 2. Read-only deployment preflight: prints the exact SOL per role at the live rent and every
#    blocker. "ready" needs all four roles configured and funded and the program ID confirmed
#    unused (an RPC error is never taken as absence). Output files are never overwritten, so
#    every attempt writes a new, timestamped file; PF_DEPLOY names the latest one.
PF_DEPLOY="preflight-deploy-$(date -u +%Y%m%dT%H%M%SZ).json"
node sdk/registry/devnet/preflight.ts --purpose deploy --url https://api.devnet.solana.com \
  "${ROLES[@]}" --out "$PF_DEPLOY"

# 3. Fund the four roles yourself (faucet.solana.com), then repeat step 2 (both lines: a new
#    PF_DEPLOY each time) until "status: ready".

# ---- STOP: independent review before any state-changing step ----

# 4. Deployment. The preflight must be at most 60 minutes old (and not from the future) and
#    match endpoint, genesis, build, program ID and roles. The deployment intent is written to
#    devnet-run/deploy/deploy-intent.json (and next to the keys) before anything is sent.
#    Typed approval: DEPLOY <PROGRAM_ID> IN DEVNET AT api.devnet.solana.com
#    If the last ready preflight is older than 60 minutes, repeat step 2 first.
bash sdk/registry/devnet/deploy-devnet.sh --keys "$K" --preflight "$PF_DEPLOY" \
  --evidence-dir devnet-run/deploy

# 5. Acceptance preflight ("ready" needs exactly this build at the program ID and the three
#    scenario roles funded; repeat both lines for a new attempt), then D1–D8. Approval:
#    RUN ACCEPTANCE ON <PROGRAM_ID> IN DEVNET AT api.devnet.solana.com
#    The acceptance output and its signature journal (<out>.journal) are reserved (created)
#    before anything is read or sent; a repeated attempt needs a new --out name, and an
#    interrupted run's journal keeps every sent and confirmed signature (see "If the
#    acceptance is interrupted").
PF_ACCEPT="devnet-run/preflight-accept-$(date -u +%Y%m%dT%H%M%SZ).json"
node sdk/registry/devnet/preflight.ts --purpose accept --url https://api.devnet.solana.com \
  "${ROLES[@]}" --out "$PF_ACCEPT"
node sdk/registry/devnet/acceptance-devnet.ts --url https://api.devnet.solana.com \
  --program "$(pk program-id)" \
  --approve "RUN ACCEPTANCE ON $(pk program-id) IN DEVNET AT api.devnet.solana.com" \
  --owner-a "$K/owner-a.json" --relayer "$K/relayer.json" --owner-b "$K/owner-b.json" \
  --allow-landed-failures --out devnet-run/evidence.json

# 6. D8 re-verification and the public report
node sdk/registry/devnet/verify-evidence.ts --url https://api.devnet.solana.com \
  --evidence devnet-run/evidence.json --deploy devnet-run/deploy/deploy-evidence.json \
  --out devnet-run/verification.json
node sdk/registry/devnet/report-devnet.ts --evidence devnet-run/evidence.json \
  --deploy devnet-run/deploy/deploy-evidence.json --verification devnet-run/verification.json \
  > devnet-run/DEVNET-EVIDENCE.md
```

`--allow-landed-failures` lands the two D5 refusals (a replayed operation and a classical-only
revocation) as failed transactions with public signatures; without it they are simulated only.
Omit it if the review does not approve landed failures. `--backend wasm` runs the same scenario
with the WASM ML-DSA-65 backend.

### If the deployment is interrupted

Nothing needs the deployment evidence: the intent written before the deployment is enough.

```bash
I=devnet-run/deploy/deploy-intent.json
bash sdk/registry/devnet/cleanup-devnet.sh plan --keys "$K" --intent "$I"     # read-only
```

| State                 | Meaning                                                 | Next step                                                                                    |
| --------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `pending`             | a transaction is still settling (confirmed ≠ finalized) | wait, run `plan` again                                                                       |
| `not-started`         | nothing landed                                          | run step 4 again with a new evidence directory                                               |
| `buffer-partial`      | our buffer, every written chunk equals the build        | `deploy-devnet.sh … --resume` (phrase `RESUME DEPLOY <ID> IN DEVNET AT …`) or `close-buffer` |
| `buffer-complete`     | our buffer holds the whole build, program not deployed  | `--resume` or `close-buffer`                                                                 |
| `buffer-inconsistent` | a chunk differs from the build                          | `close-buffer` only (never resumed)                                                          |
| `deployed`            | the program holds exactly the build; evidence missing   | `cleanup-devnet.sh recover-evidence … --evidence-dir devnet-run/deploy`                      |
| `foreign`             | an address holds an account this run did not create     | stop and investigate                                                                         |

See [`CLEANUP-AND-UPGRADE-AUTHORITY.md`](CLEANUP-AND-UPGRADE-AUTHORITY.md).

### If the acceptance is interrupted

The acceptance tool creates its output file and the signature journal `<out>.journal` before the
first network read. Every transaction's signature and recent blockhash are appended to the
journal and flushed to disk before its first broadcast (append-only, one checksummed record per
line), and so is every later sent, confirmed and failed event; the output file is replaced
atomically with an `incomplete` snapshot after each. If persisting fails, nothing more is
broadcast or requested (fail closed). The signatures therefore survive a failure before an
operation returns, a killed process, a full disk or a damaged snapshot (design and open
residual risks: [`CRASH-SAFETY.md`](CRASH-SAFETY.md)). Reconcile every recorded signature
(read-only) before deciding anything; nothing is re-signed automatically:

```bash
node sdk/registry/devnet/recover-signatures.ts --url https://api.devnet.solana.com \
  --evidence devnet-run/evidence.json
```

It answers two separate questions and never merges them:

1. **Evidence completeness.** Is every signature of the run known? Established only from a
   journal whose header is its first record, names this evidence file, the acceptance tool
   (evidence format version 2), a valid mode and the program; with no damaged (checksum,
   truncated) or schema-invalid record, no second header or run-start record, no snapshot signature absent from the journal, and a snapshot (if
   readable) that agrees with the header. A missing snapshot alone does not prevent it: a valid
   journal is sufficient.
2. **Signature reconciliation.** What happened to each readable signature, including those
   only in the snapshot (`[snapshot only]`) and those found in damaged records
   (`[unverified: from a damaged record]`; reconciled but never counted as evidence)? Resolved,
   only by a finalized status: `finalized-succeeded`, `finalized-failed` (execution error
   shown). Unresolved:
   `expired-inclusion-unknown`, `pending-not-finalized`, `not-found-may-still-land`,
   `unknown-no-blockhash`, `rpc-response-invalid`. Unresolved signatures are re-read for up to
   `--wait-seconds` (default 60).

An expired blockhash (invalid at `finalized`) only proves that the transaction can no longer
land. It never proves that the transaction did not land earlier: an RPC node's
transaction-status index can be incomplete, even when the node's first available block is
before the run and it returns other signatures of the same run. Such a signature stays
`expired-inclusion-unknown` (unresolved) whatever the node reports. The recovery prints the
node's history indicators (first available block, the run-start slot recorded in the journal,
how many of the run's signatures the node's history search returned) on a
`history diagnostics` line, as information only; they never change a state or the outcome.
Waiting does not resolve an `expired-inclusion-unknown` signature: the maintainer decides. A
finalized status from any source settles that a transaction landed; the absence of a status,
anywhere, settles nothing. Such a transaction is never re-signed or rebroadcast. A status
answer with the wrong number of results or malformed entries is rejected
(`rpc-response-invalid`), never read as "not found".

| Outcome               | Exit | Meaning                                                                                                                                                                                         |
| --------------------- | ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `COMPLETE`            | 0    | Evidence complete, every recorded signature resolved (and at least `--expect-confirmed` succeeded)                                                                                              |
| `UNRESOLVED`          | 1    | Evidence complete, at least one signature unresolved (or fewer succeeded than expected). Pending ones may settle on a later run; `expired-inclusion-unknown` ones will not: maintainer decision |
| `REFUSED`             | 2    | Not the evidence of an acceptance run (or invalid arguments)                                                                                                                                    |
| `EVIDENCE_INCOMPLETE` | 3    | Completeness cannot be established; the readable signatures are reconciled, others may exist                                                                                                    |
| `EVIDENCE_MISSING`    | 3    | Neither snapshot nor journal; nothing is contacted                                                                                                                                              |
| `EMPTY_RUN`           | 4    | Valid journal with no signature record: the run demonstrably broadcast nothing                                                                                                                  |

Only `COMPLETE` and `EMPTY_RUN` are final; any other outcome needs a decision by the maintainer.
Recovery only reads (`getSignatureStatuses`, `isBlockhashValid`, and `getFirstAvailableBlock`
for the diagnostics only); it never signs, sends or rebroadcasts. An incomplete file never
verifies. Keep the journal with the evidence (it is
public data). A new attempt needs new disposable scenario identities (the interrupted owner may
hold a partial enrollment) and a new `--out` name. A `<out>.tmp-*` file left by a kill is never
evidence and can be deleted.

## Acceptance criteria D1–D8

| Gate | Checked by              | Criterion                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ---- | ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D1   | preflight, acceptance   | Acceptance preflight ready: genesis = Devnet (32 bytes), program ID holds exactly the build, roles funded; SIMD-0500 and transaction-v1 states recorded; no Mainnet request. Not ready = the run stops before any write                                                                                                                                                                                                                                                                                                                                                                                                                      |
| D2   | deploy, acceptance      | Deployed ELF SHA-256 = local Devnet build (dump after deploy); ProgramData hash and last-deploy slot unchanged before/after the scenario                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| D3   | acceptance              | Enrollment: 11 transactions, all `finalized`; identity ACTIVE; Solana signatures (from fees: 11 with owner A as its own payer; 13 in the plan, which assumed a separate payer) and ML-DSA proof signatures recorded                                                                                                                                                                                                                                                                                                                                                                                                                          |
| D4   | acceptance              | ≥ 3 increments (two direct, one prepared/signed/submitted); counter value and identity sequence match                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| D5   | acceptance              | Client resubmission rejected without a second effect; the consumed third D4 authorization (validity 1,200 slots, signed before D4) is restaged unchanged within a checked slot budget, then the replay → exactly `NONCE_MISMATCH` (103), counter and sequence unchanged; an incomplete staging, `EXPIRED` or `STAGE_INCOMPLETE` fails the gate with diagnostics (no retry); classical-only revocation → `STAGE_INCOMPLETE`; simulation logs kept (landed failures if approved)                                                                                                                                                               |
| D6   | acceptance              | Revocation; post-revocation increment refused (`REVOKED` in the client, `INVALID_STATE` on-chain); CloseRevoked and CloseStage rent recovered and recorded                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| D7   | acceptance              | Every transaction with measured CU (≤ 1.4M), size (1–1,232 bytes), fee and slot; measured spend within ±10 % of the estimate at live rent                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| D8   | verify-evidence, report | Complete evidence (every step with its exact count, every gate, every expected outcome); deployment and scenario name the same program, genesis and build; the deployment is decoded from the chain: one buffer creation, Writes carrying exactly the pinned binary and covering every byte (at least 107 transactions, derived from the binary size), one deploy of this program; every signature re-fetched at `finalized` with the same slot, fee, CU, size and result, naming the program; canonical Explorer links. The verification record is bound to the SHA-256 of the exact evidence files and the report refuses any other record |

Owner B additionally exercises an interrupted enrollment: abort after three confirmed
transactions, resume planning from chain state, then cancellation and stage closure.

## Evidence

The evidence files hold public data only: mode, network, genesis hash, program ID, hashes, the
disposable accounts' addresses and balances, signatures, slots, sizes, compute units, fees,
results, gate outcomes and the network-binding record. Every writer runs a secret guard
(64-number keypair arrays, phrase keywords, PEM private keys) and refuses to write on a match.
CLI output from `solana program deploy` passes through a whitelist (`Program Id:` and
`Signature:` lines only); raw output is never stored. Evidence files (preflight, deployment
intent and record, acceptance, verification) are created exclusively: the output path is
validated (absent; parent an existing, writable directory) and reserved by exclusive creation
before anything is read from the network or sent, and the shell scripts run with `noclobber`. A
reserved file holds a `reserved`/`incomplete` placeholder until the tool writes its result; a
tool that stops before any network read removes its own placeholder (and keeps every file once
it has attempted an update). Files are never truncated or rewritten in place: a new snapshot is
written to a temporary file, flushed and renamed over the old one, and the acceptance run
appends every sent and confirmed signature to its journal first; if it fails or is killed after
transactions have landed, the records gathered so far stay as `incomplete` evidence, which never
verifies (see [`CRASH-SAFETY.md`](CRASH-SAFETY.md)). Empty, incomplete or inconsistent
evidence never verifies.

A verification record (`verify-evidence.ts --out`) states the SHA-256 of the exact scenario and
deployment files it verified, their mode, genesis, topology, program IDs, binary hashes,
transaction counts and signature set. `report-devnet.ts` recomputes all of it from the files it
is given and refuses the record unless everything matches and the outcome is a complete pass;
real Devnet evidence cannot be reported without such a record.

## Rehearsal

`rehearse-local.sh` runs the whole chain against `solana-test-validator` on loopback (the Devnet
genesis is refused; SOL from the local faucet only):

- the **actual Devnet build**, deployed with `deploy-devnet.sh --rehearsal-devnet-elf` (gates,
  an interruption after the intent, an upload killed and resumed), then the D1–D8 scenario with
  Devnet-domain messages on that same program, with the native and with the WASM backend, and
  D8 verification as a single-program topology;
- recovery: an upload killed and its buffer closed (rent returned); a deployment stopped after
  success but before its evidence, recovered with `recover-evidence` (a second recovery refused);
- refusals before any write: acceptance against an undeployed program, a wrong approval phrase;
- verification failures on empty and on mismatched evidence;
- the P4 configuration: the localnet build with localnet-domain messages, verified as an
  explicit two-program rehearsal.

Only for the Devnet-ELF scenario, the client reads the validator through `devnet-elf-rpc.ts`,
which presents the Devnet genesis hash for a loopback validator whose real genesis is not
public (Devnet, Mainnet and testnet refused); the evidence records the real genesis. Rehearsal
evidence is labelled with its mode and has no Explorer links.

```bash
AGAVE_BIN=/path/to/solana-release/bin bash sdk/registry/devnet/rehearse-local.sh /tmp/rehearsal
```
