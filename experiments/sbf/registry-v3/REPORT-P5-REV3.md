# M5.6 P5 Phase 0 revision 3 — final operational patch (report)

Baseline: P5 Phase 0 revision 2 (`M5.6-P1-P2-P3-P4-P5-phase0-rev2.patch`, SHA-256
`a01b47b11c6f6d7d17b0be58fd938a3653ba04430585e7b971bb8cd7dd9a3f9a`). The review accepted F15, F16
and the original F17 overwrite issue. This revision is limited to the three operational items
of that review: no architectural change, no cryptographic change, no new dependency, no change
to the client (`sdk/registry/src/`), the program, the builds or the lockfile. Nothing was deployed
to Devnet, no airdrop was requested on Devnet, no funds were moved, no Devnet or Mainnet endpoint
was contacted, nothing was committed, pushed or published. **HOLD DEVNET; STOP for independent
review.**

## 1. Items and corrections

### 1 — evidence output readiness

Cause: `assertOutputAbsent()` only checked that nothing existed at the path, so a path whose
parent directory was missing or was a regular file passed the initial check and the later write
failed with `ENOENT` / `ENOTDIR`, possibly after transactions had landed. The acceptance tool
kept the records of a multi-transaction client call (for example the 11-transaction enrollment)
in memory until the call returned, so a failure or kill inside the call lost the signatures it
had already confirmed.

Correction (`evidence-io.ts`, `acceptance-devnet.ts`, `verify-evidence.ts`, `deploy-record.ts`,
`preflight.ts`, `deploy-devnet.sh`):

- `assertOutputAbsent` also refuses a parent that does not exist, is not a directory or is not
  writable.
- `reserveEvidence` validates the path and creates the destination exclusively (`wx`) with a
  placeholder marked `reserved` and `incomplete` (never valid evidence: `assessEvidence` and the
  report refuse it), keeps it open and later rewrites only that file (truncate, write, `fsync`;
  secret guard on every write). A tool that stops before writing a result removes its own
  placeholder (only while it is still the placeholder and still the same file).
- Every Devnet tool with `--out` reserves it before its first network read: the acceptance run
  (after the Mainnet, endpoint and approval checks, before the genesis read), the verification,
  the deployment record / recovery and the preflight. A destination problem therefore stops the
  tool before anything is read or sent.
- Signature journal: the acceptance tool rewrites its reserved file with a `journal` of every
  `transaction-sent`, `transaction-confirmed` and `transaction-failed` event of the client and of
  every raw send (the raw sender now reports the signature before the first broadcast), and after
  every recorded transaction. If an operation fails before returning its result, or the process
  is killed, every sent and confirmed signature is already on disk as `incomplete` evidence.
  `recover-signatures.ts` (read-only) lists them with their status at `finalized`. Residual
  window, by design of the unchanged client: the client emits `transaction-sent` after its first
  broadcast returns, so a transaction whose first broadcast was in flight at the moment of a kill
  appears in neither the journal nor the evidence; its effect is visible to the client's resume
  planning and its signature in the fee payer's history. Nothing is re-signed automatically.
- `deploy-devnet.sh`: the evidence directory must be created and writable before the deployment
  starts (the intent is written into it first), and the whitelisted deployment output is
  line-buffered.
- Rehearsal-only test hook `SOLQRYPT_TEST_KILL_AFTER_CONFIRMED=N` (refused outside rehearsals):
  the acceptance process kills itself (`SIGKILL`) after N confirmed transactions.

### 2 — runbook consistency

The runbook (`sdk/registry/devnet/README.md`), `CLEANUP-AND-UPGRADE-AUTHORITY.md` and
`SECURITY-CHECKLIST.md` use a new timestamped preflight file for every attempt
(`PF_DEPLOY="preflight-deploy-$(date -u +%Y%m%dT%H%M%SZ).json"`, likewise `PF_ACCEPT`), pass the
latest one to `deploy-devnet.sh`, and say that a repeated acceptance attempt needs a new `--out`
and new scenario identities. The resume example now runs a fresh preflight (the stored one must
be at most 60 minutes old).

### 3 — scenario evidence: transaction-to-step correspondence

Cause: the scenario steps were checked by their self-declared labels and per-step counts only,
so swapping the step labels of enrollment and increment transactions (counts unchanged) passed.

Correction (`scenario-instructions.ts`, used by `verify-evidence.ts` on the instructions decoded
from each finalized transaction):

| Step                       | Registry instructions allowed                                    | Required (transactions)                   |
| -------------------------- | ---------------------------------------------------------------- | ----------------------------------------- |
| D3 enrollment              | Begin, CreateStage, UploadKey, Precompute\*, fragments, Activate | Begin 1, PrecomputeFinalize 1, Activate 1 |
| D4 counter                 | CreateCounter                                                    | CreateCounter 1                           |
| D4 increments              | CreateStage, fragments, Increment                                | Increment 3                               |
| D5 replay staging          | fragments                                                        | fragments 4                               |
| D5 landed failures         | Increment, Revoke                                                | Increment 1, Revoke 1                     |
| D6 revocation              | fragments, Revoke                                                | Revoke 1                                  |
| D6 rent recovery           | CloseRevoked, CloseStage                                         | CloseRevoked 1                            |
| owner B partial enrollment | Begin, CreateStage, UploadKey                                    | Begin 1                                   |
| owner B cancellation       | Cancel, CloseStage                                               | Cancel 1                                  |

The kind comes from the first data byte of each instruction of the registry program
(`InstructionTag`; signature fragments start with 0 or 1); instructions of other programs are
ignored, and a transaction with no registry instruction, an unknown tag, an unknown step or no
decoded instructions is rejected. The steps must also follow the scenario order by finalized
slot, so swapping two same-kind transactions (for example signature fragments) between the
enrollment and the increments fails as well.

## 2. Failures demonstrated on revision 2

Run against the revision 2 code in isolation (its patch applied to `60ddbb1`, same built
packages, the committed rehearsal files; validation step `p5-rev2-failures`):

| Item | Revision 2                                                                                                               | Revision 3                                                              |
| ---- | ------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------- |
| 1a   | missing parent: `assertOutputAbsent` passes, the later write fails with `ENOENT`                                         | "output directory … does not exist" at the initial check                |
| 1b   | parent is a file: `assertOutputAbsent` passes, the later write fails with `ENOTDIR`                                      | "output parent … is not a directory" at the initial check               |
| 1c   | acceptance with `--out` in a missing directory passes the output check and proceeds to the network                       | refused before any network access, nothing created                      |
| 1d   | no destination reserved before the network; nothing persisted on transaction events                                      | reserved first; journal persisted on every event; SIGKILL rehearsal     |
| 2    | runbook "re-run step 2" with the fixed `--out preflight-deploy.json`: the second attempt is refused (file exists)        | timestamped file per attempt                                            |
| 3    | D3 activation and D4 increment labels swapped: `assessEvidence` 0 problems, per-transaction re-verification 0 mismatches | 6 problems (wrong kinds, required counts, order); same-kind swap: order |

## 3. Tests and rehearsal

`test/devnet-revision3.test.ts` (29 tests, 1 skipped as root): the reviewer's item 1
reproductions for the library and the acceptance command line, the reservation placeholder
(never valid evidence, exclusive, fully replaced on write, removed only while still its own
placeholder, secret guard), the verification, deployment-record and preflight command lines with
a missing output directory, the test hook refused outside rehearsals, the journal wiring and
signature collection; item 2 on the three documents; item 3 with the real instruction builders,
the committed rehearsal evidence, both swaps (counts unchanged), a complete label swap, empty and
unknown instructions, unknown steps and other programs' instructions. The non-writable-directory
case, skipped as root, runs as an unprivileged user in the validation (`p5-rev3-nonroot-write-check`).

`rehearse-local.sh` adds Part G on the local validator: acceptance and verification with an
output in a missing directory or under a file are refused with nothing created and nothing sent;
an acceptance run killed with `SIGKILL` after 4 confirmed enrollment transactions leaves an
`incomplete` file whose journal holds all 4 signatures (each finalized on chain,
`recover-signatures.ts`) while the enrollment never returned; the native evidence with swapped
D3/D4 step labels fails verification for both swaps. The real native, WASM and localnet runs
pass the new correspondence check (154 transactions each, 0 problems).

## 4. Validation

The full suite, the clean-clone validation and the list of skipped, blocked and failed checks
for exactly this patch are in the delivery notes (`DELIVERY.md`) and the delivered logs.
