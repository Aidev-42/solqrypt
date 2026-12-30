# M5.6 P5 Phase 0 revision 7 — final closure candidate: no historical non-inclusion from RPC indicators (report)

Baseline: P5 Phase 0 revision 6 (`M5.6-P1-P2-P3-P4-P5-phase0-rev6.patch`, SHA-256
`d6bc10db15cf4638067f9d20df51f7f9c17b3a45338fdc2f93e4cf5695aa9524`), not approved. This revision
corrects finding F-R6-01 with a minimal change to `recover-signatures.ts`, its tests, the
rehearsal expectation that depended on it, and the documents. It adds the final risk register
(`sdk/registry/devnet/CRASH-SAFETY.md`) with the proposed Linux / WSL2-Linux-file-system-only
rule for state-changing operations.

- **Scope freeze respected:** the cryptographic implementation, the registry protocol and client
  (`sdk/registry/src/`), the on-chain program, the builds, the dependencies, manifests and
  lockfile, P4 behaviour, the revision 6 broadcast guard (`broadcast-guard.ts`), the evidence
  writer (`evidence-io.ts`) and the acceptance tool (`acceptance-devnet.ts`) are unchanged
  (validation step `p5r7-scope-vs-rev6`).
- **Not done:** nothing was deployed, funded, committed, pushed or published, no owner key was
  generated, and no Devnet or Mainnet endpoint was contacted.

**HOLD DEVNET; STOP for final independent review.**

## 1. Phase A: reproduction on unmodified revision 6

The revision 6 code was copied from its patch, applied to `60ddbb1`, into an isolated
directory, with the same built packages, and run against a loopback JSON-RPC stub
(`probe-rev6.ts`, validation step `p5-rev6-failures`, logs
`evidence/defect-reproduction/rev6-findings/`).

Fixture: one node whose transaction-status index is incomplete. Transactions A and B of the
same run both landed (finalized); the index returns A and not B. The node reports every
condition revision 6 used as proof of non-inclusion: B not found with history search, B's
blockhash invalid at `finalized`, first available block 0 before the run-start slot 10, and A of
the same run indexed.

| Finding | Status        | Revision 6                                                                                     |
| ------- | ------------- | ---------------------------------------------------------------------------------------------- |
| F-R6-01 | **confirmed** | B classified `not-included` (resolved); `outcome: COMPLETE`, exit 0, for a landed transaction. |

## 2. Phase B: minimal correction (`recover-signatures.ts`)

- The `not-included` state is removed. A signature is resolved only by a finalized status
  (`finalized-succeeded`, `finalized-failed`). `classify` has no history input any more.
- A signature not found whose blockhash is invalid at `finalized` is always
  `expired-inclusion-unknown` (unresolved): it can no longer land; whether it landed is unknown.
- `reconcile` no longer reads any history indicator. When at least one signature is
  `expired-inclusion-unknown`, the command line reads `getFirstAvailableBlock` and prints one
  `history diagnostics (not proof of inclusion or non-inclusion)` line: first available block,
  run-start slot, and how many of the run's signatures the node's history search returned. It
  never changes a state or the outcome; a failed or malformed answer prints `unknown`.
- Outcome semantics: exit codes are unchanged. `UNRESOLVED` (exit 1) now also covers runs whose
  only open signatures are `expired-inclusion-unknown`; its message says that waiting will not
  resolve them, that a maintainer decides, and that they are never re-signed or rebroadcast.
  The same note is added to `EVIDENCE_INCOMPLETE` when it applies.
- Recovery remains read-only: no signing, sending or rebroadcasting. No new dependency, no
  multi-provider or archival infrastructure.

Unchanged and re-verified (section 4): the broadcast guard and every persistence guarantee,
evidence-completeness checks, RPC answer validation.

## 3. Changes to existing tests and rehearsal expectations

| File                       | Change                                                                                                                                                                                                                            | Why                                                                              |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `devnet-revision5.test.ts` | `classify(null, false, true)` = `not-included` replaced by `classify.length` = 2 (no history input).                                                                                                                              | The assertion encoded the F-R6-01 defect.                                        |
| `devnet-revision5.test.ts` | The COMPLETE command-line case keeps a finalized-succeeded and a finalized-failed signature (still COMPLETE, exit 0); the expired signature moves to a second run that must be `UNRESOLVED`, exit 1, `expired-inclusion-unknown`. | The revision 6 expectation (expired = `not-included`, COMPLETE) encoded F-R6-01. |
| `devnet-revision6.test.ts` | The "coverage from before the run" case now expects `expired-inclusion-unknown`, `UNRESOLVED`, exit 1, and the diagnostics line (was `not-included`, COMPLETE).                                                                   | Same.                                                                            |
| `devnet-revision6.test.ts` | The outcome-function case uses finalized-succeeded and finalized-failed for COMPLETE (the `not-included` state no longer exists).                                                                                                 | Type removed.                                                                    |
| `rehearse-local.sh` Part H | Journal failure: still `EVIDENCE_INCOMPLETE` (exit 3); instead of "unresolved 0", every unresolved signature must be `expired-inclusion-unknown`, the diagnostics line must be present, and `not-included` must not appear.       | The never-broadcast signature was resolved only through the removed proof.       |

No other assertion changed. Every revision 1–6 test passes.

## 4. Tests

`test/devnet-revision7.test.ts` has 9 deterministic tests (loopback JSON-RPC stub):

- the F-R6-01 reproduction (incomplete index, every revision 6 condition): B stays
  `expired-inclusion-unknown`, exit 1, `UNRESOLVED` with the maintainer note and diagnostics;
- the same run with a complete index: COMPLETE, and no diagnostic request;
- seven combinations of history indicators (first available block before, at or after the run
  start, missing run-start, JSON-RPC error, malformed values): the state and exit code never
  change;
- an index that returns nothing of the run;
- recovery requests only read methods;
- `classify` and `RESOLVED_STATES` (only finalized states);
- `reconcile` never calls the history indicator;
- the diagnostics formatter;
- no tool or runbook in `sdk/registry/devnet/` offers `not-included` as a state.

## 5. Final gates and risk register

The gate results (PASS, FAIL, BLOCKED, NOT RUN) are in the delivery's
`FINAL-ACCEPTANCE-GATES.md`. The risk register, renumbered by category (release blockers,
risks for explicit maintainer acceptance, operational restrictions, deferred improvements), is
in [`CRASH-SAFETY.md`](../../../sdk/registry/devnet/CRASH-SAFETY.md); the item numbers cited in
`REPORT-P5-REV6.md` refer to the revision 6 list. None of the risks is classified as accepted.
