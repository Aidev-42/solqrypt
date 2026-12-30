# M5.6 P5 Phase 0 revision 6 — evidence completeness, non-inclusion proof, RPC answer validation, explicit recovery outcomes (report)

Baseline: P5 Phase 0 revision 5 (`M5.6-P1-P2-P3-P4-P5-phase0-rev5.patch`, SHA-256
`59e76af1c949f19db3020aefc8826500c785ae190777c7baf559f22c9f48ed3d`), not approved. This revision
corrects the recovery findings F-R5-01 to F-R5-04 of its review within the Devnet tooling
(`sdk/registry/devnet/`), its tests and documents.

- **Preserved:** the cryptographic implementation, the registry protocol and client
  (`sdk/registry/src/`), the on-chain program, the builds, the dependencies, manifests and
  lockfile, P4 behaviour, the revision 5 broadcast guard and its fail-closed behaviour, and every
  earlier regression test (changes to revision 5 tests: section 3).
- **Not done:** nothing was deployed, funded, committed, pushed or published, no owner key was
  generated, and no Devnet or Mainnet endpoint was contacted.

**HOLD DEVNET; STOP for independent review.**

## 1. Phase A: reproduction on unmodified revision 5

Every finding was reproduced on the revision 5 code before any correction. The code was copied
from its patch, applied to `60ddbb1`, into an isolated directory, with the same built packages,
and run against a loopback JSON-RPC stub (`probe-rev5.ts`, validation step `p5-rev5-failures`,
logs `evidence/defect-reproduction/rev5-findings/`).

| Finding  | Status        | Reproduction on revision 5                                                                                                                                                                                                                                                                                         |
| -------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| F-R5-01  | **confirmed** | A journal with valid records plus one record with a bad checksum, whose signature is absent from the snapshot: `COMPLETE`, exit 0. The damaged record's signature is not reported at all.                                                                                                                          |
| F-R5-01b | **confirmed** | A header naming another evidence file and another mode, and a record without a `signature` field: `COMPLETE`, exit 0. Only checksums and JSON syntax were checked, not schemas or header consistency.                                                                                                              |
| F-R5-01c | **confirmed** | A record with an invalid signature value: recovery aborts (exit 2); the valid, finalized signature of the same journal is lost from the output.                                                                                                                                                                    |
| F-R5-02  | **confirmed** | Simulated pruned history: a landed transaction reported as not found, blockhash expired. Revision 5 classifies it `expired-not-landed` and reports `COMPLETE`, exit 0. Blockhash validity was read at `processed`.                                                                                                 |
| F-R5-03  | **confirmed** | The stub returns 1 status for 2 signatures. `statuses[n] ?? null` turns the omitted entry into an explicit "not found", then `expired-not-landed`, `COMPLETE`, exit 0.                                                                                                                                             |
| F-R5-04  | **confirmed** | 4 of 4: placeholder snapshot with a header-only journal; placeholder snapshot without a journal; placeholder snapshot with an empty (0-byte) journal; snapshot with signatures and no journal. Each reports `COMPLETE`, exit 0 (default expected count 0). Revision 6 tests also cover the case with neither file. |

## 2. Phase B: corrections (`recover-signatures.ts`, `evidence-io.ts`, `acceptance-devnet.ts`)

Recovery now answers two separate questions and never merges them.

### Evidence completeness (F-R5-01, F-R5-04)

`assessEvidenceFiles` establishes completeness only from a journal that:

- starts with a header record: journal tag, this evidence file's basename, and the acceptance
  tool's reservation placeholder (tool `solqrypt-devnet-acceptance`, evidence format `version`
  2, a valid mode, a valid program address), with no other field. The placeholder's `version`
  takes the header's `version` field (`reserveEvidence` spreads the placeholder after the
  journal fields), so a real acceptance header carries `version: 2`;
- has no damaged record (checksum, truncation, bad separator) and no schema-invalid record.
  `recordSchemaProblem` allows exactly: signature events (`broadcast`, `sent`, `confirmed`,
  `failed`) with `event`, `label`, `signature` and optional `slot` and `blockhash`, all valid;
  `stopped`; one `run-start`. Unknown events and extra fields are invalid;
- has no second header and no second run-start record;
- contains every signature of the snapshot, and a readable snapshot agrees with the header on
  tool, mode and program.

A missing snapshot alone does not prevent completeness: a valid journal is sufficient (the
legitimate journal-only recovery is kept). `readJournal` (additive change) also returns the
parsed entries with their line numbers and the invalid lines' text.

Recoverable information is preserved. Candidate signatures are extracted from damaged and
schema-invalid records and reconciled, tagged `[unverified: from a damaged record]`, and
snapshot-only signatures are tagged `[snapshot only]`; neither ever counts as evidence. An
invalid value no longer aborts recovery.

### Expiry is not proof of non-inclusion (F-R5-02)

- Blockhash validity is read at `finalized`. Valid means "may still land"
  (`not-found-may-still-land`); invalid means only "can no longer land".
- The acceptance tool appends a `run-start` record with the `finalized` slot after the genesis
  check, before the client is created and before any broadcast; a persistence failure stops the
  run before any transaction.
- `not-included` (resolved) needs all of: not found with history search; blockhash invalid at
  `finalized`; the node's `getFirstAvailableBlock` at or before the run-start slot; and a status
  returned by the same node for at least one other signature of the run. Otherwise the state is
  `expired-inclusion-unknown` (unresolved). Recovery never signs, sends or rebroadcasts.
- The limitations of these checks are open residual risks (`CRASH-SAFETY.md`, items 4, 9, 10).

### RPC answer validation (F-R5-03)

`validateStatuses` requires an array with exactly one entry per requested signature, each `null`
or an object with a valid `confirmationStatus` (`processed`, `confirmed`, `finalized`) and an
`err` field. Blockhash validity must be a boolean. Anything else raises `RpcResponseInvalid`:
the signatures are `rpc-response-invalid` (unresolved) and are re-read. An omitted entry is never
read as `null`.

### Explicit outcomes and exit codes (F-R5-04)

| Outcome               | Exit | Condition                                                                                                              |
| --------------------- | ---- | ---------------------------------------------------------------------------------------------------------------------- |
| `COMPLETE`            | 0    | Evidence complete; every recorded signature resolved; at least `--expect-confirmed` succeeded                          |
| `UNRESOLVED`          | 1    | Evidence complete; a signature unresolved, or fewer succeeded than expected                                            |
| `REFUSED`             | 2    | Not acceptance evidence, or invalid arguments                                                                          |
| `EVIDENCE_INCOMPLETE` | 3    | Completeness not established; readable signatures reconciled when the network is known                                 |
| `EVIDENCE_MISSING`    | 3    | Neither snapshot nor journal; no network access                                                                        |
| `EMPTY_RUN`           | 4    | Valid journal without any signature record (demonstrably no broadcast); `UNRESOLVED` if a confirmed count was expected |

Without a valid header and without a readable snapshot, the network of the run is unknown:
signatures are listed as `not-reconciled`, nothing is contacted, outcome `EVIDENCE_INCOMPLETE`.
The output prints, separately, `evidence completeness: VERIFIED | NOT ESTABLISHED (reasons)` and
`signature reconciliation: X of Y readable signatures resolved (…)`.

### Broadcast paths (verification, no change needed)

Every acceptance broadcast path goes through the revision 5 guard:

- client sends: the client's transport is `broadcastGuard.guard(fromKitRpc(kit))`;
- raw sends and their rebroadcasts (`integration/raw.ts`, every 6 polls): `env.kit`, which is the
  guarded `@solana/kit` RPC; the acceptance file has no direct `sendTransaction` and a single
  RPC construction, wrapped by the guard.

The guard still journals each signed transaction's identity durably before its first broadcast
and refuses everything after the first persistence failure. Both are now pinned by a static test
and by a dynamic test in which a raw send's rebroadcast is refused after a failure (section 4).

### Found by the preliminary rehearsal

The first rehearsal run of revision 6 (log kept: `evidence/rehearsal-prerun/`) failed two Part G
checks. The header check required `version: 1`, but the real acceptance header carries 2 (above);
the unit-test fixtures had omitted the placeholder's `version`, so the tests had not caught it.
Recovery correctly reported `EVIDENCE_INCOMPLETE` (never `COMPLETE`), but for the wrong reason.
Corrected before the final validation: the header check now expects the acceptance placeholder
exactly, the test fixtures use the real placeholder, and a new test pins the placeholder in
`acceptance-devnet.ts` and refuses malformed headers. The final runs (section 5) use the
corrected code.

## 3. Changes to existing tests

| Test file                  | Change                                                                                                                                                                                                                            | Why                                                                                                                                  |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `devnet-revision5.test.ts` | `classify(null, false)` expects `expired-inclusion-unknown` (was `expired-not-landed`); a new assertion `classify(null, false, true)` = `not-included`. The reconcile expectation for the expired signature changes accordingly.  | F-R5-02: the revision 5 expectation encoded the defect (expiry taken as non-inclusion). The state is still checked exactly.          |
| `devnet-revision5.test.ts` | The command-line fixture's reservation placeholder gains `version: 2` and a `programId`, as in `acceptance-devnet.ts`.                                                                                                            | Revision 6 validates the journal header against the real acceptance placeholder; the fixture was incomplete.                         |
| `devnet-revision5.test.ts` | The command-line stub answers `getFirstAvailableBlock` (0) and the stub journal has a `run-start` record; the output expectations use the new outcome lines (`outcome: UNRESOLVED — …`, `outcome: COMPLETE — …`, `not-included`). | The command line now prints explicit outcomes and needs history coverage to prove non-inclusion. The same cases still pass and fail. |

No assertion was removed and no other existing test changed. Every revision 1–5 test passes.

## 4. Tests and rehearsal

`test/devnet-revision6.test.ts` has 27 deterministic tests (loopback JSON-RPC stub, no cluster):

- **F-R5-01:** damaged record absent from the snapshot (exit 3, candidate reconciled as
  unverified); header for another file and mode with schema-invalid records; invalid signature
  value; torn final record; second header and second run-start; the real acceptance placeholder
  and malformed headers; schema and candidate units.
- **F-R5-02:** no run-start record; history pruned after the run start; no indexed signature;
  proven non-inclusion (`not-included`, `COMPLETE`); blockhash still valid; recovery only reads.
- **F-R5-03:** `validateStatuses` (short, extra, non-array, malformed entries); short answer
  through the command line (`rpc-response-invalid`, never `null`); non-boolean blockhash
  validity; an invalid answer followed by a valid one.
- **F-R5-04:** no evidence (`EVIDENCE_MISSING`, no request); header-only journal (`EMPTY_RUN`,
  exit 4; `UNRESOLVED` with `--expect-confirmed 1`); snapshot without journal; empty journal
  file; snapshot signatures absent from the journal; headerless journal without snapshot;
  valid journal without snapshot (`COMPLETE`); the outcome function.
- **Broadcast paths:** the static audit of `acceptance-devnet.ts` and `raw.ts`; a raw send under
  the guard persists before its first broadcast and its rebroadcast is refused after a failure.

`rehearse-local.sh` (local Agave v4.4.2 validator):

- Part G: the killed run's recovery is `COMPLETE` with `evidence completeness: VERIFIED`; the
  journal-only copy keeps its file name (the header names it) and is `COMPLETE` with
  `snapshot readable: false`.
- Part H: after a journal failure, `EVIDENCE_INCOMPLETE` (exit 3) with every readable signature
  reconciled (`unresolved 0`); after a snapshot failure, `COMPLETE`. In both, nothing is
  broadcast after the failure and every landed transaction was journaled before its broadcast.

## 5. Validation and residual risks

`DELIVERY.md` and the delivered logs give PASS, FAIL, SKIPPED, BLOCKED and NOT RUN separately and
distinguish signature reconciliation from evidence completeness.

The remaining Windows, WASM, `npm audit signatures`, durability and RPC-history limitations are
listed in [`CRASH-SAFETY.md`](../../../sdk/registry/devnet/CRASH-SAFETY.md) and `DELIVERY.md`.
They are open items for a maintainer decision; none is classified as accepted.
