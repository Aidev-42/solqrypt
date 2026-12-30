# M5.6 P5 Phase 0 revision 5 — descriptor ownership, owned-only cleanup, fail-closed broadcasts, full signature reconciliation, execution status (report)

Baseline: P5 Phase 0 revision 4 (`M5.6-P1-P2-P3-P4-P5-phase0-rev4.patch`, SHA-256
`a8f507329e7a225c96262e4a77177342e01329b0219a26faf6aa18e43d109591`), not approved. This revision
corrects findings F-R4-01 to F-R4-05 of its review within the Devnet tooling
(`sdk/registry/devnet/`), its tests and documents.

- **Preserved:** the cryptographic implementation, the registry protocol and client
  (`sdk/registry/src/`), the on-chain program, the builds, the dependencies and lockfile, P4
  behaviour, and every earlier regression test.
- **Client change:** none was needed for F-R4-03, so no separate client design proposal was
  required.
- **Not done:** nothing was deployed, funded, committed, pushed or published, and no Devnet or
  Mainnet endpoint was contacted.

**HOLD DEVNET; STOP for independent review.**

## 1. Phase A: reproduction on unmodified revision 4

Every finding was reproduced on the revision 4 code before any correction. The code was copied
from its patch, applied to `60ddbb1`, into an isolated directory, with the same built packages.

- Offline findings: `probe-rev4.ts`.
- F-R4-03: `probe-rev4-broadcasts.sh`, on a local validator.
- Logs: `evidence/defect-reproduction/rev4-findings/` (validation step `p5-rev4-failures`).

| Finding  | Status                         | Reproduction on revision 4                                                                                                                                                                                                                                                                                                                                                         |
| -------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| F-R4-01  | **confirmed**                  | The directory `fsync` was made to fail after the rename. The update reports `EIO` and the new snapshot is in place, but the temporary file's descriptor (moved to `next`) is never returned or closed. One descriptor is still open after `close()`. The reservation re-pins by path.                                                                                              |
| F-R4-02  | **confirmed**                  | `<out>.tmp-<pid>-1` was pre-created with sentinel content. The exclusive open fails (`EEXIST`) and the cleanup deletes the sentinel, a file the writer never created.                                                                                                                                                                                                              |
| F-R4-03  | **confirmed** (live)           | Persistence failure once the first enrollment transaction is confirmed: with a journal failure, **9** further owner-A transactions were broadcast and landed after the failing record; with a snapshot failure, **10**. The remainder of the 11-transaction enrollment ran on, because the client ignores handler exceptions and the run stopped only when the operation returned. |
| F-R4-04  | **confirmed**                  | Journal with sent-only signatures. One was finalized before the crash, one is unknown to the cluster, one is pending. `recover-signatures` printed `sent` for all three, did not reconcile them, and exited 0 ("PASS").                                                                                                                                                            |
| F-R4-05  | **confirmed**                  | A finalized signature whose execution failed was reported as `finalized` and counted towards the pass.                                                                                                                                                                                                                                                                             |
| F-R4-05b | **confirmed**                  | Finalized `getTransaction` without metadata was read as `err: null` (success) with fee 0.                                                                                                                                                                                                                                                                                          |
| F-R4-05c | **confirmed** (function level) | `checkDeploymentTransactions` counted the bytes of a failed loader Write as written. End to end, `assessEvidence` already rejected deployment records holding a failed transaction.                                                                                                                                                                                                |

No finding was left unconfirmed.

## 2. Phase B: corrections

### F-R4-01: descriptor ownership (`evidence-io.ts`)

Right after the rename, the old descriptor is closed and the temporary file's descriptor is moved
into the reservation, before the directory flush. If the flush fails, the error is still
reported, the new snapshot stays owned and no descriptor leaks.

### F-R4-02: owned-only cleanup (`evidence-io.ts`)

- Temporary names carry 16 random hex digits. A name that already exists is skipped, never
  touched (5 attempts).
- Cleanup removes a temporary file only while its own open descriptor still names it (same
  inode, still linked), so a file created by anyone else is never deleted.
- Reservation initialization cleanup uses the same descriptor-bound rule.
- `writeEvidenceExclusive` deletes its file only if the write itself failed. Complete content
  whose flush failed is kept.

### F-R4-03: fail closed before the next broadcast (`broadcast-guard.ts`, `acceptance-devnet.ts`)

Investigation:

- Every broadcast of the acceptance tool goes through an RPC transport: the client's
  `RegistryRpc.sendTransaction` and the raw sends' `@solana/kit` `sendTransaction`.
- The client swallows send errors, but treats any non-`RpcFailure` error from its reads as final.

The smallest safe solution is therefore in the transport, and the client stays unchanged:

- Every transport is wrapped: the client's, the Devnet-ELF view and the tool's own.
- Before the first broadcast of a signed transaction, its signature and recent blockhash
  (decoded from the wire) are journaled and flushed. If that fails, or any persistence failure
  happened earlier, the broadcast is refused.
- After the first failure, every request is refused before it reaches the network. The client
  operation stops at its next request, and nothing further is broadcast.

Results:

- Real client, in-memory ledger: 0 broadcasts after the failure.
- Live local validator (rehearsal Part H): 0 further transactions and none landed without a
  durable record, for both a journal failure and a snapshot failure.

This also closes the revision 4 residual window in which a transaction could be broadcast
before its signature was journaled.

### F-R4-04: full reconciliation (`recover-signatures.ts`)

Every recorded signature is reconciled, whatever event was recorded for it (before broadcast,
sent, confirmed or failed). Each ends in one of six states:

| State                      | Resolved?                                                 |
| -------------------------- | --------------------------------------------------------- |
| `finalized-succeeded`      | yes                                                       |
| `finalized-failed`         | yes                                                       |
| `expired-not-landed`       | yes (from the recorded blockhash, via `isBlockhashValid`) |
| `pending-not-finalized`    | no                                                        |
| `not-found-may-still-land` | no                                                        |
| `unknown-no-blockhash`     | no                                                        |

Unresolved signatures are re-read for up to `--wait-seconds`, then reported. The tool prints
`COMPLETE` (exit 0) only when none is unresolved, and otherwise `INCOMPLETE` (exit 1).

### F-R4-05: execution status

- Recovery shows `finalized-failed`, with the execution error, and never counts it as success.
- `kitFetchTx` marks a finalized transaction without metadata as `executionKnown: false`.
  Verification then reports "execution status unavailable", and `deploy-record` refuses it.
- `checkDeploymentTransactions` reports failed or unknown-status loader transactions and counts
  none of their instructions.
- Expected negative-test transactions (D5 landed failures) stay classified by comparing the
  recorded error with the chain's execution error (tested both ways).

## 3. Changes to existing tests

| Test file                  | Change                                                                                          | Why                                                                                    |
| -------------------------- | ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| `devnet-revision3.test.ts` | The exact expected objects of `collectSignatures` gain the new `blockhash` and `events` fields. | `collectSignatures` now returns them. The check is still exact equality, not weakened. |

No other existing test changed. Every revision 1–4 test passes.

## 4. Tests and rehearsal

`test/devnet-revision5.test.ts` has 21 deterministic tests:

- **Persistence faults** (child process with injected `node:fs` faults):
  - directory flush failure after the rename;
  - revision 4 temporary-name collision;
  - a file created at the chosen temporary path just before the open;
  - every attempt colliding.
- **Broadcast guard**:
  - wire decoding;
  - persist-before-send and refuse-after-failure semantics;
  - the real registry client on the in-memory ledger, where a failure before the third broadcast
    or after the first confirmation leaves 0 broadcasts after it;
  - the unfailed enrollment completing through the guard.
- **Recovery**: classification, reconciliation of every state, re-reads, and the command line
  against a loopback JSON-RPC stub (`INCOMPLETE` and `COMPLETE` cases).
- **Execution status**: metadata-less transactions, verification of success, expected failure
  and unknown status, and failed loader Writes.

`rehearse-local.sh` Part H runs on the local validator, with a test-only preload
(`test/helpers/persistence-fault-preload.mjs`). For a journal failure and for a snapshot failure
during the enrollment it checks:

- the run stops with the fail-closed refusal;
- no owner-A transaction lands after the failure, and none lands without a durable record;
- `recover-signatures` reports `COMPLETE`, including the never-broadcast signature as
  `expired-not-landed`.

## 5. Validation and residual risks

`DELIVERY.md` and the delivered logs give PASS, FAIL, SKIPPED, BLOCKED and NOT RUN separately.

The remaining Windows, WASM, `npm audit signatures` and durability limitations are listed in
[`CRASH-SAFETY.md`](../../../sdk/registry/devnet/CRASH-SAFETY.md) and `DELIVERY.md`. They are
open items for a maintainer decision; none is classified as accepted.
