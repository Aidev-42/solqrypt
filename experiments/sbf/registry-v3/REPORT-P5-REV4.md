# M5.6 P5 Phase 0 revision 4 — crash-safe evidence and authoritative step correspondence (report)

Baseline: P5 Phase 0 revision 3 (`M5.6-P1-P2-P3-P4-P5-phase0-rev3.patch`, SHA-256
`e881165d44965edf9bccfa1df7efab31536bace072a4b61a4259b67c2794ae6f`). Revision 3 was not
approved; this revision corrects findings F-R3-01 to F-R3-04 of its review.

- **Changed:** only the Devnet tooling (`sdk/registry/devnet/`) and its tests and documents.
- **Preserved:** the cryptographic implementation, the registry protocol and client
  (`sdk/registry/src/`), the on-chain program, the builds, the dependencies, the lockfile and
  P4 behaviour.
- **Not done:** nothing was deployed, funded, committed, pushed or published, and no Devnet or
  Mainnet endpoint was contacted.

**HOLD DEVNET; STOP for independent review.**

## 1. Reproduction on unmodified revision 3

Every finding was reproduced on the revision 3 code before any correction. The probe copied
that code, applied unchanged to `60ddbb1`, into an isolated directory, with the same built
packages. Faults were injected into `node:fs` for the evidence file only. Log:
`evidence/rev3-failures/rev3-findings.txt` (validation step `p5-rev3-failures`).

| Finding  | Status                         | Reproduction on revision 3                                                                                                                                                                                                                                                     |
| -------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| F-R3-01  | **confirmed**                  | 3 signatures durable (`fsync` returned), then SIGKILL inside the next update: the evidence file is 0 bytes and no signature is recoverable.                                                                                                                                    |
| F-R3-01b | **confirmed**                  | No injection: random SIGKILLs during repeated updates leave empty or torn evidence files and lose the last durable update in some runs (count in the log).                                                                                                                     |
| F-R3-03  | **confirmed**                  | Short write (half the bytes, count returned): no error; the file is truncated and unparseable. Zero-byte write: no error; the file is empty. `ENOSPC` or `EINTR`: an error is raised, but the file is already empty. In all four cases the 3 durable signatures are destroyed. |
| F-R3-04  | **confirmed**                  | First update written but its `fsync` failed: `abandon()` deleted the file holding the signature.                                                                                                                                                                               |
| F-R3-04b | **confirmed**                  | Placeholder write failed: 1 descriptor leaked, a 0-byte file left behind, and a retry refused ("exists").                                                                                                                                                                      |
| F-R3-02  | **confirmed** (function level) | D5 replay fragment and D6 revocation fragment in one slot, labels swapped, per-step counts unchanged: `checkScenarioSteps` reports 0 problems and `assessEvidence` 0 problems.                                                                                                 |

F-R3-02 is confirmed with synthetic same-slot finalized data. No rehearsal produced two scenario
transactions in one slot (0 shared slots in the native, WASM and localnet evidence), because
each transaction waits for `finalized` before the next is sent. On Devnet the same holds for
this scenario, but nothing in the evidence enforced it. No finding was left unconfirmed.

## 2. Corrections

### F-R3-01, F-R3-03, F-R3-04 — crash-safe persistence (`evidence-io.ts`, `acceptance-devnet.ts`, `recover-signatures.ts`)

The selected design is an append-only, checksummed signature journal (`<out>.journal`) plus
atomic evidence snapshots (temporary file, full write, `fsync`, `rename`, directory `fsync`).
Files are never truncated or rewritten in place. Every write loops over short writes, retries
interrupted and zero-byte writes up to a limit, and otherwise fails with `EvidenceIoError`
without touching durable content.

- `abandon()` keeps every file once any update was attempted.
- An initialization failure releases all descriptors and removes only the files it created.
- The reservation keeps a descriptor on its current file, so identity checks cannot be fooled
  by inode reuse.
- The acceptance tool journals every signature before replacing the snapshot. It prints
  signatures it could not persist (`UNPERSISTED …`) and stops before the next transaction
  after any persistence failure.
- `recover-signatures.ts` recovers from the journal alone and reports damaged records.

Design, guarantees on Linux, WSL2 and Windows, and residual risks:
[`sdk/registry/devnet/CRASH-SAFETY.md`](../../../sdk/registry/devnet/CRASH-SAFETY.md).

### F-R3-02 — authoritative transaction-to-step correspondence (`scenario-instructions.ts`, `verify-evidence.ts`)

- **Order.** Each transaction is positioned by (finalized slot, index in the finalized block).
  The index comes from `getBlock` for every slot shared by scenario transactions and for every
  step's first and last slot. A comparison inside one slot without a block index is a problem,
  so the check fails closed. A missing block, or a transaction absent from its block, is a
  problem too. The order of the evidence file is never used.
- **Relationships.** These are checked from instruction accounts and data, not labels:
  - owner A identity in every owner-A step, owner B identity in the owner-B steps, and the two
    differ;
  - complete fragment groups: the four offsets, one final fragment, one payer;
  - each D3 Activate, D4 Increment and D6 Revoke consumes exactly one group of its own step, on
    its stage, from its signer, staged after the previous consumer of that stage;
  - nonces N (D3), N+1..N+3 in order (D4) and N+4 (D6);
  - D5 replay staging is the third D4 authorization replayed: same stage, payer, nonce, expiry
    and signature bytes, staged after the last increment;
  - D5 landed failures target the D4 and owner stages;
  - rent recovery and owner B close only their own stages.

The same-slot substitution is now rejected even with a block order that suits it. So are a D3/D6
swap of fragments sharing stage and payer, and an owner A/owner B swap.

## 3. Changes to existing tests

| Test file                  | Change                                                                                                                                                                  | Why                                                                               |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `devnet-revision3.test.ts` | The step-correspondence tests take their instructions from `test/helpers/scenario-fixture.ts` (real builders, real accounts and data) instead of tag-only instructions. | The new relationship checks need accounts and data. Every assertion is unchanged. |
| `devnet-revision3.test.ts` | One source-inspection regular expression accepts the multi-line `reserveEvidence(` call.                                                                                | The call now spans several lines; the test checks the same fact.                  |

All revision 1, 2 and 3 tests pass.

## 4. Tests and rehearsal

`test/devnet-revision4.test.ts` has 32 tests. The persistence tests run in child processes that
drive the real writer with injected faults (`test/helpers/evidence-fault-child.ts`):

- SIGKILL inside a journal append, inside the snapshot write, before the rename and after the
  rename;
- 25 random SIGKILLs with no injection: no durable record or snapshot lost;
- short, transient and persistent zero-byte writes; transient and persistent interrupted writes;
- `ENOSPC` in the middle of a record, followed by recovery of later records; `fsync` failures;
- a failed first journal append or snapshot followed by `abandon()`;
- initialization failures: placeholder write, journal creation;
- a substituted file (`ESTALE`);
- existing evidence and existing journal preserved;
- 8 concurrent reservations of one path: exactly one winner;
- recovery from a torn journal with a damaged snapshot; checksum mismatch.

The F-R3-02 tests:

- builder index consistency;
- the three committed rehearsal runs accepted;
- the same-slot substitution;
- unresolved same-slot order;
- inverted block order;
- D3/D6, owner A/B and D4/D5 swaps;
- `withBlockOrder` with present, missing and incomplete blocks.

`rehearse-local.sh` Part G adds these live checks:

- the killed acceptance's append-only journal holds the 4 confirmed signatures with no damaged
  record;
- the signatures are recovered from the journal alone (no snapshot);
- a third swap (D5 replay / D6 revocation fragments) fails verification.

Every live verification now reads finalized block order through `getBlock`.

## 5. Validation

The delivery notes (`DELIVERY.md`) and the delivered logs give, for exactly this patch:

- the full suite;
- the clean-clone validation;
- the native, WASM and localnet rehearsals;
- the secret scan;
- PASS, FAIL, SKIPPED and BLOCKED reported separately.
