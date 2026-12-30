# M5.6 P5 Phase 0 revision 2 — findings F15–F17 (report)

Baseline: P5 Phase 0 revision 1 (`M5.6-P1-P2-P3-P4-P5-phase0-rev1.patch`, SHA-256
`a75dd4bee89c17b271f6c4d3165575f7814f2cbae2e9cfddc2fe50844f00c1ea`). The review accepted F11–F13
and the decisions on the loopback-only Devnet-ELF RPC view, the P4 command-line default
`localnet` and the unmeasured deployer cost of recovered deployments. This revision is limited to
evidence integrity (F15–F17): no cryptographic change, no new dependency, no change to the client,
the program, the builds or the P4 integration scripts. Nothing was deployed to Devnet, no airdrop
was requested on Devnet, no funds were moved, no Devnet or Mainnet endpoint was contacted, nothing
was committed, pushed or published. **STOP for independent review.**

## 1. Findings and corrections

### F15 — deployment evidence completeness

Cause: `assessEvidence()` compared the number of deployment transactions with the record's own
`minimumTransactions`, so a record reduced to its deploy transaction with `minimumTransactions: 1`
passed.

Correction:

- The minimum is derived from the pinned binary: ⌈95,280 / 916⌉ = 105 Write transactions plus the
  buffer creation and the deploy = **107** (`MIN_DEPLOYMENT_TRANSACTIONS`). A declared minimum
  that differs is itself a problem; the record's ELF size must be the pinned 95,280 bytes.
- Offline structure: exactly one buffer creation, first; exactly one deploy, last; at least 105
  Writes; no other label; every transaction under the `deployment` step; slots in order; the
  buffer address recorded.
- On-chain (D8, `verify-evidence.ts`, and before `deploy-record.ts` writes anything): every
  deployment transaction is decoded (`deploy-instructions.ts`). The first is the loader-v3
  InitializeBuffer of the recorded buffer; every Write targets that buffer with the same buffer
  authority and carries exactly the bytes of the pinned binary at its offset; together the Writes
  cover every byte; the last is DeployWithMaxDataLen of the recorded program and ProgramData from
  that buffer with a maximum length equal to the binary size; each recorded label must match
  what its transaction does. `deploy-record.ts` now derives labels from the decoded instructions.

### F16 — D8 verification bound to the exact evidence

Cause: the report accepted any verification record that said PASS.

Correction:

- `verify-evidence.ts` writes a version 3 record with a `binding`: SHA-256 of the exact bytes of
  the scenario and deployment evidence files, mode, genesis, topology, program IDs, binary
  hashes, scenario and deployment transaction counts and the SHA-256 of the sorted signature set.
- `report-devnet.ts` recomputes the binding from the files it is given
  (`checkVerificationBinding`) and refuses the record unless every field matches, `pass` is true,
  there are no mismatches and every transaction was verified. Real Devnet evidence cannot be
  reported without a bound record. The report prints both digests.

### F17 — existing evidence preserved

Cause: `harness.writeEvidence()` (P4) overwrites, and the Devnet tools used it or plain
`writeFileSync`.

Correction:

- `evidence-io.ts`: `writeEvidenceExclusive` (flag `wx`; refuses existing files, directories and
  dangling links, after the secret guard) and `assertOutputAbsent`. Used by the preflight, the
  acceptance tool (refusal, final and incomplete evidence), the verification and the deployment
  record / recovery. Each tool refuses an existing output path before any network access or
  transaction. The P4 writer is unchanged and no Devnet tool uses it (tested).
- If the acceptance run fails after transactions have landed, the records gathered so far are
  written as `incomplete` evidence (exclusive), which never verifies.
- `deploy-devnet.sh` and `cleanup-devnet.sh` run with `noclobber`; the intent copy next to the
  keys carries a UTC timestamp, so earlier intents are kept.

## 2. Failures demonstrated on revision 1

Run against the revision 1 code in isolation (its patch applied to `60ddbb1`, same built
packages, its committed rehearsal files; validation step `p5-rev1-failures`):

| Finding | Revision 1                                                                                                                   | Revision 2 (`test/devnet-revision2.test.ts`)                                              |
| ------- | ---------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| F15     | `assessEvidence(native, 1-transaction deployment, minimumTransactions 1)`: 0 problems, `single-program`                      | "deployment transactions incomplete: 1, at least 107", declared minimum, creation, Writes |
| F16     | report for the native evidence with `verification-localnet.json`: "Re-verification (D8): PASS — 154 transactions"            | "mismatched verification record" (and for every single tampered binding field)            |
| F17     | `writeEvidence()` replaced an existing file; acceptance (2), verification (1) and deployment record (1) wrote with overwrite | exclusive creation; the three tools refuse an existing output before any network access   |

## 3. Tests

`test/devnet-revision2.test.ts` (52 tests): the derived minimum; the reviewer's F15 reproduction
and 10 structural mutations of the real rehearsal deployment record; loader-v3 decoding and 10
instruction-level failures (uncovered chunk, wrong bytes, other buffer, other program, maximum
length, mislabel, missing creation or deploy, foreign transaction, empty); the F16 reproduction
with the committed files, a forged version 3 record, and 15 single-field binding mismatches; the
F17 reproduction, links and directories, and the acceptance, verification and recovery
command lines refusing existing outputs with the original file unchanged. The revision 1 fixture
of `test/devnet-revision1.test.ts` gained the two fields the stricter rules require (`elfBytes`,
`buffer`).

`rehearse-local.sh` adds Part F: the report refuses the native evidence with the localnet and with
the WASM verification records; acceptance and verification refuse existing outputs and the files
stay unchanged.

## 4. Validation

The full suite, the clean-clone validation and the list of skipped, blocked and failed checks
for exactly this patch are in the delivery notes (`DELIVERY.md`) and the delivered logs.
