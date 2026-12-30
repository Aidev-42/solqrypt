# M5.6 P5 Phase 0 revision 1 — findings F11–F14 (report)

Baseline: P5 Phase 0 (`M5.6-P1-P2-P3-P4-P5-phase0.patch`, SHA-256
`e99d4b4b26d7d0de5cd794da57675ca1bfdeac64539a4fadbea80dccafbf1ac3`), on P4 revision 2.
Decision of the review: **HOLD DEVNET**. This revision corrects F11–F14. Nothing was deployed to
Devnet, no airdrop was requested on Devnet, no funds were moved, no Devnet or Mainnet endpoint
was contacted, no key of the owner was generated or requested, nothing was committed, pushed,
merged or published. **STOP for independent review.**

## 1. Findings and corrections

### F11 — network binding (blocking)

Cause: `integration/harness.ts` bound every ML-DSA key to `networkIdFor('localnet')`, and
`acceptance-devnet.ts` reused `mlDsaKey()`. On Devnet the client builds Devnet-domain messages,
which those keys refuse (`AUTHORIZER_REFUSED: message for another network`); the original tool
would only have noticed after its first enrollment transaction had landed. The P5 Phase 0
rehearsal did not catch it because it ran the scenario with the localnet build only.

Correction:

- `Args.network` (`localnet` | `devnet`) is explicit and validated by `parseNetwork` (missing →
  `UNSUPPORTED_CLUSTER`, Mainnet names → `MAINNET_REJECTED`); the P4 command line accepts `--network` (validated;
  `localnet` when omitted, so the P4 tests and interface are unchanged) and `run-local.sh` passes
  `--network localnet` explicitly. Keys are
  bound to `networkIdFor(args.network)`; the harness client uses the same network as its cluster.
- Run profiles (`common.ts`) bind mode, build, network id, genesis and Explorer use together:
  `devnet`, `rehearsal-devnet-elf` (actual Devnet build on a loopback validator, Devnet-domain
  messages) and `rehearsal-localnet` (P4 configuration).
- `acceptance-devnet.ts` derives the network from the profile and proves the binding of both keys
  before any transaction (`network-binding.ts`): declared network and 32-byte id equal the
  profile; an inert probe (expiry slot 0) is signed for the build's network (3,309 bytes) and
  refused for the other network (`AUTHORIZER_REFUSED`) and for Mainnet (`MAINNET_REJECTED`). A
  failure stops the run with zero transactions. The record is part of the evidence.
- Isolated local acceptance of the actual Devnet ELF: `--rehearsal-devnet-elf` runs the full
  D1–D8 scenario against the Devnet build deployed on a loopback validator by `deploy-devnet.sh`
  itself. The client (unchanged) refuses non-Devnet genesis hashes, so only in this mode it reads
  the validator through `devnet-elf-rpc.ts`, which presents the Devnet genesis hash — guarded:
  loopback endpoint only, real genesis must not be Devnet, Mainnet or testnet (complete compare),
  program must hold the pinned Devnet build; the evidence records the real genesis. Production
  safeguards (client, network checks, Devnet tools) are unchanged.

### F12 — preflight and deployment safety

- Preflight purposes: `info` (never ready), `deploy` (ready only with all four roles configured
  and funded and the program ID confirmed unused), `accept` (ready only with the three scenario
  roles funded and exactly the build at the program ID). Blockers are listed.
- Confirmed absence vs RPC error: the program ID is read with `getMultipleAccounts` at
  `finalized` and its context slot; an RPC error or malformed response is a failed check
  (`programIdState: unknown`), never absence. Features, loader, rent and balances report RPC
  errors as failed checks instead of throwing.
- Stored preflight records (`validatePreflightRecord`, `gate.ts check-preflight`): tool and
  version, purpose, mode, ready, endpoint host, genesis, binary, program ID and all role
  addresses must match; the timestamp must be strict UTC ISO-8601, not more than 60 s in the
  future and not older than 60 minutes.
- Approval phrases are bound to action, cluster label and endpoint host
  (`DEPLOY <ID> IN DEVNET AT api.devnet.solana.com`, `RUN ACCEPTANCE ON <ID> IN …`,
  `CLOSE BUFFER …`, `TRANSFER UPGRADE AUTHORITY …`); an approval for another endpoint or cluster
  does not match.
- `acceptance-devnet.ts` stops before any write when D1 (acceptance preflight), D2 (program hash)
  or the network binding fails, and records the refusal with zero transactions.
- `deploy-devnet.sh` checks the chain state with `recovery.ts` (an RPC error stops it) and
  refuses test hooks and rehearsal approvals outside a rehearsal.

### F13 — interrupted deployment recovery

- `deploy-devnet.sh` writes the deployment intent (public: mode, endpoint host, genesis, program
  ID, buffer, deployer, upgrade authority, build hash and size) to the evidence directory and
  next to the keys **before** anything is sent.
- `recovery.ts` classifies the state from the intent alone, at `finalized`: `not-started`,
  `buffer-partial`, `buffer-complete`, `buffer-inconsistent` (every 916-byte chunk is compared
  with the build; written chunks must equal it, others must be empty), `deployed`, `pending`
  (confirmed and finalized differ — every action refused) and `foreign` (wrong owner, type,
  authority, build or upgrade authority). RPC errors are thrown, never classified.
- `deploy-devnet.sh --resume` continues an interrupted upload (identical intent, resumable
  state, phrase `RESUME DEPLOY …`); a new deployment over an interrupted one is refused.
- `cleanup-devnet.sh` works from the intent: `plan`, `close-buffer` (only this run's buffer,
  owner loader-v3, authority one of the run's keys, phrase bound to endpoint and cluster, state
  re-read afterwards), `recover-evidence` (state `deployed`, evidence missing: writes it from the
  buffer's history; an existing file is never overwritten), `close-program`.
  `upgrade-authority.sh` also works from the intent and requires state `deployed`.
- `deploy-record.ts` never overwrites evidence and records exact wire sizes.

### F14 — evidence verification

- `verifyTransactions` rejects an empty list and any transaction without slot, fee, compute
  units or size, and compares the exact wire size and the program named by the transaction
  (registry program for the scenario, loader-v3 for the deployment) at `finalized`.
- `evidence-rules.ts` (offline) requires: every scenario step with its exact transaction count
  (D3 11, D4 1 + 16, D5 4 + 2 landed, D6 5 + 3, owner B 3 + 2), every gate passed, the expected
  simulated outcomes (`NONCE_MISMATCH`, `STAGE_INCOMPLETE`, `INVALID_STATE`) and landed refusals,
  no other failed transaction, unique receipts (also across deployment and scenario), measured
  CU ≤ 1.4M and size 1–1,232 bytes, network/network-id/binary/genesis of the mode, Explorer links
  only on Devnet, complete deployment evidence with exactly one deploy instruction. Real Devnet
  evidence and the Devnet-ELF rehearsal must name the same program, genesis and build in the
  deployment and the scenario (`single-program`); only a `rehearsal-localnet` scenario may be
  paired with another program, reported explicitly as `two-program-rehearsal`.
- D7 in the acceptance tool now requires measured CU, size, fee and slot for every transaction;
  owner B's partial-enrollment transactions are measured from the finalized transaction.
- `report-devnet.ts` refuses to render incomplete Devnet evidence and states the topology.

## 2. Failures demonstrated on the original P5 Phase 0

The reviewer's reproductions were run against the original P5 Phase 0 code (the original patch
applied to `60ddbb1`, its `devnet/` and `integration/` directories run in isolation with the same
built packages; validation step `p5-original-failures`):

| Finding | Original P5 Phase 0                                                                                                                                                                                                                                                       | Revision 1 (regression test in `test/devnet-revision1.test.ts`)                           |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| F11     | Harness key, native and WASM: localnet activation message signed (3,309 bytes); Devnet activation message `AUTHORIZER_REFUSED: message for another network`                                                                                                               | Devnet-bound key signs the Devnet activation message (3,309 bytes), both backends         |
| F12     | `runPreflight` with empty roles and a mocked RPC: `status ready`; an RPC error on the program ID made `runPreflight` throw                                                                                                                                                | not ready, blockers listed; the RPC error is a failed `program-id` check (`unknown`)      |
| F13     | `cleanup-devnet.sh close-buffer` without deployment evidence: `REFUSED: --keys and --deploy-evidence are required`; nothing recorded before the deployment; the advice "resume with the same command" was refused by the script's own "use a new evidence directory" gate | intent written first; `plan`, `--resume`, `close-buffer`, `recover-evidence` work from it |
| F14     | `verifyTransactions` with an empty list: 0 mismatches; a transaction without slot, fee and compute units: 0 mismatches                                                                                                                                                    | "no transactions recorded"; each missing measurement is a mismatch                        |

Outputs: `results/p5-rev1/original-failures/`.

## 3. Rehearsal (local validator only; not Devnet evidence)

`rehearse-local.sh` on Agave v4.4.2 (validator on loopback, local faucet only, throw-away keys),
final run from the full validation; evidence in `results/p5-rev1/rehearsal/` (36 checks PASS,
0 FAIL, status 0):

| Part | What ran                                                                                                                                                            | Result                                                                                                                                                                                                                                                                                                             |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A    | Deployment preflight; 11 gate refusals of `deploy-devnet.sh`                                                                                                        | ready (roles funded, program ID unused); refused: Mainnet URL, localnet build, `--rehearsal-localnet`, Devnet mode on http, test hook outside rehearsal, informational, stale (61 min) and future preflights, other endpoint (`localhost` vs `127.0.0.1`), no terminal, approval for another cluster; nothing sent |
| A    | Interruption after the intent                                                                                                                                       | exit 3, intent present, state `not-started`                                                                                                                                                                                                                                                                        |
| A    | Upload killed once the buffer existed, then `--resume`                                                                                                              | state `buffer-partial`; a new deployment refused; resumed: 107 finalized transactions, dumped hash = Devnet build, state `deployed`                                                                                                                                                                                |
| A    | Acceptance preflight; D1–D8 on the **actual Devnet build** with Devnet-domain messages, native backend and (second set of owners) WASM backend, on the same program | ready; 8/8 gates each; 47 transactions each; binding of both keys proven (probe 3,309 bytes, other network `AUTHORIZER_REFUSED`, Mainnet `MAINNET_REJECTED`); max 1,046,395 CU, 1,216 bytes; scenario spend 0.006916600 SOL = estimate                                                                             |
| A    | D8 verification                                                                                                                                                     | native and WASM: 154 signatures (47 + 107) re-verified at `finalized`, 0 problems, `single-program`                                                                                                                                                                                                                |
| B    | Upload killed, buffer closed with `close-buffer`                                                                                                                    | `buffer-partial`; another run's buffer and a phrase without cluster/endpoint refused; closed, rent returned (deployer 9.335637120 → 9.999980000 SOL), state `not-started`                                                                                                                                          |
| B    | Deployment stopped after success, before the evidence                                                                                                               | exit 3, no evidence, state `deployed`; `recover-evidence` wrote it (every transaction, cost "not measured"); a second recovery refused, file unchanged                                                                                                                                                             |
| C    | Acceptance against an undeployed program; wrong approval phrase                                                                                                     | stopped at D1 with exit 2, refusal recorded with 0 transactions; phrase refused; no balance changed                                                                                                                                                                                                                |
| D    | `verify-evidence` on emptied evidence and on a deployment of another program                                                                                        | both FAIL as required                                                                                                                                                                                                                                                                                              |
| E    | P4 configuration: localnet build, localnet-domain messages                                                                                                          | 8/8 gates; 154 signatures re-verified, 0 problems, reported as `two-program-rehearsal`                                                                                                                                                                                                                             |

The P5 Phase 0 rehearsal in `results/p5-rehearsal/` is kept as recorded; it uses the version 1
evidence format and the two-program topology, and is superseded by `results/p5-rev1/`.

## 4. Validation

| Run                                                       | Result                                                                                                                                                                                          |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Full suite (P4 rev2 checks + P5 rev1 checks, `logs-p5r1`) | 74 checks: 72 passed, 2 BLOCKED (as in P4 rev2); two checks first failed with rc 127 because the validation script called them by a relative path, and passed when rerun with the absolute path |
| Clean clone with the combined patch                       | recorded in the delivery notes (`DELIVERY.md`)                                                                                                                                                  |

Included: Rust workspace (fmt, check, test, clippy, doc, crypto tests); npm CI steps; SDK tests
767 passed + 2 skipped; registry tests 388 (257 P4 unchanged + 45 Devnet tooling + 86 revision 1
regression tests), none skipped with the builds present; FIPS 204 interoperability; vectors;
two reproducible sBPF builds equal to the P1 hashes; ELF checks; host ASan/UBSan corpora; the
adversarial suite = P2; LiteSVM regressions; P4 local integration (native 73/73, WASM 73/73,
interop 22/22 — through the modified harness with `--network localnet`); Mainnet refusal by every
tool (15 entry points) before any request; F11–F14 on the original code; the rehearsal; secret
checks. `p5r1-unchanged-vs-p4r2`: client sources, program, build script, lockfile, manifests, the
P4 scripts `acceptance.ts`, `interop.ts`, `demo.ts`, `report.ts` and all P4 tests are identical to
P4 revision 2; changed P4 files: `harness.ts` (explicit network), `run-local.sh`
(`--network localnet`) and `raw.ts` (P5 Phase 0 refactor).

## 5. Skipped, blocked and failed checks

| Check                            | Status                                 | Note                                                                                                                                                                             |
| -------------------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Standard WASM build (S11)        | BLOCKED                                | unchanged from P4 rev2; the non-standard build is used and labelled as such                                                                                                      |
| `npm audit signatures`           | BLOCKED                                | the sigstore TUF host is refused by this environment's proxy; registry signatures checked manually as before                                                                     |
| S1 on native Windows             | BLOCKED                                | not runnable here; the Windows-side prerequisite script is checked statically                                                                                                    |
| shellcheck                       | not run                                | not installed; every script passes `bash -n`, and the rehearsal executes them                                                                                                    |
| SDK tests                        | 2 skipped                              | unchanged from P4 rev2                                                                                                                                                           |
| P5 tests without sBPF builds     | 8 skipped                              | only in a fresh clone before `build.sh` (npm-only CI): 6 in `devnet-tooling.test.ts`, 2 in `devnet-revision1.test.ts`; all 131 run after the builds (clean clone and full suite) |
| WASM network-binding tests       | skip only if the WASM module is absent | none skipped in either validation                                                                                                                                                |
| Validation script, first attempt | 2 failed (rc 127)                      | relative script path in the harness of the validation; rerun passed (logs kept as `*.first-attempt.log`)                                                                         |

Defects found by the rehearsal while developing revision 1, fixed before the final run: a buffer
visible at `confirmed` but not yet `finalized` was classified as `not-started` (new state
`pending`, every action refused); the test validator's default ledger limit pruned the history
D8 re-fetches (`--limit-ledger-size` raised in the rehearsal); `close-buffer` re-read the state
before the close was finalized (it now closes at `finalized` and waits until no transaction is
settling); a missing program made the client fail before D1 could record the refusal (the client
is now created after D1); the P4 harness test used the command line without `--network` (the
command line keeps `localnet` as its default, so that test is unchanged).

## 6. Limitations

- The Devnet-ELF rehearsal exercises the build, the messages and the tools on a local
  validator; Devnet latency, rate limits and live rent are only measured on Devnet (D7).
- SIMD-0500's Devnet state remains to be read by the preflight on Devnet.
- Standard WASM build (S11), S1 on native Windows and `npm audit signatures` remain BLOCKED.
