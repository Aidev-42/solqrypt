# M5.6 P5 Phase 0 — Devnet tooling (report)

Baseline: P4 revision 2 (approved; F1–F10 accepted). Scope: Phase 0 of P5 — documentation
review and implementation of the Devnet tooling, **without any deployment**. Nothing was
deployed to Devnet, no airdrop was requested on Devnet, no funds were moved, no Devnet or
Mainnet endpoint was contacted, and no private key of the owner was generated or requested. All
state-changing tools were exercised only against a disposable local validator on loopback.
**STOP for independent review before any state-changing Devnet operation.**

Readiness assessment, documentation review and exact SOL requirements:
[`DEVNET-READINESS.md`](DEVNET-READINESS.md). Runbook:
[`sdk/registry/devnet/README.md`](../../../sdk/registry/devnet/README.md).

## 1. What was added

All new code lives in `sdk/registry/devnet/` (tooling, docs) and
`sdk/registry/test/devnet-tooling.test.ts` (unit tests). One existing file was refactored:
`sdk/registry/integration/raw.ts` now exports `buildRaw`, `simulateRaw` and `sendRaw` (with an
optional commitment; `finalized` waits up to 120 s); its P4 behaviour and call sites are
unchanged. `sdk/registry/tsconfig.json` type-checks `devnet/`. The client (`sdk/registry/src/`),
the program and its builds, the cryptographic code, dependencies and the lockfile are unchanged
(validation step `p5-client-program-lock-unchanged-vs-p4r2`).

| Requirement                   | Implementation                                                                                                                                                                                                                                                              |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1 Documentation review        | `DEVNET-READINESS.md` §1 (Agave 4.4.2 / 4.5 rollout, SIMD-0500 status conflict, SIMD-0437 rent, loader-v3, transaction formats, faucet policy)                                                                                                                              |
| 2 Devnet reproducible build   | Pinned hash `a1d075c4…4324` (95,280 bytes, sBPF v3) enforced by `checkDevnetElf`, the preflight, `deploy-devnet.sh` (gate 4, dump after deploy) and `verifyProgram`; the localnet build is refused everywhere                                                               |
| 3 Read-only preflight         | `preflight.ts`: endpoint; complete genesis hash; cluster version; SIMD-0500, transaction-v1 and SIMD-0437 feature accounts; transaction format; ELF, loader-v3, program ID; live rent for every account size; fees; balance per role against the exact peak                 |
| 4 Strict Mainnet rejection    | URL naming Mainnet refused before any request by every tool (TS and shell); Mainnet and testnet genesis refused; rehearsal refuses the Devnet genesis                                                                                                                       |
| 5 Disposable identities       | `new-identities.sh` on the owner's machine: seven role keypairs, mode 700/600, outside the repository, keygen output discarded (no phrase shown), public addresses only                                                                                                     |
| 6 Windows / WSL2              | `WINDOWS-WSL2.md`, `check-prereqs.ps1` (read-only), `check-prereqs.sh` (read-only)                                                                                                                                                                                          |
| 7 Deployment gates            | `deploy-devnet.sh`: CLI pin, URL, genesis, binary hash and sBPF v3 flags, key files and unused program ID, fresh `ready` preflight, typed phrase `DEPLOY <ID> TO DEVNET`; owner-held buffer keypair; `--max-len` = size; whitelisted CLI output; dump and hash after deploy |
| 8 Acceptance D1–D8            | `acceptance-devnet.ts` (D1–D7 and owner B interruption), `verify-evidence.ts` (D8), `report-devnet.ts`                                                                                                                                                                      |
| 9 Finalized evidence etc.     | `finalized` commitment for every transaction and read; D2 before/after; replay `NONCE_MISMATCH`; classical-only revocation `STAGE_INCOMPLETE`; revocation; CloseRevoked/CloseStage rent recorded                                                                            |
| 10 F1–F10 and local tests     | Full P4 revision 2 suite rerun (section 3)                                                                                                                                                                                                                                  |
| 11 Public evidence report     | Markdown with signatures and `?cluster=devnet` Explorer links; secret guard on input and output                                                                                                                                                                             |
| 12 Cleanup, upgrade authority | `cleanup-devnet.sh` (plan by default; one listed buffer; program closure behind its own irreversible phrase), `upgrade-authority.sh` (show; transfer with signing new authority); never `--final`; `CLEANUP-AND-UPGRADE-AUTHORITY.md`. Not executed                         |

## 2. Local rehearsal (not Devnet evidence)

`rehearse-local.sh` on Agave v4.4.2, loopback only, local faucet only:

| Step                                                    | Result                                                                                       |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Identities (`new-identities.sh`)                        | seven keypairs, mode 600, temporary directory removed at the end                             |
| Preflight (rehearsal)                                   | all checks pass; SIMD-0500 active at slot 0; live rate 6,960 lamports/byte (local validator) |
| Gate: Mainnet URL                                       | refused (`the URL names Mainnet`)                                                            |
| Gate: localnet build                                    | refused (`this is the localnet build`)                                                       |
| Gate: no interactive approval                           | refused (`approval requires an interactive terminal`)                                        |
| Gate: Devnet mode on a local (http) endpoint            | refused (`Devnet requires an https URL`)                                                     |
| Approved deployment of the **Devnet** build             | deployed; dumped SHA-256 = `a1d075c4…4324`; public deployment evidence written               |
| Preflight after deployment                              | `program-id`: deployed with exactly this build                                               |
| Gate: second deployment to the same program ID          | refused                                                                                      |
| Scenario (localnet build, `finalized`, landed failures) | 8/8 gates; see table below                                                                   |
| D8 re-verification                                      | every recorded signature (scenario + deployment) re-fetched at `finalized`; 0 mismatches     |
| Public report                                           | generated; rehearsal banner; no Explorer links (local cluster)                               |

Scenario results (`results/p5-rehearsal/`, final run):

| Gate                 | Result | Measured                                                                                                                                                                           |
| -------------------- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D1 cluster           | PASS   | local genesis (not Devnet; Devnet refused in rehearsal); Agave 4.4.2; SIMD-0500 and transaction-v1 active at slot 0                                                                |
| D2 program hash      | PASS   | ProgramData SHA-256 = build before and after; last-deploy slot unchanged                                                                                                           |
| D3 enrollment        | PASS   | 11 transactions, 11 Solana signatures (owner A pays its own fees), 1 ML-DSA-65 proof signature; identity ACTIVE                                                                    |
| D4 increments        | PASS   | 3 increments (two direct, one prepared/signed/submitted); counter 3, sequence 4                                                                                                    |
| D5 refusals          | PASS   | resubmission → `consumed-externally`, no second effect; replay → `NONCE_MISMATCH` (103); classical-only revoke → `STAGE_INCOMPLETE` (105); both also landed as failed transactions |
| D6 revocation, rent  | PASS   | client `REVOKED`, program `INVALID_STATE` (101) after revocation; CloseRevoked recovered 288,640,120 lamports; two CloseStage 24,737,800 each                                      |
| Owner B interruption | PASS   | aborted after 3 confirmed transactions; resume step `precompute`; cancelled (generation 1); stage closed                                                                           |
| D7 limits and costs  | PASS   | max 1,046,363 CU; max 1,216 bytes; scenario spend 0.006916600 SOL = estimate 0.006916600 SOL                                                                                       |
| D8 re-verification   | PASS   | 154 signatures (47 scenario + 107 deployment) re-fetched at `finalized`: slot, fee, CU and result equal; 0 mismatches                                                              |

Deployment of the Devnet build (rehearsal): 107 finalized transactions (create buffer, 105
Writes of 916 bytes, deploy), none failed; dumped program = build; deployer spent 0.666569320
SOL = estimate at the local rate. Every role's measured spend equals `estimate.ts` to the
lamport; this rehearsal corrected two counts of the first estimate (Write transactions are signed
by two keys, 916-byte chunks; enrollment by a self-paying owner has 11 signatures, not 13).

The Devnet build cannot run the scenario on a local validator (it binds the Devnet genesis as
its network id and refuses any other cluster), so the scenario rehearsal uses the localnet build;
the Devnet build is used for the deployment mechanics. Rehearsal evidence:
`results/p5-rehearsal/`.

## 3. Validation

| Run                                                         | Result                                                                                                                                                                                           |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Full suite (`logs-p5`, P4 rev2 checks + P5 checks)          | 74 checks: 70 passed, 2 BLOCKED as before (standard WASM build S11; `npm audit signatures`: sigstore TUF host refused by the proxy), 2 failed: the first rehearsal (deployment-slot race, below) |
| Rerun after the fix (`logs-p5-rerun`)                       | 9/9: format, lint, typecheck, build, registry tests, P5 unit tests, rehearsal, rehearsal checks, evidence secrets                                                                                |
| Clean clone with the combined patch (`logs-p5-clean-clone`) | recorded in the delivery notes (`DELIVERY.md`); the run uses this exact patch, so it cannot be quoted here                                                                                       |

Included in the full suite: Rust workspace (fmt, check, test, clippy, doc, crypto tests), npm CI
steps, SDK tests 767 passed + 2 skipped, registry tests 300 (257 P4 + 43 new; 44 after the
estimate test added later), FIPS 204 interoperability, vectors (Rust, JavaScript, regeneration),
two reproducible sBPF builds equal to the P1 hashes, ELF checks, host ASan/UBSan corpora A and C,
adversarial suite = P2, LiteSVM P1/M5.5/M5.4.1 regressions, validator logging, dependency audit,
exact pins, P4 local integration (native 73/73, WASM 73/73, interop 22/22), Mainnet refusal by
every tool before any request, shell syntax, and `p5-client-program-lock-unchanged-vs-p4r2`
(client sources, program, build script, lockfile, manifests, P4 integration scripts except
`raw.ts`, all P4 tests identical to P4 revision 2).

The P5 unit tests that need the real sBPF builds (6 of 44: binary integrity and "ready"
preflights) are skipped when `target/local-sbf/` has not been built, as in the npm-only CI job;
the other 38 use a synthetic sBPF v3 header. Both modes are run in the clean-clone validation.

Defects found and fixed during Phase 0: (1) the first acceptance transaction could be simulated
in the deployment slot (`UnsupportedProgramId`): the scenario now waits until a slot after the
deployment slot is finalized; (2) the deployment evidence held only the CLI's final signature:
`deploy-record.ts` now collects every deployment transaction from the buffer's history and
records the deployer's cost; (3) the signature counts of the estimate (above); (4) the unit tests
first required the sBPF builds, which broke `npm test` in a fresh clone; they now skip as
described above.

## 4. Not done in Phase 0 (by design)

- No Devnet deployment, acceptance run, cleanup or authority change; no airdrop; no transfer.
- No contact with any Devnet or Mainnet endpoint (the Devnet RPC is refused by this environment's
  proxy; live values are left to the preflight on the owner's machine).
- No key of the owner generated or requested; `new-identities.sh` runs on the owner's machine.
- Nothing committed, pushed, merged or published.

## 5. Limitations

- SIMD-0500's Devnet state is not settled by the documentation (§1 of the readiness
  assessment); the preflight records it on-chain. The build is sBPF v3 either way.
- The rehearsal validates mechanics, gates and evidence handling, not Devnet latency, rate
  limits or rent; D7 re-checks costs against the live rate on Devnet.
- Standard WASM build (S11), S1 on native Windows and `npm audit signatures` remain BLOCKED, as
  in P4 revision 2.
