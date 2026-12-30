# M5.6 P5 Phase 0 — Devnet readiness assessment (revision 1)

Baseline: P4 rev2 (approved). Revision 1 corrects the independent-review findings F11–F14 (see
[`REPORT-P5-REV1.md`](REPORT-P5-REV1.md)); revision 2 corrects F15–F17, evidence integrity (see
[`REPORT-P5-REV2.md`](REPORT-P5-REV2.md)); revision 3, the final operational patch, covers
evidence output readiness, unique preflight filenames and the transaction-to-step
correspondence (see [`REPORT-P5-REV3.md`](REPORT-P5-REV3.md)); revision 4 makes the evidence
crash-safe (append-only signature journal, atomic snapshots) and checks the step
correspondence against finalized block order and instruction relationships (see
[`REPORT-P5-REV4.md`](REPORT-P5-REV4.md)); revision 5 fixes descriptor ownership and
temporary-file cleanup, fails closed before the next broadcast after a persistence failure,
reconciles every recorded signature and separates finalization from execution status (see
[`REPORT-P5-REV5.md`](REPORT-P5-REV5.md)); revision 6 separates evidence completeness from signature
reconciliation, validates journal schemas and RPC answers, no longer takes blockhash expiry as
proof of non-inclusion, and defines explicit recovery outcomes and exit codes (see
[`REPORT-P5-REV6.md`](REPORT-P5-REV6.md)); revision 7, the final closure candidate, never concludes historical non-inclusion
from RPC indicators (they are diagnostics only) and adds the final risk register (see
[`REPORT-P5-REV7.md`](REPORT-P5-REV7.md)); revision 8 makes the D5 replay scenario independent of
finalization timing (a 1,200-slot replay authorization, a checked slot budget, an exact
`NONCE_MISMATCH` verdict) after the maintainer's WSL2 validation of revision 7 failed on it (see
[`REPORT-P5-REV8.md`](REPORT-P5-REV8.md)). Scope: preparation only. **Nothing has been deployed, no airdrop
was requested, no funds were moved, no Devnet or Mainnet endpoint was contacted, and no private
key of the owner was generated or requested.** Every state-changing Devnet step is run by the
owner, on the owner's machine, after independent review.

Verdict: **ready for review (HOLD DEVNET until the review of revision 8).** The tooling, the
Devnet build, the gates and the acceptance scenario are implemented and were rehearsed end to end
on a local Agave v4.4.2 validator — since revision 1 with the actual Devnet build and
Devnet-domain messages, through the same deployment and acceptance tools as on Devnet. One
item can only be settled on Devnet itself: the live activation state of SIMD-0500 and the live
rent rate. Both are read on-chain by the preflight, and the deployment script refuses to run
without a fresh `ready` preflight.

## 1. Documentation review (2026-12-22)

| Topic               | Finding                                                                                                                                                                                                                                                                                                               | Consequence for P5                                                                                                                                                                                                |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Agave releases      | v4.4.2 is the "Latest" stable release; v4.5.0-rc.1 (pre-release, 27 Nov) is the Mainnet upgrade candidate for 20 % of stake and is recommended for testnet and Devnet. Devnet itself was upgraded to v4.5 on 10 Nov.                                                                                                  | The deploy CLI stays pinned to v4.4.2 (validated locally). Agave 4.5 switches the `solana` CLI to v1 transactions; P5 sends legacy transactions only (E10). The preflight accepts a cluster version ≥ 4.          |
| SIMD-0500           | Feature `B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g` makes sBPF v3 the minimum for deploy, redeploy and finalization. Sources conflict: the solana.com upgrade page lists Devnet as "not activated" and Devnet activation "to be determined"; news reports say it activated on Mainnet at epoch 1111 (10 Dec 2026). | Not decidable from documents. The preflight reads the feature account at `finalized` and records the activation slot (D1). The build is sBPF v3 (`e_flags` 3), so it is deployable in either state.               |
| Rent (SIMD-0437)    | 90 % rent reduction in five steps. On Devnet, steps 1–3 are recorded as active (2,575 lamports/byte), steps 4–5 inactive. A local v4.4.2 test validator reports the features as active yet charges 6,960 lamports/byte.                                                                                               | Rent is never taken from constants: the preflight calls `getMinimumBalanceForRentExemption` for every account size the run creates and computes the requirement from the live answers.                            |
| Loader              | Loader-v3 (upgradeable) is the default; the v4.4.2 CLI writes 916 bytes per Write transaction when the upgrade authority co-signs as buffer authority (1,012 with a single signer); SIMD-0431 sets extension in steps of at least 10,240 bytes.                                                                       | Deploy with `--max-len` = binary size (95,280 bytes): 105 Write transactions, no slack bytes in ProgramData, so `verifyProgram` hashes exactly the build. No extension is performed in P5.                        |
| Transaction formats | Legacy (1,232 bytes) accepted by every cluster; v1 transactions (larger, up to 4,096 bytes) exist behind their own feature.                                                                                                                                                                                           | Legacy only. Largest P4 transaction: 1,216 bytes. The v1 feature state is recorded for information.                                                                                                               |
| Consensus           | Alpenglow is live on Mainnet since Agave 4.3; slot times are shorter than the P4 local defaults.                                                                                                                                                                                                                      | Latency numbers from P4 do not transfer; the Devnet run measures its own. Finalized commitment is used for every acceptance transaction.                                                                          |
| Faucet              | `faucet.solana.com`: 2 requests per 8 hours; the page asks AI agents not to use it.                                                                                                                                                                                                                                   | The owner obtains Devnet SOL manually. No tool in this delivery requests an airdrop on Devnet (the rehearsal uses the local validator's faucet only, on loopback).                                                |
| Devnet genesis      | `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`.                                                                                                                                                                                                                                                                       | Compared in full (32 bytes) by the preflight, the client, `deploy-devnet.sh` (`solana genesis-hash`) and the cleanup scripts. The Devnet build embeds the same 32 bytes as its network id (source + pinned hash). |

Sources: Solana Foundation, "sBPFv3 Programs" upgrade page (solana.com/upgrades/sbpfv3-programs);
Agave release v4.5.0-rc.1 and v4.4.2 (github.com/anza-xyz/agave/releases); Helius, "Agave 4.5
Update"; Solana Compass and CryptoBriefing reports on SIMD-0500 activation and the 4.5 rollout;
Solana Foundation, "Agave 4.2 Release Overview" (rent reduction, Alpenglow); SIMD-0437, SIMD-0431
and SIMD-0500 (github.com/solana-foundation/solana-improvement-documents); faucet.solana.com.
The Devnet RPC (`api.devnet.solana.com`) is not reachable from the preparation environment, so
every live value is left to the preflight on the owner's machine.

## 2. Devnet build

| Build    | File                                       | Bytes  | SHA-256                                                            | Network id      |
| -------- | ------------------------------------------ | ------ | ------------------------------------------------------------------ | --------------- |
| Devnet   | `target/local-sbf/registry-v3-devnet.so`   | 95,280 | `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324` | Devnet genesis  |
| Localnet | `target/local-sbf/registry-v3-localnet.so` | 95,232 | `66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc` | localnet marker |

Both are produced by `experiments/sbf/registry-v3/build.sh` and are reproducible (same hashes as
P1, rebuilt twice per validation). The localnet build is refused by the preflight
(`program-elf`), by `deploy-devnet.sh` (gate 4) and by `checkDevnetElf`; it can never pass
`verifyProgram` against the Devnet hash.

## 3. Exact Devnet SOL requirements

Fees: 5,000 lamports per signature, no priority fee. Rent: `(128 + bytes) × rate`. Signature
counts, as measured in the local rehearsal: deployer 215 (create buffer 2; 105 Write
transactions of 916 bytes, each signed by the deployer and the upgrade authority as buffer
authority; deploy 3); owner A 15 (enrollment 11 transactions / 11 signatures as its own fee
payer — 13 when a separate payer co-signs, as in the P3 tests —, counter, CloseRevoked,
CloseStage, landed classical-only revocation); relayer 27 (stage, 3 × (4 fragments +
operation), D5 replay staging 4, revocation 5, CloseStage, landed replay); owner B 5 (begin,
two key uploads, cancellation, CloseStage). Peak = everything a role must hold at its most
expensive moment; recommended = peak + 25 %, rounded up to 0.01 SOL.

At the current Devnet rate (2,575 lamports/byte), with the two approved landed failures:

| Role              | Peak (SOL)      | Spent, not recovered (SOL) | Recommended (SOL) |
| ----------------- | --------------- | -------------------------- | ----------------- |
| deployer          | 0.493059650     | 0.247288775                | 0.62              |
| owner-a           | 0.117502725     | 0.001558200                | 0.15              |
| relayer           | 0.009289125     | 0.000135000                | 0.02              |
| owner-b           | 0.015853525     | 0.001013800                | 0.02              |
| upgrade authority | 0               | 0                          | 0                 |
| **total**         | **0.635705025** | **0.249995775**            | **0.81**          |

"Spent" includes the rent locked in accounts that stay (program, ProgramData, the REVOKED
identity tombstone, counter, owner B's EMPTY identity); it is recoverable later only by closing
the program (irreversible for its ID) and is not part of the plan.

Other rates (same counts): 5,080 lamports/byte → peak 1.252854360 SOL, recommended 1.58 SOL;
6,960 lamports/byte (pre-reduction, the local validator's rate) → peak 1.716024320 SOL,
recommended 2.17 SOL. Without the landed failures the total is 0.000010000 SOL lower.

Check against the rehearsal (6,960 lamports/byte): the balance deltas of every role equal the
estimate to the lamport — deployer 0.666569320, owner A 0.004083960, relayer 0.000135000,
owner B 0.002697640 SOL. The preflight prints the exact figure for the live rate before anything
is funded; `deploy-record.ts` and D7 compare the measured spend with it (±10 % tolerance, for
CLI resends of Write transactions or RPC retries).

## 4. Readiness by requirement

| #   | Requirement                                         | State                                                                                                                                                                                                              |
| --- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | Documentation review                                | Done (§1).                                                                                                                                                                                                         |
| 2   | Devnet reproducible build, never localnet           | Done (§2); enforced in four places.                                                                                                                                                                                |
| 3   | Read-only preflight                                 | `devnet/preflight.ts`: endpoint, genesis (32 bytes), version, SIMD-0500, transaction formats, ELF/loader/program ID, live rent, fees, balances; separate informational, deployment and acceptance readiness (F12). |
| 4   | Strict Mainnet rejection                            | URL name, genesis hash and testnet in every tool; Mainnet URL refused before any RPC call (unit-tested).                                                                                                           |
| 5   | Disposable identities, keys on the owner's machine  | `new-identities.sh` (owner runs it; no phrase printed; mode 700/600; outside the repository).                                                                                                                      |
| 6   | Windows / WSL2 instructions, prerequisite detection | `WINDOWS-WSL2.md`, `check-prereqs.ps1`, `check-prereqs.sh`.                                                                                                                                                        |
| 7   | Deployment with approval gates and integrity checks | `deploy-devnet.sh`: 8 gates, approval bound to action, cluster and endpoint, intent written first, resumable, whitelisted output, post-deploy dump and hash.                                                       |
| 8   | Acceptance scenario D1–D8                           | `acceptance-devnet.ts` + `verify-evidence.ts` + `report-devnet.ts`; rehearsed with the actual Devnet build (native and WASM).                                                                                      |
| 9   | Finalized evidence, hash, replay, revocation, rent  | Finalized commitment throughout; D2 before/after; D5; D6; D8 re-verification.                                                                                                                                      |
| 10  | F1–F10 and local tests preserved                    | Client, program, crypto and dependencies unchanged; full P4 rev2 suite rerun (see REPORT).                                                                                                                         |
| 11  | Public evidence report                              | `report-devnet.ts` (signatures, Explorer links; secret guard on input and output).                                                                                                                                 |
| 12  | Cleanup and upgrade-authority procedures            | `cleanup-devnet.sh` (plan, recover-evidence, close-buffer, close-program), `upgrade-authority.sh`: from the deployment intent; not executed on Devnet.                                                             |

## 5. Residual risks

- SIMD-0500 or other features may change state between the preflight and the deployment; the
  deployment preflight must be at most 60 minutes old, and the acceptance preflight is run after
  the deployment.
- Rent can rise if Devnet reverts SIMD-0437 steps; the preflight would show it and the balances
  gate would fail before deployment.
- A public RPC may rate-limit during 105 Write transactions; the deployment intent is recorded
  first, the state is classified by `recovery.ts`, the upload is resumable (`--resume`) with the
  same owner-held buffer keypair, and partial buffers are closed only by `cleanup-devnet.sh`.
- The upgrade authority keeps the program mutable (E9); it is a disposable key on the owner's
  machine, never `--final`.
- The Devnet-ELF rehearsal runs the client through `devnet-elf-rpc.ts`, which presents the Devnet
  genesis hash for a loopback validator; it exercises the build, the messages and the tools, not
  Devnet's own latency, rate limits or rent, which D7 re-checks on Devnet.
