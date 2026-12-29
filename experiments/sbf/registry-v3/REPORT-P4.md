# M5.6 P4 — `@solqrypt/registry` on a local Agave validator

Baseline `60ddbb1b28556659244d0b69d5208164b5eac393`, local branch `milestone-5.6-devnet-sdk` (not
committed). Starting point: P3 revision 3 (combined patch `M5.6-P1-P2-P3-rev3.patch`, SHA-256
`20dae473dced2c1fd383b256f9610a7a45559b5a640a89dcfd13d0ca89b6c92a`), applied to a clean clone of
the baseline. Scope: P4 only — end-to-end integration of the TypeScript client with a real local
validator running the sBPF v3 registry program. No Devnet or Mainnet, no external funding, no npm
publication, no commit or push; P5 not started.

Labels: **[M]** measured in the delivered run, **[S]** statement of design or source inspection.

**Revision 1 (after the P4 review).** The native integration was provisionally accepted; the
amended Phase 0 plan (L3/T14) also requires the local-validator scenario with the WASM SDK
authorizer. Revision 1 adds selectable native and WASM backends, runs the unchanged acceptance
suite with each, adds a native/WASM interoperability run on the same deployed program, and
strengthens the final receipt verification; section 8 details it.

**Revision 2 (after the revision 1 review).** Three harness issues: F8, low-level receipts were
compared only as success versus failure; F9, the interoperability post-revocation check could pass
when only one backend refused; F10, the transaction resolved in S10 had no client receipt (179
receipts against 180 verified signatures). Corrected in the harness only; section 9. All figures
in this report are from the revision 2 run (`results/p4-validator/`).

## 1. What runs

- **Validator** [M]: `solana-test-validator` from Agave v4.4.2 (`src:1def29ed`), fresh temporary
  ledger, default slot timing and rent; SIMD-0500 active (`results/p4-validator/`).
- **Program** [M]: `registry-v3-localnet.so` (SHA-256 `66a4c1b2…bc`, the P1 reproducible build)
  deployed with `solana program deploy` under a fresh program keypair; the dumped program equals
  the build byte for byte. Deployment output is discarded (Solana CLI can print recovery phrases);
  only a fixed status line is stored. Deployment keypairs live in a temporary directory deleted on
  exit.
- **Client** [S]: the unchanged P3 revision 3 `@solqrypt/registry` (no change under
  `sdk/registry/src/` in P4) through the real `@solana/kit` 8.7.0 adapter (`fromKitRpc`), with
  `expectedProgramDataSha256` set, so every run also exercises the cluster and program checks.
- **Keys** [S]: owners and relayers are fresh WebCrypto Ed25519 signers (non-extractable private
  keys) funded by the validator's own faucet; ML-DSA-65 key pairs are generated fresh by
  `@solqrypt/sdk` — native addon or WebAssembly module, selected with `--backend` — and stay in
  Rust-owned handles, destroyed at the end.
- **Scripts** (`sdk/registry/integration/`): `run-local.sh` (validator, deployment, run, cleanup),
  `acceptance.ts` (acceptance run, either backend), `interop.ts` (native/WASM interoperability),
  `demo.ts` (developer demonstration, either backend), `harness.ts`, `raw.ts`, `report.ts`
  (performance report).

## 2. Modes of evidence

Every acceptance check carries one mode [S]:

| Mode                  | Meaning                                                                                                                                                            | Checks per backend [M] |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------: |
| `real`                | real validator transactions through the real RPC adapter; nothing injected                                                                                         |                     62 |
| `client-interruption` | real validator transactions; the client call is stopped with an `AbortSignal` (as a crash would), then a new client resumes from chain state                       |                      5 |
| `injected-fault`      | real validator transactions; `FaultRpc` withholds a send, loses a send response or fails post-confirmation reads on the client side; the validator is not modified |                      6 |

The low-level path (`raw.ts`) builds transactions with the package's instruction builders and sends
them without `RegistryClient`, to show that the program itself rejects what the client would
refuse before sending. Where the client stopped a case at simulation (S2, S8), the same staged
authorization is also submitted through this path, so each refusal is recorded as a landed, failed
transaction on the ledger (6 landed failures in total).

## 3. Results [M]

Delivered run (one validator, one deployed program): native acceptance **73/73**, WASM acceptance
**73/73** (about 190 s each; 198 distinct validator transactions each: 180 client receipts and 18
low-level transactions), interoperability **22/22**, both demonstrations passed; 474 distinct
transaction signatures recorded (plus faucet transfers and the
deployment). Evidence in `results/p4-validator/`: `acceptance.json` (native), `acceptance-wasm.json`,
`interop.json`, `demo.json`, `demo-wasm.json`, their logs, `wasm-module.sha256`, validator and
deployment records. The table below holds for each backend; the scenario results are identical.

| Requirement                                | Scenario   | Result                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------ | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1 build and deploy the localnet program    | runner     | deployed; dumped program = build; SIMD-0500 active                                                                                                                                                                                                                                                                              |
| 2 real TypeScript RPC adapter              | all        | `fromKitRpc(createSolanaRpc(url))`; wrong ProgramData SHA-256 → `PROGRAM_MISMATCH`                                                                                                                                                                                                                                              |
| 3 fresh synthetic identities               | all        | 5 enrolled identities (3 in S1, 1 in S9, 1 in the demonstration), 1 refused (S2), all generated per run                                                                                                                                                                                                                         |
| 4 complete ML-DSA-65 enrollment            | S1         | 11 transactions each; ACTIVE, sequence 1; on-chain key digest = digest of the key                                                                                                                                                                                                                                               |
| 5 proof of possession and activation       | S1, S2     | activation confirmed with one signature; a proof signed by another key → `INVALID_SIGNATURE` (simulation and landed transaction), identity stays PENDING_PROOF; cancellation returns key and precomputation rent exactly                                                                                                        |
| 6 counters and repeated increments         | S3         | 10 increments, each observed with its counter value; counter 10, sequence 11; 11 signatures in total                                                                                                                                                                                                                            |
| 7 concurrent clients, independent relayers | S4         | 4 rounds of two clients on one identity: each round one `confirmed`, one `consumed-externally`; distinct nonces; counter 4; each client signed once per call                                                                                                                                                                    |
| 8 real `getMultipleAccounts` observations  | S5         | every observed outcome has context slot ≥ confirmed slot and passes `assessObservation`; the snapshot equals single reads                                                                                                                                                                                                       |
| 9 replay, expiry, invalid signatures       | S6, S7, S8 | client: consumed authorization → `consumed-externally`, nothing sent; program: replayed authorization → `NONCE_MISMATCH`; old signature under the current nonce → `INVALID_SIGNATURE`; expired staged authorization → client `STALE_AUTHORIZATION` (nothing sent), program `EXPIRED`; corrupted signature → `INVALID_SIGNATURE` |
| 10 interrupted uploads and recovery        | S9         | enrollment stopped inside the precomputation, resumed by a new client from `precompute` (6 transactions), one proof signature; operation staging stopped after 2 of 4 fragments, resumed with only fragments 3 and 4                                                                                                            |
| 11 ambiguous reconciliation                | S10        | withheld operation → `ambiguous`; the same signed transaction landed later; `resolve()` → `confirmed`, nothing sent; lost send response → confirmed; withheld until blockhash expiry → rebuilt with the same ML-DSA signature and confirmed (67.6 s), the withheld transaction never landed                                     |
| 12 revocation, terminal state              | S11        | revocation confirmed and observed REVOKED; an increment staged before the revocation → program `INVALID_STATE`; client increment and re-enrollment → `REVOKED`, nothing signed or sent                                                                                                                                          |
| 13 rent recovery, lifecycle                | S12, S2    | `closeRevoked` and cancellation return key + precomputation rent exactly (288,640,120 lamports minus the 5,000-lamport fee); `closeStage` returns the stage rent exactly; identity kept as REVOKED tombstone; identity and counter rent not recoverable (no closing instruction)                                                |
| 14 measurements                            | report     | `results/p4-performance.md` (summary below)                                                                                                                                                                                                                                                                                     |
| 15 no duplicate effects or re-signing      | S3–S13     | counters equal confirmed increments; sequence = 1 + confirmed operations; no confirmed operation reported twice; receipt accounting and final receipt verification (sections 8, 9); signature counts checked per scenario                                                                                                       |
| 16 F1–F7 guarantees                        | S5, S10    | real-chain: coherent observations (F3, F5–F7), confirmed with failing post-confirmation reads (F1), `resolve()` after reads fail (F4); the full mock suite (F1–F7 regression tests) passes unchanged                                                                                                                            |
| 17 developer demonstration                 | `demo.ts`  | enrollment, counter, three relayed increments, revocation, refusal after revocation, rent recovery                                                                                                                                                                                                                              |

## 4. Measurements [M]

Full tables: `results/p4-performance.md`. Sizes, compute units and fees come from the validator's
transaction metadata (native run shown; the WASM run differs only within run-to-run noise, see the
comparison in `results/p4-performance.md`); latencies are wall-clock on the local validator
(default ~400 ms slots) on the machine that ran it, not Devnet figures.

| Transaction                                                       |           Bytes |          Compute units (median) |        Fee |
| ----------------------------------------------------------------- | --------------: | ------------------------------: | ---------: |
| upload key 1/2, 2/2                                               |           1,216 |                   3,941 / 5,101 |      5,000 |
| precompute: init + grow ×3 + derive 0–6 / 7–21 / 22–36 + finalize | 380 / 314 / 322 | 441,387 / 1,019,473 / 1,046,379 | 5,000 each |
| stage fragment 1–3 / 4                                            |     1,199 / 736 |                     4,084–4,112 |      5,000 |
| activate (proof of possession)                                    |             343 |                         908,688 |      5,000 |
| increment                                                         |             376 |                         910,415 |      5,000 |
| revoke                                                            |             343 |                         908,660 |      5,000 |

Largest transaction: 1,216 bytes (limit 1,232). Largest compute: 1,046,395 CU (limit 1,400,000).
Every transaction paid the base fee (5,000 lamports, one signature; no priority fee).

| Operation                                            | Median latency |
| ---------------------------------------------------- | -------------: |
| complete enrollment (11 transactions)                |          4.9 s |
| increment (4 fragments + operation, observed)        |          2.3 s |
| increment whose first transaction expired (withheld) |         67.1 s |

Rent: identity 2,672,640; key 15,367,680; precomputation 273,277,440; stage 24,742,800; counter
1,336,320 lamports. Recoverable after revocation (or cancellation): key + precomputation
(288,645,120); stage per payer. Outcomes recorded: 24 `confirmed`, 4 `consumed-externally`.

## 5. Observations [M]

- The program checks the staged nonce when the operation runs (`nonce == sequence`), not when the
  fragments are uploaded: a replay is accepted into a stage and refused at use (`NONCE_MISMATCH`),
  as in P1.
- Client-detected refusals (foreign-key proof, corrupted signature) are caught by simulation on the
  validator; nothing lands. The staged authorization, submitted through the low-level path, lands
  and fails with the same code.
- Two clients racing on one identity: the loser's operation is reported `consumed-externally`
  (the nonce was consumed by the other client), never `confirmed`, and its signature is never
  reused.
- A withheld operation whose blockhash expires is rebuilt by the client with the staged ML-DSA
  signature (a new Ed25519 transaction); the authorizer is not asked again.

## 6. Security and secrets [S][M]

- No recovery phrase, private key or keypair file is stored: deployment output is discarded,
  deployment keys and the ledger are deleted on exit, test keys are non-extractable or held in SDK
  handles, and `writeEvidence` refuses keypair arrays, recovery-phrase markers and PEM private-key
  headers (`test/integration-harness.test.ts`).
- The harness accepts loopback validator URLs only; the client's own Mainnet and cluster checks
  are unchanged.
- No change to the program, the cryptographic code, the client sources (`sdk/registry/src/`),
  dependencies or the lockfile.

## 7. Limitations

- Local validator only: latency, rent and slot timing differ on Devnet (P5).
- The WASM evidence uses the documented non-standard WebAssembly build (same rustc 1.97.0 with
  `-Z build-std`, module SHA-256 in `wasm-module.sha256`). The standard build (`npm run
build:wasm`) was retried in revision 1 and is still BLOCKED here (`wasm32-unknown-unknown`
  cannot be downloaded), so standard-build acceptance (S11) is not claimed; CI or an owner run must
  provide it.
- `solana-test-validator` runs on Linux or WSL2; a native Windows run of the integration is not
  available. The client tests themselves run on Windows (CI `runtimes.yml`).
- `assessObservation` does not reject impossible nonces from our own receipt (accepted as
  non-blocking in the P3 revision 3 review).
- A malicious RPC can still lie consistently (residual trust, unchanged).

## 8. Revision 1: WASM backend, interoperability, receipt verification

**Backends** [S]: `--backend native|wasm` (default `native`) selects the @solqrypt/sdk backend that
generates, holds and uses the ML-DSA-65 keys (`harness.ts`: `loadBackend`, `mlDsaKey`). The WASM
module is loaded from `sdk/typescript/wasm/` with `loadWasmBackend`. Each evidence file records the
backend and the runtime the SDK reports (`node-native`, `wasm`). The acceptance suite itself is
unchanged except for the strengthened final verification below; it runs once per backend.

**WASM workflow on the validator** [M] (`acceptance-wasm.json`, 73/73, every key in the WASM
backend): enrollment with proof of possession (3 identities, and a foreign-key proof refused, also
as a landed transaction); counter; 10 + 6 increments; replay rejection (client
`consumed-externally`, program `NONCE_MISMATCH` and `INVALID_SIGNATURE`); expired authorization
(`STALE_AUTHORIZATION`, program `EXPIRED`); corrupted signature (`INVALID_SIGNATURE`); interrupted
enrollment and staging resumed; ambiguous, lost-response and expired-blockhash reconciliation;
revocation; post-revocation rejection (client `REVOKED`, program `INVALID_STATE`); rent recovery
(exact). `demo-wasm.json`: the demonstration with WASM keys.

**Interoperability** [M] (`interop.json`, 22/22; same validator and program): the private key is
sealed by one backend and opened by the other (shared keystore format; random password and sealed
bytes only in memory).

| Identity                   | Proof  | Increments 1 / 2 / 3   | Revocation | Result                                                                             |
| -------------------------- | ------ | ---------------------- | ---------- | ---------------------------------------------------------------------------------- |
| A (key generated natively) | native | WASM / native / WASM   | WASM       | all confirmed; counter 4 (with one replayed authorization refused); rent recovered |
| B (key generated by WASM)  | WASM   | native / WASM / native | native     | all confirmed; counter 4; rent recovered                                           |

Each backend also verifies the other's signature offline. Backend-specific receipts, compute units
and latencies: `results/p4-performance.md` (comparison and interoperability sections). On-chain
sizes and compute units are the same for both backends: the program does the same work whoever
signed.

**Final receipt verification** [M] (S13, both backends): every successful transaction the run
relied on — all client receipts, which include every confirmed outcome's signature, 180 signatures — is
queried again in chunks; the check requires one status per requested signature (response count =
request count), each present, without error, at `confirmed` or `finalized` commitment. All 18
low-level transactions must likewise be present at `confirmed` or `finalized` with exactly their
recorded result (success or the expected program error). Previously only the presence of operation
statuses was checked.

**Unchanged** [M]: client sources, program binaries, cryptographic code, dependencies and lockfile
(validation step `p4-client-sources-unchanged`); the native acceptance suite (same scenarios and
checks, plus the two strengthened S13 checks).

## 9. Revision 2: exact error comparison, per-backend probes, receipt accounting

All three corrections are in the harness (`harness.ts`, `acceptance.ts`, `interop.ts`); the
client, program, cryptographic code and dependencies are unchanged [S].

| Finding                                                                                                              | Correction                                                                                                                                                                                                                                                                        | Evidence [M]                                                                                                                            |
| -------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| F8: the final low-level verification compared only success versus failure (an expected custom error 65 accepted 103) | `sameTransactionResult`: the landed status error is decoded and must equal the recorded result in registry error code, program error code and instruction index; success must stay success; the 18 low-level signatures must also be distinct                                     | S13: 18/18 low-level transactions match exactly, both backends                                                                          |
| F9: one shared variable let the post-revocation check pass when only one backend refused                             | each backend is probed separately (`RejectionProbe`: code, signatures made, `sendTransaction` calls made); `rejectedWithoutEffects` must hold for each; one check per backend, probes recorded in `interop.json` (`postRevocationProbes`)                                         | interop: 4/4 probes `REVOKED`, 0 signatures, 0 sends; 22 checks (previously 20)                                                         |
| F10: the transaction resolved in S10 (sent late by the test) had no client receipt: 179 receipts, 180 verified       | the resolved outcome's confirmed receipt is recorded; receipts are kept once per distinct signature; new check: every confirmed outcome has exactly one receipt and receipts are distinct (`receiptAccounting`); counts reported by distinct signature with the exclusions listed | S13: 180 receipts = 180 distinct = 180 verified; 24 confirmed outcomes, none without a receipt; 0 duplicates; 73 checks (previously 72) |

Counted transactions (`measurements.receiptAccounting`, `results/p4-performance.md`): client
receipts and low-level transactions, by distinct signature. Intentionally not counted: faucet
transfers and the deployment (made by the runner), the S10 c transaction withheld until it expired
(it never landed; its rebuilt successor is a receipt) and client refusals caught in simulation in
S2 and S8 (nothing landed; the same authorizations were then sent through the low-level path and
are counted there).

Regression tests (`test/integration-harness.test.ts`, 9 new; no validator needed): F8 — the
recorded error 65 versus 103, another instruction index, success versus failure, number and
bigint forms; F9 — each false-positive case (only the first or only the second backend refuses)
fails per-backend evaluation, while the former shared-variable logic would have passed it, and
probes that signed or sent fail; F10 — a confirmed outcome without a receipt is reported,
duplicates are counted once.
