# M5.6 P3 — TypeScript registry SDK (`@solqrypt/registry`) report

Baseline `60ddbb1b28556659244d0b69d5208164b5eac393`, local branch `milestone-5.6-devnet-sdk` (not
committed). Starting point: the sanitized cumulative P1 + P2 delivery `M5.6-P2-rev1.zip`
(SHA-256 `c5aba082…0e8f`; patch `970e2292…4d6c`), applied to a fresh clone of the baseline. Scope:
P3 only (the client workspace, its tests, vectors and documentation). No P4 or P5 work, no
public-network deployment, no npm publication, no commit or push.

Labels: **[M]** measured in this run, **[S]** statement of design or source inspection.

**Revision 1 (after the P3 review).** The review reproduced four incorrect outcomes after
confirmation: F1/F2 a confirmed increment or revocation reported as `rejected` when
`getAccountInfo` failed right after confirmation; F3 stale reads reported as post-transaction
values (sequence 1 and counter 0 instead of 2 and 1); F4 `resolve()` throwing `RPC_UNAVAILABLE`
after a successful status. Corrected in `sdk/registry/src/client.ts`; see section 11.

**Revision 2 (after the revision 1 review).** F1–F4 were accepted. The review found F5: the
post-confirmation observation read the identity and the counter in two requests, so a competing
operation between them produced mixed values (sequence 2 / counter 2, and sequence 3 / counter 1).
Corrected in `sdk/registry/src/client.ts` and `src/rpc.ts`; see section 12.

**Revision 3 (after the revision 2 review).** F1–F5 were accepted. Two invariants were missing from
`assessObservation`: F6, a counter value different from its last counted nonce was accepted
(ACTIVE, sequence 3, last nonce 2, value 1); F7, REVOKED at sequence 1 was accepted after a
confirmed activation at nonce 0. Corrected in `assessObservation` only; see section 13. The numbers
in this report are from the revision 3 validation run.

## 1. Security correction carried over from the P2 review

The original P2 delivery contained six recovery phrases of ephemeral buffer accounts (from a local
test validator) in deployment logs; three were in the repository patch. This P3 work starts from
the revised cumulative patch only [S]:

- The working tree was rebuilt from the baseline plus the rev1 patch; rev1 hashes verified
  (ZIP, patch and every `SHA256SUMS` entry) [M].
- Every copy of the original P2 deliverables and evidence in the work environment was deleted, and
  a search for recovery-phrase output found none afterwards [M]. No original deployment log is
  reintroduced.
- The revised `validator/run_local_validator.sh` was checked against Agave v4.4.2 [M]: raw
  `solana program deploy` output contains a seed-phrase line both for a rejected (sBPF v1) and for
  an accepted (sBPF v3) deployment (counted, never stored: 1 and 1), so filtering is needed; the
  revised runner's evidence contains no seed phrase, every deployment log holds only fixed status
  lines, and an existing evidence directory is refused.
- The client redacts external text (RPC errors, program and simulation logs) before storing it in
  errors or events, with regression tests (section 6).

## 2. Acceptance gates

| Gate | Criterion (plan §14)                                                                                              | Result                                      | Evidence                                                                                                                                                                                                                                                                                                                                                    |
| ---- | ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| S1   | workspace CI-equivalent checks (cargo + npm), Linux and Windows                                                   | **PASS (Linux)**, **BLOCKED (Windows)**     | Linux: `cargo fmt/check/test-fast/clippy/doc/test-crypto`, `check-unsafe`, `check-lint-parity`, `npm ci`, `build:node`, `format:check`, `lint`, `typecheck`, `build`, `test` (SDK 767 passed, 2 skipped as at baseline; registry 233 passed) [M]. Windows: no Windows host in this environment; `runtimes.yml` runs the same `npm run test` on windows-2025 |
| S2   | message vectors identical across Rust, Python, JavaScript, TypeScript (≥ 8 M5.5 + ≥ 8 new)                        | **PASS**                                    | 8 + 8 vectors: Python (generator), Rust (`client-vectors/`, unchanged `registry_lifecycle.rs`), JavaScript (M5.5 `check_message_vectors.mjs`), TypeScript (`message.test.ts`) [M]                                                                                                                                                                           |
| S3   | decoders accept every valid fixture and reject every mutated header byte, size and state                          | **PASS**                                    | 29 LiteSVM snapshots of the v3 program accepted; every header byte of 18 representative accounts flipped (2 bits each) and classified per amendment 5; sizes ±1, empty, wrong owner, executable, all 256 identity state values [M]                                                                                                                          |
| S4   | PDA results identical to the Python oracle (≥ 250)                                                                | **PASS**                                    | 300/300 (60 per account kind, 3 program ids, solders `find_program_address`) [M]                                                                                                                                                                                                                                                                            |
| S5   | instruction bytes and account metas identical to Python for every tag                                             | **PASS**                                    | 22/22 vectors from the M5.5 Python builders, every implemented tag 0x20–0x2d and all four fragments [M]                                                                                                                                                                                                                                                     |
| S6   | every on-chain error code maps; unknown codes preserved numerically                                               | **PASS**                                    | 0x60–0x6e, 0x50–0x5c, 65 mapped; 9 unknown codes kept in `programErrorCode` [M]                                                                                                                                                                                                                                                                             |
| S7   | Mainnet genesis hash and URLs rejected everywhere; no Mainnet code path                                           | **PASS**                                    | endpoint, genesis (full 32-byte comparison), `networkIdFor`, `create` (before any request), `recheck`, authorizer [M]                                                                                                                                                                                                                                       |
| S8   | every transaction ≤ 1,232 bytes at maximum sizes; verification/precompute steps carry 1,400,000 CU                | **PASS**                                    | section 4 [M]                                                                                                                                                                                                                                                                                                                                               |
| S9   | mock-RPC suites: every resume point, blockhash expiry, duplicates, 429/5xx, stale authorization                   | **PASS**                                    | 20 resume cases from LiteSVM snapshots; 14 outcome and RPC-failure cases; 11 post-confirmation and 23 observation-coherence cases (sections 5, 11, 12 and 13) [M]                                                                                                                                                                                           |
| S10  | SDK native and WASM signatures verify under fips204 (m55-signer) and vice versa; no API returns private-key bytes | **PASS** (WASM build non-standard, see S11) | 6 fips204 vectors verify under native and WASM (corrupted, other-message and non-empty-context controls rejected); SDK signatures from both backends verify under the other backend and under fips204 (6/6, corrupted control rejected); full workflow with real ML-DSA-65 on both backends; handle never exposed [M]                                       |
| S11  | standard WASM build evidence (CI or owner) or BLOCKED                                                             | **BLOCKED**                                 | `npm run build:wasm` fails: `wasm32-unknown-unknown` is not installed and `static.rust-lang.org` is refused by this environment's proxy [M]. S10 used the disclosed non-standard build (same rustc 1.97.0 with `-Z build-std`, as in M5.4.0/M5.4.1). Standard evidence: CI (`typescript.yml`, `runtimes.yml`) or an owner run                               |

## 3. Implementation

`sdk/registry` (`@solqrypt/registry` 0.1.0, private, ESM, strict TypeScript) [S]:

| Module                        | Content                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------ |
| `constants.ts`                | sizes, seeds, tags, layouts, limits (mirrors `registry_lifecycle.rs`, `precompute/lifecycle.rs`) |
| `message.ts`                  | canonical 162-byte message: encoder, strict decoder                                              |
| `layouts.ts`                  | strict decoders: identity, key, stage, counter, precomputation header                            |
| `validation.ts`               | PDA re-derivation with stored bump; cross-references; presence                                   |
| `pda.ts`                      | five PDAs (`@solana/kit`), key digest (WebCrypto SHA-256)                                        |
| `instructions.ts`             | one builder per instruction, fragments, compute-budget instructions                              |
| `network.ts`                  | endpoint allowlist, genesis check, Mainnet rejection, loader-v3 program and ProgramData SHA-256  |
| `rpc.ts`                      | the RPC surface the client uses; `@solana/kit` adapter; transient vs final failures              |
| `authorizer.ts`               | `backendAuthorizer` over `@solqrypt/sdk` (handle in a closure, binding, Mainnet refusal)         |
| `transactions.ts`             | legacy build, size and CU checks, simulation, send, rebroadcast, confirmation                    |
| `staging.ts`, `enrollment.ts` | resumable staging (amendment 3) and enrollment planning                                          |
| `client.ts`                   | `RegistryClient`: queries, enrollment, authorizations, outcomes (amendment 2), rent recovery     |
| `errors.ts`, `redact.ts`      | structured errors and redaction of external text                                                 |

Dependencies: `@solana/kit` **8.7.0** (exact) and `@solqrypt/sdk` 0.1.0 (workspace; types only at
run time). `src/` imports nothing else: no Node.js built-in, no cryptographic library [M]. Root
changes: `package.json` (workspace added) and `package-lock.json`.

Differences from the Phase 0 API sketch (§3.3) [S]: constant objects instead of TypeScript
`enum` (`MessageKind`, `IdentityStatus`, same names and values); the client configuration takes an
`endpoint` (checked) and an optional `rpc` and `crossCheckRpc`; outcomes are returned (not thrown)
once a signature exists, and carry the transactions sent and a `pending` record for `resolve()`;
`submitPrepared` finishes an authorization signed earlier without re-signing; `validatePresence`
was added after the mutation tests showed that a reference to a missing account must be rejected;
a configured priority fee is omitted where it would push a key chunk or a full fragment over
1,232 bytes (found by the size tests).

Also added: `experiments/sbf/registry-v3/make_client_vectors.py` (vector generator),
`client-vectors/` (Rust check), `docs/adr/0008-registry-client-and-devnet.md`, `sdk/registry/README.md`
(developer documentation), three usage examples.

## 4. Transaction sizes (S8) [M]

Legacy transactions built with real Ed25519 signers; bytes without / with a compute-unit price of
1,000 micro-lamports configured:

| Transaction                                            |           Bytes |            With price |
| ------------------------------------------------------ | --------------: | --------------------: |
| begin + create stage (2 signatures)                    |             407 |                   451 |
| key chunk (976 bytes)                                  |           1,216 | 1,216 (price omitted) |
| precompute T1 (init, 3 grows, tasks 0–6; 2 signatures) |             476 |                   488 |
| precompute T3 (tasks 22–36, finalize)                  |             322 |                   334 |
| signature fragment, 943 bytes                          |           1,199 | 1,199 (price omitted) |
| signature fragment, 480 bytes                          |             736 |                   780 |
| activate                                               |             343 |                   355 |
| increment                                              |             376 |                   388 |
| revoke                                                 |             343 |                   355 |
| create counter / close revoked / close stage           | 270 / 270 / 204 |       314 / 314 / 248 |

The verification and precomputation transactions start with `SetComputeUnitLimit(1,400,000)`
(data `02c05c1500`). Two fragments in one transaction are refused before signing
(`TRANSACTION_TOO_LARGE`). The P1 LiteSVM measurements (activate 343, increment 376, largest
1,216) agree.

## 5. Workflow tests on the mock ledger [M]

The mock ledger decodes each wire transaction with `@solana/kit`, verifies every Ed25519
signature, checks the blockhash lifetime and executes a TypeScript model of the program.

- **Model parity.** Running the client against the model reproduces the account bytes LiteSVM
  produced with the v3 program for the reference scenario (enrollment, counter, increment,
  revocation, rent recovery): 40+ accounts compared byte for byte at 13 steps; precomputation
  headers compared except the commitment, which covers the derived region the model does not
  compute.
- **Enrollment.** From scratch: 11 transactions, 13 signatures, one proof signature, idempotent
  second call. Resumed from 20 LiteSVM states: absent; begin; key 976 and 1,952 bytes; precompute
  absent, allocated 10,240/20,480/30,720, deriving at cursors 0, 3, 7, 22 and 37 (not finalized),
  finalized; stages with 1–4 fragments of another signature and an expired stage (all restarted at
  offset 0); after a cancellation (generation 1). A different key is refused
  (`ENROLLMENT_KEY_MISMATCH`) before anything is sent; cancellation then works.
- **Matching prefix.** A fragment lost during the proof is re-sent at its offset (1,886), never
  from 0, with one signature.
- **Outcomes (amendment 2).** Confirmed only from our own successful status; two concurrent clients
  on one identity (one confirmed after `resolve`, the other `consumed-externally` with its on-chain
  `NonceMismatch`); lost send response; delayed status with rebroadcast of the same signature; a
  landed operation whose status stays hidden is reported `consumed-externally`, never `confirmed`;
  stale RPC sequence → program rejection (`NONCE_MISMATCH`), no effect; ambiguous until blockhash
  expiry, then `BLOCKHASH_EXPIRED` and resubmission of the same staged authorization without
  re-signing or re-staging; definite expiry → automatic rebuild with the same signature; late
  landing of an ambiguous operation → `confirmed`, single effect; replay → `consumed-externally`,
  counter unchanged. In every case the authorizer signed exactly once per call.
- **RPC failures.** HTTP 429/503 retried with bounded attempts (events recorded); persistent 503 →
  `RPC_UNAVAILABLE`; non-transient errors not retried; an RPC outage during confirmation →
  `ambiguous`, then `confirmed` by `resolve`.
- **Post-confirmation state (revisions 1–3).** Sections 11–13.
- **Rent recovery, abort, serialization**: CloseRevoked returns exactly key + precomputation rent
  minus the fee; stages closed per payer; identity kept as a revoked tombstone; aborted signal →
  `ABORTED` before any send; concurrent calls → `OPERATION_IN_PROGRESS`; stale authorization →
  `STALE_AUTHORIZATION` before any upload.

## 6. Sensitive log handling [M]

Regression tests inject a CLI-style recovery phrase, a 64-number keypair array, long base58, hex
and base64 strings and a PEM key into program logs, simulation logs and RPC error messages. None
appears in `RegistryError` messages, `logs`, `detail`, `JSON.stringify`, `util.inspect` output or
any event; redaction is idempotent and ordinary program logs stay readable. The authorizer's
private-key handle is not a property and does not appear in `JSON.stringify` or `util.inspect`
(with hidden properties); only `publicKey`, `sign` and `toJSON` are own properties.

## 7. Dependency audit [M]

- 47 new lockfile entries: 43 `@solana/*` 8.7.0 packages, `chalk` 5.6.2, `commander` 15.1.0,
  `ws` 8.23.4 and `undici-types` 8.14.1 (nested under `@solana/rpc-transport-http`); all MIT; no
  install scripts; exact pin `@solana/kit` 8.7.0; every lockfile entry has an integrity hash.
- `npm audit --audit-level=moderate`: 0 vulnerabilities.
- `npm audit signatures`: **BLOCKED** here (its sigstore TUF host is refused by the proxy). As a
  substitute, the npm registry ECDSA signatures (`dist.signatures`) of all 47 new entries were
  verified against the registry's public keys, and each registry integrity hash equals the
  lockfile's: 47/47. Provenance attestations were not verified. CI (`security.yml`) runs
  `npm audit signatures`.

## 8. Secret scan [M]

A purpose-written scanner (delivery tooling, not repository code) checked the combined patch and
the delivery: recovery-phrase-shaped word runs, keyword lines, 64-number arrays, 64-byte base58
and hexadecimal strings (each tested for being an Ed25519 keypair: seed → public key), and
credential patterns. Its positive controls (a 12-word phrase and one keypair in array, base58 and
hex form) were all detected. Results and triage: `audit/SECRET-SCAN.md` in the delivery.

gitleaks and the BIP-39 English word list were not used: downloading and running them was
refused by an automatic safety check in this environment.

## 9. Regressions [M]

- sBPF v3 build twice: identical, equal to the P1 hashes; ELF checks; precompute diff check;
  rustfmt and host clippy of `program.rs`.
- P2 adversarial harness: 362/362, identical to the P2 results; P1 LiteSVM run identical to the P1
  results; host ASan/UBSan on corpora A and C.
- M5.5 binaries and LiteSVM results identical to the delivered files; M5.5 model tests pass;
  M5.4.1 binaries and results identical (after supplying the M5.4.0 `verify.so` and
  `candidate.so`, as in P1/P2).
- Vector regeneration: message and PDA vectors byte-identical; instruction vectors and account
  fixtures identical except ML-DSA signature bytes (hedged signing).
- Tracked changes: `package.json`, `package-lock.json` only; `unsafe` only in `program.rs` (P1).

## 10. Limitations

- Not run against a validator or Devnet (P4, P5). The mock ledger is a test device; its program
  model is checked against LiteSVM for the reference scenario only.
- Windows and the standard WASM build were not run here (S1 Windows, S11).
- The client trusts its RPC for reads; the optional cross-check RPC narrows this.
- The Devnet genesis hash must still be confirmed in the Devnet preflight (E14).
- TOFU enrollment, no rotation or recovery, classical transaction layer: unchanged.
- Not audited, not formally verified (ordinary TypeScript and Rust tests are not Rattle
  validation), not production ready.

## 11. Revision 1: confirmed outcomes independent of later reads

**Cause** [S]. After a successful status, `confirmed()` read the identity and the counter to fill
`sequenceAfter` and `counterAfter`. A failed read threw `RPC_UNAVAILABLE`, which `submitPrepared`
turned into `rejected` (F1, F2) and `resolve()` propagated (F4); a stale read was copied into the
outcome (F3). `enroll()` re-read the identity after a confirmed activation and threw the same way.

**Changes** [S]:

| Change                                                                                                                                                                                                                                                                                                         | Where                                              |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| The confirmed outcome carries `signature`, `slot`, `receipt` (the confirmed `SentTransaction`) and `nonce`; `sequenceAfter` and `counterAfter` are removed                                                                                                                                                     | `OperationOutcome`                                 |
| Post-confirmation state is an optional `observation`: `observed` (consistent with the transaction: sequence beyond the nonce, counter recorded at least the nonce, revoked identity for a revocation; flag `includesLaterOperations`), `stale` (no values) or `unavailable` (no values); the read never throws | `PostStateObservation`, `confirmed()`, `observe()` |
| Any error after a transaction was sent yields `ambiguous` (with every attempt for `resolve`), never `rejected`                                                                                                                                                                                                 | `submitOperation()`                                |
| `reconcile()` (used by `resolve()`) returns `ambiguous` when no attempt succeeded and the identity cannot be read, instead of throwing                                                                                                                                                                         | `reconcile()`                                      |
| `enroll()` returns as soon as the activation outcome is known; `EnrollmentResult.identity` is `null` when the final read failed or was older than a confirmed activation                                                                                                                                       | `enroll()`, `EnrollmentResult`                     |
| API documentation                                                                                                                                                                                                                                                                                              | `sdk/registry/README.md` (“Operation outcomes”)    |
| ADR 0008: one sentence on confirmed outcomes and optional observations                                                                                                                                                                                                                                         | `docs/adr/0008-registry-client-and-devnet.md`      |

**Tests** [M] (`test/post-confirmation.test.ts`, 11 cases; all 11 fail against the P3 client and
pass after the change):

| Case                                                              | Result                                                                                                                                       |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| F1 increment, reads fail right after confirmation                 | `confirmed`, receipt and slot of the landed transaction, observation `unavailable`                                                           |
| F2 revocation, same                                               | `confirmed`, observation `unavailable`                                                                                                       |
| `submitPrepared`, same                                            | `confirmed`                                                                                                                                  |
| F3 stale identity and counter (sequence 1, counter 0)             | `confirmed`, observation `stale`, no values                                                                                                  |
| stale counter only; revocation with a stale ACTIVE identity       | `stale`                                                                                                                                      |
| concurrent update between confirmation and the read               | `observed`, sequence 3, counter 2, `includesLaterOperations: true`                                                                           |
| F4 ambiguous increment that landed; reads fail during `resolve()` | `confirmed`, nothing sent by `resolve()`                                                                                                     |
| unreadable RPC after a sent attempt expired                       | `ambiguous` (twice), then `rejected` `BLOCKHASH_EXPIRED` when the RPC answers, then the same staged signature confirmed via `submitPrepared` |
| activation confirmed, reads fail                                  | `activation.kind` `confirmed`, `identity` `null`; a later `enroll()` sends nothing and signs nothing                                         |
| activation confirmed, stale identity                              | observation `stale`, `identity` `null`                                                                                                       |

In every case the authorizer signed once per call and exactly one operation signature landed. In
the F1, F2, F3 and `submitPrepared` cases the operation was submitted once (one `sendTransaction`,
no rebroadcast after confirmation); `resolve()` made no `sendTransaction` call; a later `enroll()`
after a confirmed activation sent nothing. The existing suites were adapted to the new
confirmed-outcome fields (`outcomes.test.ts`, `interop.test.ts` now check `observation`).

## 12. Revision 2: coherent post-confirmation observations

**Cause** [S]. Revision 1 read the identity (`getAccountInfo`) and then the counter (a second
`getAccountInfo`). The two reads could be served at different slots, so an operation landing in
between, or an RPC serving the accounts from different banks, yielded values that never existed
together; the checks then compared each account with the confirmed nonce separately, not with
each other.

**Changes** [S]:

| Change                                                                                                                                                                                                                                                                                                                                                                                                                             | Where                                           |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| New `RegistryRpc.getMultipleAccounts(addresses, commitment)` returning `{ contextSlot, accounts }`; `fromKitRpc` maps it to the RPC method of the same name (`context.slot`, base64)                                                                                                                                                                                                                                               | `src/rpc.ts` (`RpcAccountsSnapshot`)            |
| The observation is one `getMultipleAccounts` request (identity, plus the counter for an increment); no `getAccountInfo` after confirmation                                                                                                                                                                                                                                                                                         | `observeAfterConfirmation()`                    |
| `contextSlot` before the confirmed transaction's slot → `stale`                                                                                                                                                                                                                                                                                                                                                                    | `observeAfterConfirmation()`                    |
| Cross-account consistency under the registry state machine (`registry_policy.rs` step function and the operation account lists of `program.rs`): identity ACTIVE/REVOKED with `sequence > nonce`; revocation → REVOKED with `sequence = nonce + 1`; increment → counter last nonce `sequence - 1` (ACTIVE) or `sequence - 2` (REVOKED), at least `nonce`, value between `lastNonce - nonce + 1` and `lastNonce`; otherwise `stale` | `assessObservation()` (exported)                |
| `observed` carries `contextSlot`; `stale` and `unavailable` carry no account value                                                                                                                                                                                                                                                                                                                                                 | `PostStateObservation`                          |
| After a confirmed activation, `EnrollmentResult.identity` is the identity of the coherent snapshot (no separate read), or `null`                                                                                                                                                                                                                                                                                                   | `enroll()`                                      |
| `PostStateObservation`, `assessObservation` and `RpcAccountsSnapshot` exported                                                                                                                                                                                                                                                                                                                                                     | `src/index.ts`                                  |
| Mock ledger: `getMultipleAccounts` (one context slot; same `readAccount` hook per account), `contextSlot` and `beforeMultipleAccounts` fault hooks                                                                                                                                                                                                                                                                                 | `test/helpers/fake-ledger.ts`                   |
| Revision 1 tests: failure injection extended from `getAccountInfo` to both read methods; exact observation comparisons include `contextSlot`                                                                                                                                                                                                                                                                                       | `post-confirmation.test.ts`, `interop.test.ts`  |
| Documentation                                                                                                                                                                                                                                                                                                                                                                                                                      | `sdk/registry/README.md`, ADR 0008, this report |

**Tests** [M] (`test/observation-coherence.test.ts`, 18 cases; 17 fail against the revision 1
client, the remaining one being a coherent activation that both versions report):

| Case                                                                                                                      | Result                                                                                                                 |
| ------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `assessObservation`, exhaustive grid (increment, nonces 1–4, sequences 0–7, all counter values, PENDING/ACTIVE/REVOKED)   | an observation is returned exactly for the states reachable under the state machine; never values otherwise            |
| the two F5 value sets and their coherent state                                                                            | 2/2 and 3/1 → `stale` (inconsistent); 3/2 → `observed`                                                                 |
| revocation and activation rules; increment without a counter in the snapshot                                              | as specified above                                                                                                     |
| single request                                                                                                            | one `getMultipleAccounts` for `[identity, counter]` after landing, no `getAccountInfo`; `contextSlot` ≥ confirmed slot |
| F5 case 1: counter shows a competing increment, identity does not (2/2)                                                   | `stale`, no values (revision 1: `observed` 2/2, `includesLaterOperations: false`)                                      |
| F5 case 2: identity shows a competing increment, counter does not (3/1), as a mixed view and with a real competing client | `stale`, no values (revision 1, mixed view: `observed` 3/1, `includesLaterOperations: true`)                           |
| competing increment landing before the snapshot (consistent RPC)                                                          | `observed` 3/2, `includesLaterOperations: true`                                                                        |
| competing revocation after our increment                                                                                  | `observed` REVOKED, 3, counter 1, `includesLaterOperations: true`                                                      |
| REVOKED identity with a counter claiming the revocation nonce                                                             | `stale`                                                                                                                |
| our revocation while a second client tries to revoke                                                                      | ours `confirmed` and `observed`; the other refused (`REVOKED`) before signing or sending                               |
| context slot before the confirmed slot (increment, revocation, activation)                                                | `stale`; activation confirmed, `identity` `null`, a later `enroll()` sends and signs nothing                           |
| context slot equal to the confirmed slot                                                                                  | `observed`                                                                                                             |
| coherent activation                                                                                                       | `observed`; `EnrollmentResult.identity` from the snapshot                                                              |

In every case the receipt is kept, our authorizer signed once, and our operation signature was
submitted once. All revision 1 tests (F1–F4) pass unchanged in substance.

## 13. Revision 3: counter-value and post-activation revocation invariants

**Invariants, from the v3 program** [S]:

- `rl::write_identity` creates an identity only from an all-zero account, so its sequence starts
  at 0. Only `registry_policy::step` changes state and sequence (`rl::store_progress`), and the
  sequence advances only by ACTIVATE (PENDING_PROOF → ACTIVE), INCREMENT (ACTIVE → ACTIVE) and
  REVOKE (ACTIVE → REVOKED); BEGIN, SEAL, PRECOMPUTE, CANCEL and CLOSE_REVOKED keep it. Before the
  first activation nothing advances it, so **activation consumes nonce 0**.
- `create_counter` requires ACTIVE; `operation` requires the counter account for an increment
  (six accounts) and refuses it for activation and revocation; `close_key_material` closes only
  the key and precomputation accounts, so **no instruction closes a counter**. REVOKED is
  terminal for the sequence.
- Hence the counter is created at sequence 1, before any increment, and every later advance of
  the ACTIVE identity is an increment it records (`rl::counter_increment`: value + 1, last nonce
  = consumed nonce). **Every non-empty counter has `value === lastNonce`** (F6), and the last
  counted nonce is `sequence − 1` (ACTIVE) or `sequence − 2` (REVOKED).
- A confirmed activation or increment leaves the identity ACTIVE with `sequence = nonce + 1`; a
  REVOKED identity after it needs the revocation's own advance: **`sequence ≥ nonce + 2`** (F7;
  for activation at nonce 0, `sequence ≥ 2`).

**Changes** [S]:

| Change                                                                                                                                                                                                                                                                                                                                            | Where                                |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| Increment: the counter value must equal the last counted nonce (replaces the range check of revision 2)                                                                                                                                                                                                                                           | `assessObservation()`                |
| Activation and increment: REVOKED with `sequence = nonce + 1` → `stale` (“a revocation needs its own sequence advance”)                                                                                                                                                                                                                           | `assessObservation()`                |
| Docstring rewritten from the program's transitions                                                                                                                                                                                                                                                                                                | `assessObservation()`                |
| The hand-written enumerator of revision 2 is replaced by an independent model of the program's transitions (breadth-first search over BEGIN, SEAL, CANCEL, ACTIVATE, CREATE_COUNTER, INCREMENT, REVOKE up to sequence 7); exhaustive grids for activation, increment and revocation compare `assessObservation` with the model's reachable states | `test/observation-coherence.test.ts` |
| README rule list                                                                                                                                                                                                                                                                                                                                  | `sdk/registry/README.md`             |

Nothing else changed: receipts, the single-request snapshot, the context-slot check, F1–F5
behaviour, the RPC interface, dependencies and the cryptographic code are as in revision 2.

The nonce passed to `assessObservation` comes from our own confirmed transaction, not from the
snapshot; the grids therefore cover the nonces the model can confirm (activation: 0; increment and
revocation: 1–4) [M].

**Tests** [M] (`test/observation-coherence.test.ts`, now 23 cases). Against the revision 2
client, 6 fail (activation and increment grids, F6 and F7 unit cases, F6 and F7 through the client)
and 17 pass, including the model facts and the revocation grid, whose rule did not change:

| Case                                                                                                                                                                                      | Result                                                                                          |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| model facts: activation only at nonce 0; no revocation at nonce 0; every counter state reachable after an increment has value = last nonce; REVOKED after activation only at sequence ≥ 2 | hold                                                                                            |
| activation grid (5 statuses × sequences 0–7)                                                                                                                                              | observed exactly for the model's reachable states                                               |
| increment grid (nonces 1–4 × 5 statuses × sequences 0–7 × 66 counter states, 10,560 snapshots)                                                                                            | observed exactly for the model's reachable states                                               |
| revocation grid (nonces 1–4 × 5 statuses × sequences 0–7)                                                                                                                                 | observed exactly for the model's reachable states (passes on revision 2 as well)                |
| F6 unit: after two increments, ACTIVE 3 / last nonce 2 / value 1; REVOKED 4 / 2 / 1                                                                                                       | `stale`; ACTIVE 3 / 2 / 2 `observed`                                                            |
| F7 unit: activation at nonce 0, REVOKED at sequence 1                                                                                                                                     | `stale`; at sequence 2 `observed`                                                               |
| F6 through the client: second confirmed increment, snapshot counter value 1                                                                                                               | `confirmed` with receipt, observation `stale`, one signature, one submission                    |
| F7 through the client: confirmed activation, snapshot REVOKED at sequence 1                                                                                                               | `confirmed`, observation `stale`, `identity` `null`; a later `enroll()` sends and signs nothing |
