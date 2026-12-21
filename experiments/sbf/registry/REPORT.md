# M5.5 — On-chain ML-DSA-65 key registry: report

Baseline `49392401fa2af4d3a032f0f0e551653242adee03`, local branch
`milestone-5.5-key-registry` (not committed). All results come from LiteSVM 0.15.2
(through solders 0.29.0) with synthetic identities. Nothing was deployed and no real
funds or keys were used.

Labels: **[M]** measured in this run, **[D]** derived arithmetic from measured values,
**[S]** specification or design statement.

Summary:

- An ML-DSA-65 key becomes ACTIVE only after an on-chain proof of possession verified
  with the M5.4.1 precomputation, in both sBPF configurations.
- After activation, no classical signature can replace, cancel, revoke or reactivate the
  key; every use and the revocation need a fresh ML-DSA authorization bound to type,
  program, network identity, owner, key digest, generation, nonce and expiry.
- Every transaction is a legacy transaction of at most 1,217 bytes (limit 1,232). Every
  verification stays at or below 995,368 CU (sBPF v1) and 796,931 CU (sBPF v2); the
  heaviest transaction is a precomputation step at 1,046,483 CU (limit 1,400,000).
- 127 adversarial cases, 200 malformed proofs and 25 context-signed proofs per
  configuration behave as specified; two runs are byte-identical.
- Rattle: the model runs and matches its expected transcript as **ordinary Rust**; the
  actual Rattle compiler could not be run (**BLOCKED**), so nothing is claimed about
  Rattle verification.

## 1. Outcome against the M5.5 requirements

| #   | Requirement                                                                       | Outcome                                                                                                        |
| --- | --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| 1   | Program-controlled PDA creation and key enrollment                                | Met: every account is created by the program through System Program CPIs [M]                                   |
| 2   | Bounded transaction uploads of key and signatures, no injected account data       | Met: 2 key chunks, 4 signature fragments; harness writes only in 2 labelled negative tests [M]                 |
| 3   | Proof of possession before activation                                             | Met: Activate requires owner signature and a verified type-1 signature [M]                                     |
| 4   | Proof bound to domain, program, network, owner, digest, generation, nonce, expiry | Met: canonical 162-byte encoding, 11 single-field mutations rejected, 8 vectors × 3 implementations [M]        |
| 5   | Preserve the authenticated precomputation and integrity checks                    | Met: M5.4.1 files unchanged; commitment recomputed before every verification; M5.4.1 regression identical [M]  |
| 6   | Replay-resistant counter authorization                                            | Met: nonce = sequence, consumed once; counter bound to the identity [M]                                        |
| 7   | No unauthorized replacement, reinitialization, replay after revocation            | Met: ACTIVE and REVOKED cases; identity never closed [M]                                                       |
| 8   | Complete lifecycle; rotation and recovery disabled                                | Met: STATE-MACHINE.md; tags 0x2e/0x2f return Unsupported [S, M]                                                |
| 9   | Rattle model and attempt with the real compiler                                   | Model written and run as ordinary Rust (PASS); Rattle compilation **BLOCKED** (section 7)                      |
| 10  | Sizes, registration cost, recurring CU, v1 and v2                                 | Met: sections 3–5 [M]                                                                                          |
| 11  | Reproducible end-to-end demonstration                                             | Met: `demo_registry.py`, deterministic transcripts for both configurations [M]                                 |
| 12  | Adversarial tests, threat model, raw results, regression tests                    | Met: sections 6 and 8; THREAT-MODEL.md; `results/` [M]                                                         |
| –   | ≤ 1,400,000 CU per verification, ≤ 1,232 bytes per legacy transaction             | Met: asserted for every transaction the harness sends; 1,090 per configuration are recorded in the results [M] |

## 2. Environment, binaries and deviations

| Item             | Value                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------ |
| Toolchain (SBF)  | platform-tools v1.59 (rustc 1.95-dev, clang 22.1.2), Pinocchio 0.8.4, mldsa-native v2.1.0  |
| Toolchain (host) | Rust 1.97.0, Python 3.13 with solders 0.29.0, Node 22                                      |
| Runtime          | `LiteSVM()` unmodified; SetComputeUnitLimit(1,400,000) on precomputation and verification  |
| Host signer      | `m55-signer`, fips204 =0.5.1, sha3 =0.10.9 (same pins as M5.4.0/M5.4.1); no new dependency |

| Binary                         | Configuration                         |   Bytes | SHA-256                                                            |
| ------------------------------ | ------------------------------------- | ------: | ------------------------------------------------------------------ |
| `registry-reference.so`        | sBPF v1, `MLD_CONFIG_REDUCE_RAM`      |  98,736 | `8d2b466b074173126b0951cde082dccd7286d8dcf6f72281a815558ea28e6f80` |
| `registry-candidate.so`        | sBPF v2, serial FIPS202 (`SQ_SERIAL`) | 102,272 | `bdc354738b05a7703a8db62574af94ebd7b31433cbf2f840b7e4266b836481ca` |
| `registry-reference-altnet.so` | v1, network id `A5..A5`               |  98,736 | `80abca54aa319b25275a5bbfb16b60f97ecdf2aefa685325e8336985bff98f67` |
| `registry-candidate-altnet.so` | v2, network id `A5..A5`               | 102,272 | `7c681a17a7854e42149183774626e62f7ef1dcd5098951409996895b12aafb1e` |

Two consecutive builds produce identical binaries [M].

Deviations and environment limits:

- The Rattle bootstrap and a prebuilt Rattle compiler were unreachable (section 7).
- The standard WASM build remains blocked: `rustup target add wasm32-unknown-unknown` was
  retried and the download from `static.rust-lang.org` was refused by the network proxy
  (decision A3; log `wasm-target-add.log`), as in M5.4.0 and M5.4.1. SDK tests ran on the
  disclosed non-standard WASM build; the registry itself has no SDK code.
- The program address is fixed at `02..02` in LiteSVM; the network identity is `01..01`.

## 3. Enrollment workflow

Per transaction, 25 identities per configuration [M]. CU includes the 150-CU budget
instruction where present. "Bytes" is the serialized legacy transaction.

| Step (signers)                                         |  v1 CU median | v1 range            |  v2 CU median | v2 range            | Bytes |
| ------------------------------------------------------ | ------------: | ------------------- | ------------: | ------------------- | ----: |
| Begin + CreateStage (payer, owner)                     |        53,510 | 49,010–70,010       |        53,511 | 49,011–70,011       |   407 |
| UploadKey 1/2 (owner)                                  |         3,908 | 3,908               |         3,905 | 3,905               | 1,216 |
| UploadKey 2/2, seal (owner)                            |         5,075 | 5,075               |         5,073 | 5,073               | 1,216 |
| T1: PrecomputeInit, Grow ×3, Derive 0–6 (payer, owner) |       440,137 | 440,137–447,637     |       450,370 | 450,370–457,870     |   476 |
| T2: Derive 7–21 (owner)                                |     1,019,565 | 1,019,517–1,019,645 |     1,006,544 | 1,006,505–1,006,609 |   314 |
| T3: Derive 22–36, Finalize (owner)                     |     1,046,419 | 1,046,371–1,046,483 |     1,033,389 | 1,033,350–1,033,441 |   322 |
| Proof fragments 1–3 (payer), each                      |   4,124/4,096 | fixed               |   4,124/4,096 | fixed               | 1,199 |
| Proof fragment 4 (payer)                               |         4,094 | fixed               |         4,094 | fixed               |   736 |
| Activate (owner)                                       |       993,305 | 993,116–993,566     |       794,864 | 794,682–795,139     |   343 |
| **Total, 11 transactions, 13 signatures**              | **3,579,870** | 3,573,710–3,597,714 | **3,365,611** | 3,359,472–3,383,463 | 8,627 |

The Begin range comes from the canonical-bump searches (`try_find_program_address`) for
the identity, key and stage PDAs, which depend on the owner address; T1 varies for the
same reason (precomputation PDA).

## 4. Recurring operations

| Measure [M]                          | v1 min / median / max       | v2 min / median / max       | n   |
| ------------------------------------ | --------------------------- | --------------------------- | --- |
| Increment transaction (verification) | 994,820 / 995,031 / 995,368 | 796,362 / 796,597 / 796,931 | 75  |
| Revoke transaction                   | 993,089 / 993,326 / 993,504 | 794,647 / 794,884 / 795,069 | 25  |
| Activate transaction                 | 993,116 / 993,305 / 993,566 | 794,682 / 794,864 / 795,139 | 25  |
| Four signature uploads, total        | 16,410                      | 16,410                      | 75  |

Each recurring increment is 5 legacy transactions (4 uploads of 1,199/1,199/1,199/736
bytes and one 376-byte operation) with 5 signatures [M]. Total per increment [D]:
1,011,441 CU (v1) or 813,007 CU (v2), and 25,000 lamports of base fees.

Compared with the M5.4.1 Verify transaction (median 987,954 v1, 789,514 v2), the registry
adds about 7,080 CU per increment [D] for the identity, key and counter loads and PDA
checks, message encoding, state update, counter write and stage consumption.

Malformed proofs are rejected before or during verification [M]: `z_out_of_bound` at
75,531 (v1) / 79,378 (v2) CU, unordered hint indices at about 338k / 318k, hint count
and padding errors at about 900k / 702k, and the other kinds at full verification cost.

## 5. Costs and rent

Rent-exempt minimums [M]: identity 2,672,640; key 15,367,680; precomputation
273,277,440; stage 24,742,800; counter 1,336,320 lamports.

| Item [D]                              |        Lamports | Recoverable                                    |
| ------------------------------------- | --------------: | ---------------------------------------------- |
| Identity                              |       2,672,640 | never (permanent record by design)             |
| Key + precomputation                  |     288,645,120 | Cancel or CloseRevoked (measured: 288,645,120) |
| Stage (first enrollment payer)        |      24,742,800 | CloseStage, any time                           |
| Base fees, enrollment (13 signatures) |          65,000 | no                                             |
| **First enrollment total**            | **316,125,560** | 313,387,920 eventually recoverable             |
| Counter (demonstration)               |       1,336,320 | never                                          |
| Relayer stage (once per relayer)      |      24,742,800 | CloseStage                                     |
| Base fees per increment or revocation |          25,000 | no                                             |

Priority fees are not included. The precomputation dominates storage, as in M5.4.1.

## 6. Correctness and adversarial results

**Identities [M].** For each of 25 identities per configuration: complete enrollment;
eight malformed proofs before activation (tampered c̃, tampered z, z out of bound, hint
count over ω, unordered hint indices, non-zero hint padding, another key's signature, a
staged expiry different from the signed one), all rejected with Custom(65) and all
rejected by the host verifier (fips204), 200/200 in agreement; one proof made with a
non-empty ML-DSA context, rejected on-chain and by the host (25/25); the valid
activation; counter creation; three increments through a relayer, the counter equal to
1, 2, 3; a replay of the third authorization (NonceMismatch); revocation through the
relayer; three post-revocation attempts (upload, increment, Begin: InvalidState);
CloseRevoked returning exactly 288,645,120 lamports; a second CloseRevoked
(InvalidKeyAccount); the identity kept as a REVOKED tombstone.

**Adversarial suite [M].** 127 cases per configuration, every one with an exact expected
outcome, all passing. Two cases write account data directly through the harness, to test
the integrity commitment and the stage address check; they are labelled
`harness-injected` and are never used for measurements.

| Group                   | Cases | Examples (expected outcome)                                                                                               |
| ----------------------- | ----: | ------------------------------------------------------------------------------------------------------------------------- |
| Enrollment              |    10 | no owner signature (Unauthorized); stranger and wrong-generation PDAs (AddressMismatch); prefunded PDAs (OK)              |
| Key upload              |    10 | out of order, short, long, duplicate (InvalidUpload); stranger (Unauthorized); after seal (InvalidState)                  |
| Precomputation coupling |     9 | before seal, twice (InvalidState); before Finalize (0x56); foreign precomputation (PrecomputeMismatch); corruption (0x53) |
| Proof of possession     |    11 | no stage, empty, 3/4 fragments; relayer without owner (Unauthorized); nonce, expiry; foreign key (Custom 65)              |
| Message binding         |    12 | one changed field each: domain, two types, version, network, program, owner, digest, generation, nonce, expiry (65)       |
| ACTIVE protection       |    12 | Begin, upload, precomputation, Cancel, CloseRevoked (InvalidState); classical-only revoke (StageIncomplete)               |
| Counter                 |    12 | foreign counter (InvalidCounter); second relayer and restaged replay (NonceMismatch); counter +1 exactly                  |
| Staging                 |    18 | non-payer write (Unauthorized); duplicate and reordered fragments (InvalidUpload); restart; withheld stage; CloseStage    |
| Cancellation            |    11 | stranger (Unauthorized); generation +1; cancelled-generation proof (65); re-enrollment with another key                   |
| Revocation              |    16 | relayer revoke with authorization (OK); every later instruction (InvalidState); tombstone; CloseStage                     |
| Aliasing                |     4 | repeated accounts (AccountAliasing)                                                                                       |
| Alternate network build |     2 | `01..01` proof rejected (65); `A5..A5` proof accepted                                                                     |

The full list, with expected and observed codes, is in `results/m5.5-results.json`
(`configs.<name>.adversarial`).

**Host model [M].** 11 tests: the exact transition table and the invariants over 7
states (including an invalid value), 4 generation/sequence pairs (including the u64
limits), 12 operation codes, both proof flags, 3 proof bindings and 3 slot/expiry
relations (6,048 combinations per test); lifecycle and cancellation sequences; message
layout; the eight cross-implementation vectors; layout round trips and corruption;
instruction decoding and error codes.

**Cross-implementation vectors [M].** Rust, Python and JavaScript produce identical
encodings for all 8 vectors (boundary values 0 and 2^64 − 1, both network identities).

**Demonstration [M].** `results/demo-reference.txt` and `results/demo-candidate.txt`;
66 transactions each; two runs per configuration are identical.

## 7. Rattle

**Model** (`rattle/registry.rt`, `#![dialect(Rust)]`): drives the same
`registry_policy.rs` as the program through activation (with three invalid proofs and an
expired one), replay of every used nonce, classical-only attempts on an ACTIVE identity,
cancellation and re-activation with the next generation, terminal revocation (36
rejected post-revocation attempts), and an exhaustive invariant sweep over 3,024
transitions. Expected output: `rattle/registry.expected` (17 accepted, 55 rejected).

**What the model checks.** Only the state machine: whether an ML-DSA signature verifies
is an input of the model, never computed. A successful Rattle run would check these
assertions for the modelled inputs; it would not verify ML-DSA, the C verifier, the
account checks or Solana runtime behavior. Cryptographic verification is covered
separately by the on-chain verifier and the host comparisons in section 6.

| Check                                                            | Outcome                                                                         |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Model executed as ordinary Rust (`run-as-rust.sh`, rustc 1.97.0) | **PASS** — output identical to `registry.expected`; this is not a Rattle result |
| Rattle compilation and execution (`check-registry-rattle.sh`)    | **BLOCKED**                                                                     |

Rattle attempt [M]: upstream `anthropics/rattle` cloned at the pinned commit
`3237c1496bb7566637d2bacf51c67d8c984d4e56`; Bazel 9.3.1 obtained from the official
GitHub release with its published SHA-256 verified
(`7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c`). The compiler
itself was not available: the bootstrap needs the `nightly-2026-08-15` toolchain and
the `x86_64-unknown-linux-musl` target from `static.rust-lang.org` (refused by the proxy,
HTTP 403), the GitHub releases page that would hold a prebuilt `build/rattle` was also
refused (HTTP 403), and the machine has 2 cores and 7 GiB of memory against the
documented 12 cores and 32 GiB for a 4–6 hour bootstrap. `check-registry-rattle.sh`
therefore stops with "BLOCKED: build/rattle is missing" (exit 3). No other compiler was
substituted.

## 8. Validation matrix

| Check                                                                      | Outcome |
| -------------------------------------------------------------------------- | ------- |
| rustfmt (repository configuration) on the new Rust files                   | PASS    |
| Host model tests (11) and clippy `-D warnings`                             | PASS    |
| `m55-signer` build (`--locked`) and clippy `-D warnings`                   | PASS    |
| Program clippy `-D warnings` (host, both network configurations)           | PASS    |
| Message vectors: Python regeneration, JavaScript, Rust                     | PASS    |
| SBF builds, four binaries, reproducible                                    | PASS    |
| LiteSVM harness, both configurations, two identical runs                   | PASS    |
| Demonstration, both configurations, deterministic                          | PASS    |
| Rattle model as ordinary Rust (not Rattle)                                 | PASS    |
| Rattle compilation and execution                                           | BLOCKED |
| M5.4.1 regression: binaries identical to the recorded hashes               | PASS    |
| M5.4.1 regression: `run_precompute.py` results equal to the delivered file | PASS    |
| No tracked file changed; only `experiments/sbf/registry/` added            | PASS    |
| `unsafe` confined to the `ffi` module of `program.rs`                      | PASS    |
| Workspace: cargo fmt, check, clippy, test-fast, test-crypto, doc           | PASS    |
| Workspace: check-unsafe, lint parity                                       | PASS    |
| npm format:check (covers the new Markdown, JSON and `.mjs` files), lint    | PASS    |
| npm build:node, build, typecheck                                           | PASS    |
| npm test and SDK interop corpus (non-standard WASM, disclosed)             | PASS    |
| Standard WASM build                                                        | BLOCKED |
| Real cluster (devnet, testnet, mainnet)                                    | NOT RUN |
| Formal verification, audit, FIPS validation                                | NOT RUN |

Logs of every check are in the delivery archive (`logs/summary.txt` lists exit codes).
The first run of the registry validation script failed at the M5.4.1 candidate rebuild
because `experiments/sbf/compare.mjs` calls `python` and the validation shell did not
have the Python environment with solders on its `PATH`; the script was corrected and the
complete registry validation rerun, all passing. The first attempt's summary is kept in
`logs/registry-first-attempt-summary.txt`.

## 9. Known limitations

- **Trust on first use.** The owner's classical key decides the first binding; its
  compromise before activation allows enrollment of an attacker's key
  (THREAT-MODEL.md, section 2).
- **Classical transaction layer.** Fees, ordering and inclusion remain Ed25519-protected;
  ML-DSA authorizes only application state changes (THREAT-MODEL.md, section 3).
- **Network identity** is a build-time constant and does not authenticate the cluster.
- **No rotation or recovery.** A lost ML-DSA key leaves the identity ACTIVE and unusable;
  a revoked owner address cannot enroll again.
- **One nonce at a time.** Authorizations are sequential per identity.
- **Cost.** Enrollment needs about 3.4–3.6 M CU over 11 transactions and 0.316 SOL of
  rent and fees, of which 0.313 SOL is recoverable.
- **LiteSVM only.** No real-cluster behavior, fee market or account-lock contention was
  measured.
- **Rattle not executed**; host model checks are exhaustive tests on finite domains, not
  formal proofs.

## 10. Recommendations

1. Obtain a bootstrapped Rattle compiler (or run the bootstrap on a machine meeting the
   upstream requirements with access to `static.rust-lang.org`) and run
   `check-registry-rattle.sh`; record the outcome against `registry.expected`.
2. Decide the deployment trust model before any real-cluster work: program immutability
   or upgrade governance, and a cluster-binding mechanism stronger than a build-time
   constant.
3. Specify rotation (a new key proved by both the old and the new ML-DSA keys) and a
   recovery policy explicitly, or keep them unsupported.
4. Consider pre-authorized nonce windows or per-operation nonces if parallel relayed
   operations are needed.
5. Re-measure on a local validator (`solana-test-validator`) once the toolchain is
   approved, to compare LiteSVM costs with the full runtime.
