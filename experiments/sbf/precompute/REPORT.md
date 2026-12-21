# M5.4.1 — Authenticated on-chain public-key precomputation: report

Status: experimental implementation, measured in LiteSVM only.

- Nothing was deployed, committed, pushed or published.
- No production security, audit, FIPS validation or certification, or formal
  verification is claimed. Rattle is NOT RUN.

**Revision 2** (after independent review), all within `experiments/sbf/precompute/`:

1. Staging uploads no longer carry `SetComputeUnitLimit`. Registration, lifecycle and
   Verify transactions keep the explicit 1,400,000 CU limit.
2. The harness asserts that every legacy transaction it sends is at most 1,232 serialized
   bytes. It also checks the original programs' transactions. In revision 1 the first
   three uploads were 1,272 bytes, over the limit; LiteSVM does not enforce it.
3. The payer/authority roles and the fee calculation now match the implemented behavior,
   which three new adversarial cases demonstrate (R44–R46).
4. Validation, raw results, summary and report were regenerated. The program binaries are
   unchanged: identical SHA-256, since only a source comment changed. Verify and
   registration figures are identical to revision 1.

Baseline: `7ff3d9f769dca3d0c8f0e6801a427c87c2fa0417`; local branch
`milestone-5.4.1-key-precomputation`. All changes are under `experiments/sbf/precompute/`.

## 1. Outcome against the M5.4.1 acceptance criteria

All figures are [M], measured in an unmodified `LiteSVM()` (litesvm 0.15.2 via solders
0.29.0). Registration and Verify transactions request the standard 1,400,000 CU limit;
staging uploads carry no compute-budget instruction. Every transaction is at most 1,232
bytes.

|   # | Criterion                                                 | Result                                                                                                                                                                                              |
| --: | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   1 | Precomputation authenticated and derived by the program   | met: every value is computed on chain from the verified key bytes; no instruction takes precomputed input; canonical PDA, exact key copy, integrity commitment                                      |
|   2 | Registration and verification preserve correctness        | met: derived values equal an independent FIPS 204 implementation for 25/25 keys in both configurations; Verify is the library's verifier with only H(pk), ExpandA and NTT(t1·2^d) replaced by loads |
|   3 | All tested valid inputs accepted                          | met: 75/75 per configuration (25 corpus vectors + 50 recurring signatures on 5 keys)                                                                                                                |
|   4 | All tested invalid inputs rejected                        | met: 200/200 M5.4.0 negative or malformed inputs, 25/25 non-empty-context signatures, all replays                                                                                                   |
|   5 | Differential equivalence                                  | met: 225/225 verdicts equal the host (fips204 0.5.1) and the original program (`verify.so` / `candidate.so`)                                                                                        |
|   6 | Maximum recurring verification transaction ≤ 1,400,000 CU | met: **v1 988,280**, **v2 789,838**                                                                                                                                                                 |
|   7 | Every registration transaction within the budget          | met: 3 transactions; maximum **v1 1,038,691**, **v2 1,025,628**                                                                                                                                     |
|   8 | Adversarial account and lifecycle tests                   | met: 101/101 cases per configuration (the 98 of revision 1 plus R44–R46)                                                                                                                            |
|   9 | Reproducible results                                      | met: two full runs from independently generated corpus and vector files give identical results                                                                                                      |
|  10 | Security limitations documented                           | met: THREAT-MODEL.md and §8                                                                                                                                                                         |

**Optional targets.**

- Secondary (< 1,000,000 CU): **met** by both configurations.
- Stretch (≈ 695,682 CU): **not met**. The candidate maximum is 789,838, about 94 k above
  the M5.4.0 analytical estimate. The gap consists of the mandatory account checks
  (23,642 CU, including the 19,713-CU integrity re-check) plus about 70 k for aligned
  loads, range checks and code generation (§4).

These results hold in the simulator, for this corpus and this experimental program. They
are not a production or real-cluster claim.

## 2. Environment, binaries and deviations

| Item             | Value                                                                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SBF toolchain    | platform-tools v1.59 (archive SHA-256 `638ec41a63206a612885bfa8622c75f175f02a39d18f37e765b77b19f3bd7e0a`), rustc 1.95.0-dev (`96d65bc22`), clang 22.1.2 |
| Host Rust        | rustc 1.97.0 (`2d8144b78`, pinned in `rust-toolchain.toml`; invoked as `RUSTUP_TOOLCHAIN=stable` after an identity check)                               |
| Python / LiteSVM | 3.13.18, solders 0.29.0 (litesvm 0.15.2)                                                                                                                |
| Pinned inputs    | pinocchio 0.8.4 crate `7c33b585…`; mldsa-native v2.1.0 archive `6983c47f…` (both verified by `build.sh`)                                                |
| Compiler flags   | those of `experiments/sbf/build.sh`                                                                                                                     |

| Binary                                       | sBPF | Purpose    |  Bytes | SHA-256                                                            |
| -------------------------------------------- | ---- | ---------- | -----: | ------------------------------------------------------------------ |
| `precompute-reference.so`                    | v1   | acceptance | 67,944 | `1388c07ce51831747317b15d87888ff699cfb05d0ca0e395d0d644cd5bb73027` |
| `precompute-candidate.so`                    | v2   | acceptance | 71,648 | `76944c1105e3b44df60bd8336623a3bdec9ce352bbf26f826b7cb1492b1d6803` |
| `precompute-reference-nointegrity.so`        | v1   | diagnostic | 67,488 | `a14d3a3850ce9d4ee3ed623775187aaeb278150f7deb7957bdbb32fcc61523d1` |
| `precompute-candidate-nointegrity.so`        | v2   | diagnostic | 71,264 | `a9d06640c4bfa9e6e271f7c88694df4c672aad855895282791308650cc2dd879` |
| `precompute-reference-checksonly.so`         | v1   | diagnostic | 56,400 | `e27ea508d197a2cc40936a0d3bbbe41f24b4c2bf652d96c9200e91eb3c8bdaff` |
| `precompute-candidate-checksonly.so`         | v2   | diagnostic | 55,888 | `99627c0b5901e4dc6dcacefa4087697b57aa13d1dfe5a87f6247bb98baf161c0` |
| `verify.so` (original M5.2, differential)    | v1   | reference  | 38,032 | `0af52cd59a89780b158948d42401679133ea1015df719696622f53b191423b55` |
| `candidate.so` (original M5.3, differential) | v2   | reference  | 42,440 | `097487610e4cb645cd318b86cf639ecd7434814fac9c85358088762b165a8fd8` |

**Stack frames** [V, from the disassembly]:

| Function     |       v1 |       v2 |
| ------------ | -------: | -------: |
| `sqk_verify` | 10,688 B | 14,720 B |
| `sqk_derive` |  1,088 B |  1,088 B |

`build.sh` found no compiler stack diagnostics. Both configurations executed every test.
There is no heap use (`no_allocator`).

**Deviations and blockers.**

1. **Standard WASM build: BLOCKED.** `rustup target add wasm32-unknown-unknown --toolchain stable`
   (1.97.0) exits with code 1. The official URL
   `https://static.rust-lang.org/dist/2026-07-09/rust-std-1.97.0-wasm32-unknown-unknown.tar.xz`
   is refused by the session's network proxy (HTTP 403, "unsuccessful tunnel"). The log is
   `logs/wasm-target-add.log` in the delivery. SDK tests that load WASM used the M5.4.0
   non-standard module (same rustc 1.97.0 with `-Z build-std`) and are labelled as such
   in §9. No non-standard build is presented as standard.
2. **`candidate.so`.** It is the M5.4.0 binary, byte-identical to its documented digest.
   The unchanged `build.sh --candidate` also runs `compare.mjs`, which needs the SDK WASM
   (see 1). `verify.so` and `stage.so` were rebuilt here with the unchanged `build.sh` and
   match their M5.4.0 digests.
3. **Post-merge CI of `7ff3d9f`: NOT VERIFIED.** The GitHub API and pages are not
   reachable from this session.
4. **Phase 0 plan changes** (approved amendment):
   - the authority is part of the PDA namespace;
   - the integrity commitment is re-checked by default;
   - no `lifecycle.rt` Rattle driver was added. A file that cannot be executed here would
     be unvalidated; the invariants are stated in STATE-MACHINE.md instead.

## 3. Corpus and reproducibility

| Set                          | Count | Source                                                                                                |
| ---------------------------- | ----: | ----------------------------------------------------------------------------------------------------- |
| Valid corpus vectors         |    25 | M5.4.0 corpus (SHA-256 `38888fa3af4349a1c758db65af503309c1f3fa3f5f573889b454a0031ad83fb8`)            |
| Negative or malformed inputs |   200 | the 8 M5.4.0 mutation kinds × 25, unchanged code (`run_profile.variants`)                             |
| Recurring signatures         |    50 | `m541-vectors generate 5 10`: keys 0–4 (identical to corpus keys), nonces 0–9, expiry 10,000          |
| Non-empty-context signatures |    25 | same tool; context `SolQrypt/M5.4.1/context-test`; verify under that context, not under the empty one |

- The extra vectors file has SHA-256
  `d976b21339e27494257ea058610f34845c2ad7c5a3c835abaa85bc863296e7dd`. Two independent
  generations are byte-identical.
- **Test identities.** Payer, authority, stranger and recipient are fixed fixture keypairs
  (seed = SHA-256 of a role label), so PDA bumps are reproducible.
- **Reproducibility.** Run 1 (`corpus-a`, `extra-a`) and run 2 (`corpus-b`, `extra-b`,
  generated separately) produce identical result files apart from the input file names.

## 4. Recurring verification

**Verify transaction CU** [M]. The transaction includes the 150-CU `SetComputeUnitLimit`
instruction. n = 75 valid verifications per configuration.

| Configuration      |     Min |  Median |      Mean |     P95 |         Max | Stdev |
| ------------------ | ------: | ------: | --------: | ------: | ----------: | ----: |
| Reference, sBPF v1 | 987,615 | 987,954 | 987,950.5 | 988,176 | **988,280** | 127.3 |
| Candidate, sBPF v2 | 789,194 | 789,514 | 789,509.9 | 789,734 | **789,838** | 124.0 |

**Verify instruction alone** (maximum): v1 988,130, v2 789,688.

**Account-management overhead** [M, diagnostic builds, same inputs]:

| Measure                                                              |      v1 |      v2 | Meaning                                                         |
| -------------------------------------------------------------------- | ------: | ------: | --------------------------------------------------------------- |
| Checks only, transaction (including 150 CU budget instruction)       |  23,644 |  23,642 | every `stage.rs` and precomputation check, no ML-DSA            |
| Integrity re-check                                                   |  19,715 |  19,713 | acceptance minus integrity-disabled, identical for every vector |
| Integrity disabled, median transaction (not eligible for acceptance) | 968,264 | 769,835 |                                                                 |

So checks other than the commitment cost about 3.8 k CU: PDA re-derivation, key digest,
key comparison and header.

**Comparison with the M5.4.0 estimate.**

- **Candidate.**
  - Measured: 789,514 CU.
  - Estimate: 695,682 for the library work alone.
  - Difference: 23,642 of checks plus about 70 k for 36 aligned copies, 36 range checks
    and different code generation of the new compilation unit.
- **Reference.**
  - Measured: 987,954 CU.
  - Estimate: 873,012.

**Verify CU by input kind** [M], min / median / max. Rejections are cheaper when the
library rejects early:

| Kind                   | v1                          | v2                          |
| ---------------------- | --------------------------- | --------------------------- |
| valid                  | 987,615 / 987,979 / 988,176 | 789,194 / 789,548 / 789,734 |
| tamper_ctilde          | 987,693 / 988,000 / 988,235 | 789,234 / 789,554 / 789,769 |
| tamper_z               | 987,619 / 987,991 / 988,191 | 789,195 / 789,561 / 789,746 |
| wrong_key              | 987,620 / 987,983 / 988,192 | 789,196 / 789,555 / 789,747 |
| wrong_message          | 987,624 / 987,988 / 988,185 | 789,200 / 789,554 / 789,740 |
| hint_count_over_omega  | 894,548 / 894,968 / 895,235 | 696,342 / 696,734 / 697,001 |
| hint_nonzero_padding   | 894,872 / 895,204 / 895,383 | 696,669 / 696,973 / 697,152 |
| hint_indices_unordered | 332,598 / 332,658 / 332,748 | 312,600 / 312,632 / 312,680 |
| z_out_of_bound         | 70,300 (all)                | 74,151 (all)                |

Every one of the 225 inputs stays within 1,400,000 CU.

**Paired with the original programs.** The originals are measured with the 5,000,000 CU
diagnostic budget because they do not fit 1,400,000.

|                                | v1 vs `verify.so`                 | v2 vs `candidate.so`              |
| ------------------------------ | --------------------------------- | --------------------------------- |
| Original median                | 3,165,968                         | 2,967,509                         |
| Difference, min / median / max | 2,177,939 / 2,178,019 / 2,178,083 | 2,177,922 / 2,177,988 / 2,178,062 |
| Reduction, min / median / max  | 68.7901% / 68.7938% / 68.8020%    | 73.3896% / 73.3937% / 73.4026%    |

**Per vector** [M]:

| Vector   | v1 Verify tx CU | v1 original (diag) | v1 reduction | v2 Verify tx CU | v2 original (diag) | v2 reduction |
| -------- | --------------: | -----------------: | -----------: | --------------: | -----------------: | -----------: |
| m540-v00 |         987,967 |          3,165,938 |     68.7939% |         789,553 |          2,967,505 |     73.3934% |
| m540-v01 |         987,615 |          3,165,634 |     68.8020% |         789,194 |          2,967,182 |     73.4026% |
| m540-v02 |         987,806 |          3,165,809 |     68.7977% |         789,357 |          2,967,339 |     73.3985% |
| m540-v03 |         988,000 |          3,166,019 |     68.7936% |         789,558 |          2,967,564 |     73.3937% |
| m540-v04 |         988,025 |          3,166,044 |     68.7931% |         789,590 |          2,967,594 |     73.3929% |
| m540-v05 |         988,058 |          3,166,141 |     68.7930% |         789,588 |          2,967,650 |     73.3935% |
| m540-v06 |         987,979 |          3,165,918 |     68.7933% |         789,558 |          2,967,490 |     73.3931% |
| m540-v07 |         987,992 |          3,166,011 |     68.7938% |         789,536 |          2,967,534 |     73.3942% |
| m540-v08 |         987,951 |          3,165,986 |     68.7948% |         789,509 |          2,967,509 |     73.3949% |
| m540-v09 |         988,012 |          3,166,031 |     68.7934% |         789,577 |          2,967,568 |     73.3931% |
| m540-v10 |         988,176 |          3,166,227 |     68.7901% |         789,734 |          2,967,765 |     73.3896% |
| m540-v11 |         987,970 |          3,165,941 |     68.7938% |         789,521 |          2,967,461 |     73.3941% |
| m540-v12 |         988,064 |          3,166,051 |     68.7919% |         789,615 |          2,967,575 |     73.3919% |
| m540-v13 |         988,037 |          3,166,056 |     68.7928% |         789,581 |          2,967,573 |     73.3930% |
| m540-v14 |         987,692 |          3,165,679 |     68.8000% |         789,278 |          2,967,247 |     73.4003% |
| m540-v15 |         988,020 |          3,165,959 |     68.7924% |         789,564 |          2,967,486 |     73.3928% |
| m540-v16 |         988,032 |          3,166,019 |     68.7926% |         789,548 |          2,967,527 |     73.3937% |
| m540-v17 |         987,802 |          3,165,853 |     68.7982% |         789,381 |          2,967,407 |     73.3983% |
| m540-v18 |         987,828 |          3,165,831 |     68.7972% |         789,386 |          2,967,372 |     73.3978% |
| m540-v19 |         987,748 |          3,165,815 |     68.7996% |         789,334 |          2,967,373 |     73.3996% |
| m540-v20 |         988,050 |          3,166,101 |     68.7928% |         789,622 |          2,967,650 |     73.3923% |
| m540-v21 |         987,943 |          3,165,914 |     68.7944% |         789,494 |          2,967,449 |     73.3949% |
| m540-v22 |         987,855 |          3,165,842 |     68.7965% |         789,392 |          2,967,362 |     73.3975% |
| m540-v23 |         987,949 |          3,165,968 |     68.7947% |         789,514 |          2,967,514 |     73.3948% |
| m540-v24 |         988,135 |          3,166,106 |     68.7902% |         789,686 |          2,967,647 |     73.3902% |

## 5. Staging, registration and complete workflow

**Staging** [M]: four uploads without a compute-budget instruction, 1,232 / 1,232 / 1,232 / 769 wire bytes (the legacy limit is 1,232). Transaction CU equals instruction CU here.

|                               | Per upload (median)   | Total |
| ----------------------------- | --------------------- | ----: |
| v1, new program               | 528 / 532 / 528 / 530 | 2,118 |
| v2, new program               | 529 / 532 / 529 / 530 | 2,120 |
| `verify.so`, same workflow    | 455 / 458 / 455 / 456 | 1,824 |
| `candidate.so`, same workflow | 462 / 465 / 462 / 463 | 1,852 |

The new program spends 67–73 CU more per upload than the originals. Its upload rules are
identical to `stage.rs`, so the difference lies in the program's own code (instruction
decoding and entrypoint). It was not investigated further.

Revision 1 reported about 225 CU. That figure included the 150-CU budget instruction,
which revision 2 removed from staging.

**Registration** [M]: 3 transactions per key, each signed by the payer (fee payer) and the authority. Every registration and Verify transaction carries `SetComputeUnitLimit(1,400,000)` (150 CU, included in transaction CU).
Measured on 25 keys; values are min / median / max.

| Transaction | Instructions                   | Wire bytes | v1 transaction CU                     | v2 transaction CU                     |
| ----------- | ------------------------------ | ---------: | ------------------------------------- | ------------------------------------- |
| T1          | Init + 3 × Grow + Derive{0, 7} |        472 | 421,758 / 423,258 / 432,258           | 431,997 / 433,497 / 442,497           |
| T2          | Derive{7, 15}                  |        377 | 1,015,623 / 1,015,655 / 1,015,703     | 1,002,579 / 1,002,605 / 1,002,644     |
| T3          | Derive{22, 15} + Finalize      |        384 | 1,038,595 / 1,038,643 / **1,038,691** | 1,025,550 / 1,025,589 / **1,025,628** |
| **Total**   |                                |            | 2,475,976 / 2,477,524 / 2,486,476     | 2,460,126 / 2,461,665 / 2,470,626     |

Instruction-level CU:

| Instruction               | v1                  | v2                  |
| ------------------------- | ------------------- | ------------------- |
| Init                      | 66,647–77,147       | 66,649–77,149       |
| Grow (each)               | 3,384–3,387         | 3,382–3,385         |
| Derive{0, 7} (tr + 6 t̂1′) | 344,806             | 355,049             |
| Derive of 15 Â entries    | 1,015,473–1,015,569 | 1,002,429–1,002,507 |
| Finalize (commitment)     | 22,972              | 22,971              |

**Init varies with the key** (spread 10,500 CU = 7 × 1,500). The canonical-bump search
costs 1,500 CU per attempt, and the number of attempts depends on the seeds. Even the
theoretical worst case of 255 attempts would add about 0.38 M CU to T1, which stays under
1.4 M.

**Complete workflow** [M, medians]:

| Flow                                                                                     |        v1 |        v2 |
| ---------------------------------------------------------------------------------------- | --------: | --------: |
| First verification for a new key: 3 registration + 4 staging + 1 Verify = 8 transactions | 3,467,596 | 3,253,299 |
| Each later verification: 4 staging + 1 Verify = 5 transactions                           |   990,072 |   791,634 |

**This is a multi-transaction workflow.** Only the Verify instruction is a single
transaction. It needs a finalized registration and a fully staged signature, as in M5.x.

## 6. Storage, rent and amortization

- **Account size.** 39,136 bytes, exact, measured on 25 keys.
- **Rent-exempt deposit** (simulator rent sysvar): **273,277,440 lamports** (≈ 0.273 SOL).
  - It is held by the account and **refunded in full to the recipient on Close** (R40).
  - Prefunded extra lamports are refunded too.
- **Non-recoverable base fees.** 5,000 lamports per signature:
  - registration, as measured: 3 transactions × 2 signatures (payer and authority) =
    30,000 lamports.
  - Init requires the payer, the registration authority and the rent recipient to be
    distinct accounts. A combined payer and authority is rejected with
    `AccountAliasing` (R44), and so is a combined authority and recipient (R45). The
    transaction containing Init therefore always carries at least 2 signatures.
  - Grow, Derive and Finalize have no payer account, so the authority may also be the fee
    payer there (R46). The minimum is therefore 2 + 1 + 1 = 4 signatures = 20,000
    lamports;
  - each verification: 5 transactions × 1 signature = 25,000 lamports.
- **Priority fees.** Not included. They are CU limit × price / 10⁶ lamports and depend on
  the market.

**Compute break-even** [D]. N ≥ registration CU ÷ CU saved per verification:

- v1: 2,477,524 ÷ (3,167,792 − 990,072) = 1.14;
- v2: 2,461,665 ÷ (2,969,361 − 791,634) = 1.13.

So precomputation uses less total CU from the **second** verification on. The original
programs need 5,000,000 CU and do not fit a standard transaction, so this is CU accounting
only. **No economic viability is claimed.**

**Amortization** [D from M]. Original columns use the diagnostic budget.

| Verifications | v1 total CU | v1 CU / verification | v1 original total CU | v2 total CU | v2 CU / verification | v2 original total CU | Base fees, lamports | Registration fee share, lamports / verification |
| ------------: | ----------: | -------------------: | -------------------: | ----------: | -------------------: | -------------------: | ------------------: | ----------------------------------------------: |
|             1 |   3,467,596 |            3,467,596 |            3,167,792 |   3,253,299 |            3,253,299 |            2,969,361 |              55,000 |                                          30,000 |
|             5 |   7,427,884 |            1,485,577 |           15,838,960 |   6,419,835 |            1,283,967 |           14,846,805 |             155,000 |                                           6,000 |
|            10 |  12,378,244 |            1,237,824 |           31,677,920 |  10,378,005 |            1,037,800 |           29,693,610 |             280,000 |                                           3,000 |
|            25 |  27,229,324 |            1,089,173 |           79,194,800 |  22,252,515 |              890,101 |           74,234,025 |             655,000 |                                           1,200 |
|           100 | 101,484,724 |            1,014,847 |          316,779,200 |  81,625,065 |              816,251 |          296,936,100 |           2,530,000 |                                             300 |
|         1,000 | 992,549,524 |              992,550 |        3,167,792,000 | 794,095,665 |              794,096 |        2,969,361,000 |          25,030,000 |                                              30 |

Base fees in the table follow the measured flow (30,000 lamports for registration). In every row the 273,277,440-lamport deposit is locked while the account exists and is
recoverable.

## 7. Correctness and adversarial results

**Derived values** [M]:

- For all 25 keys in both configurations, `reference.py` (stdlib-only FIPS 204
  Alg. 30/32/41, SHAKE) reproduces Â exactly, tr exactly and t̂1′ modulo q, and every
  stored coefficient lies in its range.
- Negative control: one changed coefficient is detected.
- This also checks serialization and byte order: `int32` little-endian, compared byte for
  byte through the independent parser.

**Differential** [M] (225 inputs per configuration):

- verdicts equal those of the host `fips204` 0.5.1 and of the original program;
- 25/25 replays rejected;
- 25/25 non-empty-context signatures rejected with error 65 (invalid signature).

**Recurring** [M]:

- 5 keys × 10 signatures, verified in nonce order against one registration each;
- counter advanced to 10 for each key;
- final replay rejected;
- a second registration of the same key reproduces the same derived values.

**Adversarial suite** [M]. 101 cases per configuration, all passed in both, each with the
exact expected error code. Raw entries are in `results/m5.4.1-results.json` (`adversarial`).

| Group   | Cases                                                                        | Covers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R01–R43 | registration and closure                                                     | missing or foreign signatures; non-PDA, non-canonical-bump and foreign-namespace addresses; invalid key accounts; aliasing; double init; every invalid transition; skipped, duplicate, zero, oversized and out-of-range Derive; rollback of a partially valid transaction and resumption; premature, unauthorized and repeated finalization; writes after finalization; deterministic re-derivation; 15-transaction interrupted registration equal to the standard one; prefunding (1 lamport and above rent); namespace front-running; unauthorized closure; wrong recipient; full refund; double close; abandoned registration close; close and recreate with replay |
| V00–V13 | verification against account state                                           | missing account; every non-finalized snapshot; 25 header and data corruptions (each field, key copy, tr, t̂1′, Â, out-of-range coefficient, zeroed commitment, reserved byte); truncated, extended and mid-growth lengths; wrong owners; non-PDA copy; other key's account; key account changed (ρ and t1); other authority's account (accepted by design); stage or key account passed as the precomputation account                                                                                                                                                                                                                                                   |
| D01     | the same corruptions with the integrity re-check disabled (diagnostic build) | value changes turn the verdict to invalid (65); out-of-range coefficients are caught by the range check (84); **a changed recipient or commitment is not detected without the re-check**, which is why only the integrity-enabled build is eligible for acceptance                                                                                                                                                                                                                                                                                                                                                                                                     |
| P01–P04 | protocol                                                                     | replay; expiry; counter mismatch; incomplete staging                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| R44–R46 | role separation (revision 2)                                                 | Init rejects payer = authority and authority = recipient (88); Derive and Finalize succeed with the authority as sole signer and fee payer, producing the same derived values                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |

**Host model** [M]: 10 tests of `lifecycle.rs`, run exhaustively over states, lengths,
cursors and arguments, including overflow and tiling.

## 8. Known limitations

1. **Simulator only.** Real-cluster fees, rent parameters, loaded-account-data costs and
   CU accounting may differ. sBPF v2 availability on real clusters is not claimed.
2. **Key provenance.**
   - Key accounts are harness fixtures, as in `stage.rs`.
   - There is no on-chain key registration or key-ownership model.
   - The registration authority is a Solana signer: it is **not** proof of ML-DSA
     private-key ownership.
3. **Availability.**
   - An authority can close its own account at any time; verification then needs another
     finalized account for the key.
   - Any authority's finalized account is accepted, by design.
4. **Program upgrade trust.** Every guarantee assumes the tested program code. An upgrade
   authority could change all rules; deployment would need an immutable program or a
   trusted upgrade authority.
5. **Internal API.** mldsa-native internal functions (`sq_poly_uniform`,
   `mld_polymat_expand_entry`, …) are used. This is pinned to v2.1.0 only, and the
   original verifiers remain the differential reference.
6. **Not reached.** The stretch target (≈ 695,682 CU) was not reached.
7. **Staging cost.** 67–73 CU more per upload than the original programs; unexplained in detail.
8. **Validation gaps.**
   - Standard WASM build BLOCKED; post-merge CI NOT VERIFIED; Rattle NOT RUN.
   - The SBF experiments are not part of CI, so this evidence is local.
9. **Data and cost.**
   - Each finalized account holds 39,136 bytes per key and authority.
   - Registration needs 3 transactions and about 2.47 M CU before the first
     precomputed verification.

## 9. Validation matrix

Logs are in `logs/` of the delivery archive; DELIVERY.md lists their SHA-256.

| Check                                     | Command                                                                                                                                                                                   | Result                                      | Evidence                                                                                                                                           |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rust formatting, workspace                | `cargo fmt --all -- --check`                                                                                                                                                              | PASS                                        | exit 0                                                                                                                                             |
| Rust formatting, new files                | `rustfmt --check` on `lifecycle.rs`, `model.rs`, `vectors/main.rs`, and `program.rs` with stand-ins for its pre-existing `#[path]` modules                                                | PASS                                        | exit 0 (`precompute-rustfmt.log`)                                                                                                                  |
| Cargo check                               | `cargo check --workspace --all-targets --locked`                                                                                                                                          | PASS                                        | exit 0                                                                                                                                             |
| Cargo Clippy, workspace                   | `cargo clippy --workspace --all-targets --locked -- -D warnings`                                                                                                                          | PASS                                        | exit 0                                                                                                                                             |
| Cargo Clippy, new crates                  | `cargo clippy --locked -- -D warnings` in `model/` and `vectors/`                                                                                                                         | PASS                                        | exit 0                                                                                                                                             |
| Clippy, `program.rs`                      | `clippy-driver -D warnings` for the host target against Pinocchio 0.8.4, in the acceptance, `integrity_off` and `checks_only` configurations (static analysis; the SBF build is separate) | PASS                                        | exit 0 ×3                                                                                                                                          |
| Rust tests                                | CI split: `test-fast` and `test-crypto` (`--release`); `model/` tests                                                                                                                     | PASS                                        | 85 + 37 passed, 0 failed; model 10 passed                                                                                                          |
| Cargo documentation                       | `cargo doc --workspace --no-deps --locked`                                                                                                                                                | PASS                                        | exit 0                                                                                                                                             |
| Unsafe policy                             | `scripts/check-unsafe.sh`                                                                                                                                                                 | PASS                                        | exit 0. New `unsafe` exists only in `experiments/sbf/precompute/program.rs`, module `ffi` (3 blocks), outside the workspace and `packages/`.       |
| Lint parity                               | `scripts/check-lint-parity.sh`                                                                                                                                                            | PASS                                        | exit 0                                                                                                                                             |
| SDK formatting                            | `npm run format:check` (Prettier, includes the new Markdown and JSON files)                                                                                                               | PASS                                        | exit 0                                                                                                                                             |
| SDK lint                                  | `npm run lint`                                                                                                                                                                            | PASS                                        | exit 0 (the new directory has no JavaScript)                                                                                                       |
| SDK typecheck                             | `npm run typecheck`                                                                                                                                                                       | PASS                                        | exit 0                                                                                                                                             |
| SDK tests                                 | `npm run test`                                                                                                                                                                            | PASS, **with the non-standard WASM module** | 26 files, 767 passed, 2 skipped. The module is `d3791f82…`, built with rustc 1.97.0 and `-Z build-std` because the standard target is unavailable. |
| Native addon build                        | `npm run build:node`                                                                                                                                                                      | PASS                                        | exit 0                                                                                                                                             |
| Standard WASM build                       | `rustup target add wasm32-unknown-unknown`; `npm run build:wasm`                                                                                                                          | **BLOCKED**                                 | static.rust-lang.org refused (HTTP 403); then E0463, "the `wasm32-unknown-unknown` target may not be installed"                                    |
| SBF build                                 | `experiments/sbf/precompute/build.sh`; `experiments/sbf/build.sh --verify`                                                                                                                | PASS                                        | 6 + 2 binaries, digests in §2, no stack diagnostics; rebuild identical                                                                             |
| LiteSVM verification                      | `run_precompute.py` (unmodified `LiteSVM()`; 1.4 M limit on registration and Verify; none on staging)                                                                                     | PASS                                        | 75/75 valid accepted per configuration, maximum 988,280 / 789,838                                                                                  |
| Transaction size                          | harness assertion on every transaction sent (precomputation program and original programs)                                                                                                | PASS                                        | maximum 1,232 bytes (staging); Verify 343; registration ≤ 472                                                                                      |
| Differential verification                 | host fips204, `verify.so` / `candidate.so`, precomputed program                                                                                                                           | PASS                                        | 225/225 equal per configuration; 25/25 context vectors rejected                                                                                    |
| Adversarial state-machine tests           | suite E (R, V, D, P cases)                                                                                                                                                                | PASS                                        | 101/101 per configuration                                                                                                                          |
| Independent value check                   | `reference.py` (FIPS 204 in Python stdlib)                                                                                                                                                | PASS                                        | 25/25 keys per configuration; negative control detected                                                                                            |
| Deterministic repetitions                 | two full runs on independently generated inputs                                                                                                                                           | PASS                                        | results identical apart from input file names                                                                                                      |
| SDK/WASM interoperability                 | `experiments/sbf/profile/profile.mjs` on the corpus                                                                                                                                       | PASS, non-standard WASM module              | 25/25 accepted, 3 rejections each                                                                                                                  |
| Post-merge CI of `7ff3d9f`                | GitHub API                                                                                                                                                                                | NOT VERIFIED                                | HTTP 403 from this session                                                                                                                         |
| Rattle                                    | —                                                                                                                                                                                         | NOT RUN                                     | separate milestone                                                                                                                                 |
| Real-cluster or test-validator deployment | —                                                                                                                                                                                         | NOT RUN                                     | not authorized                                                                                                                                     |

## 10. Recommendations for M5.4.2

1. **Measure on a real test validator.** Run `solana-test-validator` or an equivalent
   local cluster, with explicit approval and no real funds, to confirm CU, account growth
   and rent outside LiteSVM.
2. **Close the gap to the analytical estimate.** Profile `sqk_verify` with the M5.4.0
   method: aligned copies, range checks, row arithmetic. The aim is to approach the
   695,682 CU estimate without removing any check.
3. **Integrity re-check tradeoff.** Consider a cheaper integrity design, e.g. committing
   only the header and relying on finalized immutability. That needs explicit security
   review, because D01 shows what is lost without the re-check.
4. **Key-ownership model.** Specify how a key account is bound to its owner, e.g. a
   registration signed by the ML-DSA key itself, verified through this precomputation
   flow. This would let the precomputation authority be tied to key ownership rather than
   to an arbitrary Solana signer.
5. **Rattle.** Execute the STATE-MACHINE.md invariants with the pinned upstream (separate
   authorization).
6. **Staging overhead.** Investigate the 67–73 CU per upload difference.
7. **Standard WASM.** Retry the build once `static.rust-lang.org` is reachable.
