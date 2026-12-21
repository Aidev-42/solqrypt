# M5.4.0 — Compute profiling and bottleneck analysis of ML-DSA-65 verification on SBF

Status: experimental measurement and analysis. No production code, build, dependency,
toolchain, benchmark method or CI configuration was changed. Nothing was deployed. This
document claims neither FIPS certification, formal verification nor production readiness.
Rattle execution is NOT RUN.

Baseline: `e5aaa816ff8b6c7b6b2b809b9f7e404b3d3c5a4f` (`main`); local branch
`milestone-5.4-compute-optimization`. All CU figures come from LiteSVM 0.15.2 through
solders 0.29.0. They are simulator measurements, not cluster measurements.

Notation used throughout:

- **[M]** measured directly;
- **[D]** derived by arithmetic from measured values (the derivation is shown);
- **[E]** estimate, or an analysis without a measurement behind it.

Every [D] or [E] figure is labelled. None of them replaces a measurement.

## 1. Summary

- **[M]** On a fixed deterministic corpus of 25 vectors, the verification instruction
  costs a median of 3,165,968 CU in the reference program (`verify.so`) and 2,967,509 CU
  in the candidate (`candidate.so`). The per-pair reduction is 198,462 CU (6.2688%),
  ranging from 6.2676% to 6.2695%. Both programs exhaust the ordinary 1,400,000 CU budget
  on every valid input.
- **[M]** **ExpandA dominates.** Generating the 6×5 matrix Â from ρ costs 1,933,664 CU,
  or 65.18% of the candidate's library verification (2,966,692 CU, no-op subtracted).
  In the reference it costs 1,966,666 CU (62.13%).
- **[M]** **SHAKE-based hashing dominates as a family.** The candidate segments that are
  SHAKE-based (ExpandA, `tr = H(pk)`, `μ`, the final `H(μ‖w1)`, and the challenge)
  total 2,235,540 CU, or 75.4%.
- **[M]** **The NTT family is second.** NTT and inverse NTT together are 409,826 CU (13.8%).
- **[M]** A Keccak-f[1600] permutation costs 10,565 CU per call (candidate kernel).
- **[D]** About 175 permutations happen per verification, about 1.85 M CU in total
  (§6). Keccak-f[1600] is therefore the single most important primitive.
- **[D]** **Per-key precomputation reaches below 1.4 M.** If Â, NTT(t1·2^d) and tr were
  precomputed per key, verification would drop to about 0.70 M CU. This is the
  measured library total minus the measured segments it removes. It is not a
  measurement. Precomputation is the only lever found that could bring a
  single-transaction verification under 1,400,000 CU. It is feasible only if the
  precomputed values are derived on-chain by the program itself (§7).
- **[D]** **Local primitive speedups alone do not reach 1.4 M.** Even a 2× faster
  Keccak-f would leave about 2.04 M CU.
- **The 1,400,000 CU target has not been achieved.** No architecture in this report has
  been measured below it.

## 2. Environment, build identity and deviations

| Item                                                                           | Value                                                                                                                                                                         |
| ------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Platform tools                                                                 | v1.59, archive SHA-256 `638ec41a63206a612885bfa8622c75f175f02a39d18f37e765b77b19f3bd7e0a`                                                                                     |
| SBF rustc                                                                      | `1.95.0-dev (96d65bc22 2026-12-03)`, commit `96d65bc2274905d78759be45f7be7389411dfbae`                                                                                        |
| SBF clang                                                                      | `22.1.2-rust-dev` (anza-xyz/llvm-project `f8f60e993e4e92537132aca3af5af9cc761c78d9`)                                                                                          |
| Host rustc (pinned 1.97.0, via `RUSTUP_TOOLCHAIN=stable` after identity check) | `rustc 1.97.0 (2d8144b78 2026-07-07)`, commit `2d8144b7880597b6e6d3dfd63a9a9efae3f533d3`, LLVM 22.1.6; cargo `1.97.0 (c980f4866 2026-06-30)`                                  |
| Python / solders / litesvm                                                     | 3.13.18 / 0.29.0 / litesvm 0.15.2 (solana-syscalls 4.1.1, agave-feature-set 4.1.1)                                                                                            |
| Node                                                                           | v22.23.5                                                                                                                                                                      |
| pinocchio 0.8.4 crate                                                          | `7c33b58567c11b07749cefbb8320ac023f3387c57807aeb8e3b1262501b6e9f0` (pinned digest, verified)                                                                                  |
| mldsa-native v2.1.0 archive                                                    | `6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f` (pinned digest, verified)                                                                                  |
| Compiler flags                                                                 | unchanged from `experiments/sbf/build.sh`: clang `-O3 -ffreestanding -fvisibility=hidden -ffunction-sections`; rustc edition 2021, `-C opt-level=3 -C panic=abort -C lto=fat` |

Binaries measured:

| Binary                        | sBPF | Configuration                    |  Bytes | SHA-256                                                            |
| ----------------------------- | ---- | -------------------------------- | -----: | ------------------------------------------------------------------ |
| `stage.so`                    | v1   | staging only                     | 14,256 | `061327282086bdcd63b1b646648b3f381e4f015994ab7ed42756687eb7f11d59` |
| `verify.so` (reference, M5.2) | v1   | `MLD_CONFIG_REDUCE_RAM`          | 38,032 | `0af52cd59a89780b158948d42401679133ea1015df719696622f53b191423b55` |
| `candidate.so` (M5.3)         | v2   | `MLD_CONFIG_SERIAL_FIPS202_ONLY` | 42,440 | `097487610e4cb645cd318b86cf639ecd7434814fac9c85358088762b165a8fd8` |
| `profile-reference.so`        | v1   | as `verify.so`                   | 51,288 | `fe5183df8c2ab94068b4ee0686d06087bd7bf7c19fdbaf447090044b540df0c7` |
| `profile-candidate.so`        | v2   | as `candidate.so`                | 51,128 | `9d2f36376acbdc6b83e48b877a9e51be8889a71ffc57afd6d53909c050f0df7c` |

Deviations and blockers. Each one is disclosed; none of them changes a measured
program.

1. **`wasm32-unknown-unknown` target.** `rustup target add` was refused by the network
   proxy with HTTP 403 → **BLOCKED**.
   - The SDK WASM module was built with the same rustc 1.97.0 (commit `2d8144b7`) using
     `-Z build-std=std,panic_abort` under `RUSTC_BOOTSTRAP=1`. This is a non-standard
     build.
   - Glue `072f1341…` equals the accepted one. The `.wasm` (`d3791f82…`) is non-standard.
   - It was used only off-chain: to generate keys and signatures in `compare.mjs`, and
     for the interoperability check in `profile.mjs`.
2. **mldsa-native tarball.** codeload.github.com returned 403. An identical archive was
   reproduced from the v2.1.0 tag with
   `git archive --format=tar.gz` (`tar.tar.gz.command="gzip -cn"`). It matches the pinned
   digest exactly, and `build.sh` verified that digest again.
3. **Profiling VM feature.** The profiling VM activates the single feature
   `remaining_compute_units_syscall_enabled` (§5.1). The original programs always ran in
   an unmodified `LiteSVM()`.

## 3. Baseline reproduction (historical method, unchanged)

`experiments/sbf/build.sh` and `demo.mjs`, unchanged **[M]**:

- staging costs 435 / 436 / 436 / 433 CU (total 1,740) at wire sizes
  1232 / 1232 / 1232 / 769 bytes, with 8 rejections;
- `--vm-verify` exhausts the ordinary budget at 1,400,000 CU;
- diagnostic runs: verified 3,165,773 CU, invalid 3,165,818 CU.

All of these match the historical values.

`compare.mjs` (5 random pairs, unchanged) was run three times **[M]**:

| Run | Reference samples                           | Candidate samples                           | Median ref / cand     | Reduction |
| --- | ------------------------------------------- | ------------------------------------------- | --------------------- | --------- |
| 1   | 3165967, 3166105, 3166096, 3165679, 3165930 | 2967464, 2967643, 2967610, 2967178, 2967476 | 3,165,967 / 2,967,476 | 6.27%     |
| 2   | 3165770, 3165875, 3165968, 3165866, 3166075 | 2967300, 2967424, 2967508, 2967401, 2967611 | 3,165,875 / 2,967,424 | 6.27%     |
| 3   | 3166247, 3165971, 3165969, 3166062, 3165794 | 2967743, 2967511, 2967469, 2967564, 2967353 | 3,165,971 / 2,967,511 | 6.27%     |

The historical figures were 3,166,115 / 2,967,636. The spread between runs comes from
the random keys and signatures. That is why the method cannot reproduce exact figures,
and why a deterministic corpus was added.

## 4. Deterministic corpus and determinism evidence

- **Generator.** `vectors/` (`fips204 =0.5.1`, `sha3 =0.10.9`, the version already in
  the workspace lock) computes ξᵢ = SHAKE256(`SolQrypt/M5.4.0/vector/keygen-xi/v1` ‖
  u32le(i)) and rndᵢ = SHAKE256(`SolQrypt/M5.4.0/vector/sign-rnd/v1` ‖ u32le(i)).
  - It uses `keygen_from_seed` and `try_sign_with_seed`, with an empty context.
  - Each message is the 162-byte `stage.rs` intent with nonce = i and expiry = 100 + i.
  - Each vector is verified on the host before it is written. Secret keys are never
    written.
- **[M]** Two independent generations are byte-identical: SHA-256
  `38888fa3af4349a1c758db65af503309c1f3fa3f5f573889b454a0031ad83fb8`.
- **[M]** All 25 keys, messages and signatures are distinct. The `profile.mjs` SHA-256
  sets have 25 entries each.
- **[M]** The full measurement was run twice, once per corpus copy. The two result files
  are identical except for the corpus file name.
  - Run 1: `results/m5.4.0-results.json`.
  - Run 2: SHA-256 differs only because the corpus file name is embedded.
  - So, for fixed binaries and inputs, CU is deterministic in this simulator.
- **[M]** **Inputs.** There are 225 inputs: 25 valid, plus 25 of each of `tamper_ctilde`,
  `tamper_z`, `z_out_of_bound`, `hint_count_over_omega`, `hint_indices_unordered`,
  `hint_nonzero_padding`, `wrong_key` and `wrong_message`.
- **[M]** **Agreement.** The host verdict, both original programs, the library call and
  the segmented copy agree on all 225 inputs.
- **[M]** **SDK/WASM interoperability.** The SDK backend accepts every corpus vector.
  It rejects a flipped signature byte, a flipped message byte, and the next vector's key.
  Each message equals the SDK `intent()` encoding (`results/m5.4.0-interop.json`).

### 4.1 Original programs on the corpus [M]

Staged workflow identical to `run.py`. Verification instruction CU:

| Input kind             | `verify.so` min / median / max    | `candidate.so` min / median / max |
| ---------------------- | --------------------------------- | --------------------------------- |
| valid                  | 3,165,634 / 3,165,968 / 3,166,227 | 2,967,182 / 2,967,509 / 2,967,765 |
| tamper_ctilde          | 3,165,704 / 3,165,974 / 3,166,278 | 2,967,229 / 2,967,500 / 2,967,785 |
| tamper_z               | 3,165,630 / 3,165,974 / 3,166,234 | 2,967,188 / 2,967,510 / 2,967,760 |
| wrong_key              | 3,165,615 / 3,165,994 / 3,166,155 | 2,967,174 / 2,967,531 / 2,967,694 |
| wrong_message          | 3,165,635 / 3,165,969 / 3,166,228 | 2,967,183 / 2,967,510 / 2,967,766 |
| hint_count_over_omega  | 3,072,530 / 3,072,936 / 3,073,201 | 2,874,321 / 2,874,681 / 2,874,958 |
| hint_nonzero_padding   | 3,072,878 / 3,073,173 / 3,073,405 | 2,874,653 / 2,874,948 / 2,875,165 |
| hint_indices_unordered | 826,293 / 826,368 / 826,443       | 2,418,171 / 2,418,252 / 2,418,344 |
| z_out_of_bound         | 47,205 (all)                      | 51,165 (all)                      |

Valid inputs, statistics (n = 25) **[M]**:

| Measure                                                | `verify.so`                     | `candidate.so`           |
| ------------------------------------------------------ | ------------------------------- | ------------------------ |
| Verification CU, mean ± stdev                          | 3,165,955.72 ± 138.52           | 2,967,493.72 ± 132.64    |
| Staging CU (4 uploads, same program)                   | 1,824 every time (455–458 each) | 1,852 every time         |
| Aggregate workflow CU (staging + verification), median | 3,167,792                       | 2,969,361                |
| Ordinary 1.4 M attempt                                 | budget exhausted (25/25)        | budget exhausted (25/25) |
| Replay after success                                   | rejected (25/25)                | rejected (25/25)         |

- Staging through the staging-only program `stage.so` costs 1,740 CU in every case
  (435 / 436 / 436 / 433), which matches the historical figure.
- Per-pair difference over the 25 valid pairs **[M]**: min 198,428, median 198,462,
  max 198,492 CU (stdev 17.9). As a reduction: 6.2676% to 6.2695%, median 6.2688%.
- The order of the checks shows in the cost. For example, the reference decodes hints
  inside row 0, so it rejects unordered hint indices after 826 k CU; the candidate first
  expands all of Â, so it rejects them after 2.42 M. This is a cost property only: the
  verdicts are identical.

## 5. CU breakdown

### 5.1 Instrumentation method

**What is measured.** `profile.c` includes the same mldsa-native build as `low.c`.

- `sqp_library_verify` calls `sq_verify` exactly as `low.c` does.
- `sqp_segmented_verify` is a copy of `sq_verify` / `verify_internal` (v2.1.0,
  `mldsa/src/sign.c`). It calls the same library functions in the same order, and puts a
  mark between segments.

**Marks.** Each mark reads the `sol_remaining_compute_units` syscall. In litesvm 0.15.2
this syscall is registered only when `remaining_compute_units_syscall_enabled`
(`5TuppMutoyzhUSfuYdhgzD47F92GL1g89KpCZQKqedxP`) is active, and that feature is not in
litesvm's mainnet feature list.

- Without it, a program that calls the syscall fails with "unsupported BPF instruction".
- The profiling VM is `LiteSVM()` plus `with_feature_set(mainnet + that feature)`, then
  `with_builtins()` to rebuild the runtime environment, then the budget override.
- **[M]** Control: on all 25 valid inputs, the library call costs exactly the same CU in
  the profiling VM and in the unmodified VM, for both binaries.

**Calibration [M].** Marks with no work between them, for 0, 1, 2, 8, 32 and 128 marks.

| Binary    | Units recorded per mark (slope 1→128) | Transaction CU per mark |
| --------- | ------------------------------------- | ----------------------- |
| reference | 118.000                               | 118.008                 |
| candidate | 115.000                               | 115.008                 |

**Corrected values.** Each recorded delta includes one mark. "Corrected" means raw minus
(marks × units per mark). The first mark records about 10 CU less than the slope, which
is why `prefix` shows −13 / −10 corrected.

### 5.2 Segment table (valid inputs, median of 25) [M]

The share is the corrected value divided by the median library CU, measured without
instrumentation: 3,165,160 reference and 2,966,692 candidate (no-op subtracted).

| Segment                                 | Ref marks |   Ref raw | Ref corrected | Ref % | Cand marks |  Cand raw | Cand corrected | Cand % |
| --------------------------------------- | --------: | --------: | ------------: | ----: | ---------: | --------: | -------------: | -----: |
| `prefix` (domain separation)            |         1 |       105 |           −13 |  0.00 |          1 |       105 |            −10 |   0.00 |
| `sig_decode` (c̃, unpack z)              |         1 |    20,642 |        20,524 |  0.65 |          1 |    19,362 |         19,247 |   0.65 |
| `z_norm` (‖z‖∞ check)                   |         1 |    25,743 |        25,625 |  0.81 |          1 |    30,863 |         30,748 |   1.04 |
| `tr_hash_pk` (tr = H(pk), 1952 B)       |         1 |   180,076 |       179,958 |  5.69 |          1 |   180,627 |        180,512 |   6.08 |
| `mu_hash` (μ)                           |         1 |    24,203 |        24,085 |  0.76 |          1 |    24,274 |         24,159 |   0.81 |
| `ntt_z` (5 NTT)                         |         1 |   100,942 |       100,824 |  3.19 |          1 |   110,333 |        110,218 |   3.71 |
| `expand_setup` (eager: full ExpandA)    |         1 |       133 |            15 |  0.00 |          1 | 1,933,779 |      1,933,664 |  65.18 |
| `challenge` (SampleInBall)              |         1 |    14,527 |        14,409 |  0.46 |          1 |    14,429 |         14,314 |   0.48 |
| `ntt_c`                                 |         1 |    20,277 |        20,159 |  0.64 |          1 |    22,157 |         22,042 |   0.74 |
| `expand_a` (lazy: 30 × `poly_uniform`)  |        30 | 1,970,206 |     1,966,666 | 62.13 |          — |         — |              — |      — |
| `row_az` (Â·ẑ accumulate)               |        36 |   260,682 |       256,434 |  8.10 |          6 |    88,285 |         87,595 |   2.95 |
| `t1_unpack` (+ shift by d)              |         6 |    25,272 |        24,564 |  0.78 |          6 |    25,272 |         24,582 |   0.83 |
| `ntt_t1`                                |         6 |   121,668 |       120,960 |  3.82 |          6 |   132,942 |        132,252 |   4.46 |
| `mul_c_t1`                              |         6 |    34,476 |        33,768 |  1.07 |          6 |    36,012 |         35,322 |   1.19 |
| `sub_reduce`                            |         6 |    39,096 |        38,388 |  1.21 |          6 |    37,566 |         36,876 |   1.24 |
| `invntt`                                |         6 |   193,794 |       193,086 |  6.10 |          6 |   146,004 |        145,314 |   4.90 |
| `caddq`                                 |         6 |    25,278 |        24,570 |  0.78 |          6 |    31,404 |         30,714 |   1.03 |
| `hint_decode` (with canonical checks)   |         6 |     1,672 |           964 |  0.03 |          6 |     1,707 |          1,017 |   0.03 |
| `use_hint`                              |         6 |    50,307 |        49,599 |  1.57 |          6 |    47,235 |         46,545 |   1.57 |
| `w1_pack`                               |         6 |     8,370 |         7,662 |  0.24 |          6 |     8,376 |          7,686 |   0.26 |
| `final_hash` (H(μ‖w1) → 48 B)           |         1 |    82,716 |        82,598 |  2.61 |          1 |    83,006 |         82,891 |   2.79 |
| `compare` (constant-time memcmp)        |         1 |       748 |           630 |  0.02 |          1 |       751 |            636 |   0.02 |
| `cleanup_zeroize`                       |         1 |       334 |           216 |  0.01 |          1 |       445 |            330 |   0.01 |
| `row_seed` (lazy seed copy and zeroize) |        12 |     1,665 |           249 |  0.01 |          — |         — |              — |      — |

Only four segments vary across valid inputs, all because they depend on the data:

| Segment                      | Reference spread    | Candidate spread    |
| ---------------------------- | ------------------- | ------------------- |
| `challenge`                  | 14,349–14,499       | 14,282–14,362       |
| `hint_decode`                | 870–1,030           | 955–1,061           |
| `use_hint`                   | 49,420–49,722       | 46,366–46,668       |
| ExpandA (rejection sampling) | 1,966,586–1,966,730 | 1,933,599–1,933,716 |

Full statistics are in `results/m5.4.0-summary.json`.

### 5.3 Kernels (kept separate from the segments) [M]

Method:

- Each kernel calls one library function n = 0, 4 or 16 times.
- The per-call figure is (CU₁₆ − CU₄)/12, net of the `baseline` kernel (median over the
  first 5 vectors). The baseline costs 52 (reference) or 50 (candidate) CU per iteration.
- Kernel calls may be inlined differently from the segmented path, which is why the
  figures are not merged with the segments.

| Kernel                                           | Reference CU/call | Candidate CU/call |
| ------------------------------------------------ | ----------------: | ----------------: |
| `keccak_f1600` (one permutation)                 |            10,529 |            10,565 |
| `poly_uniform` (one Â entry)                     |            65,556 |            64,435 |
| `shake256_pk` (tr)                               |           179,930 |           180,480 |
| `final_hash`                                     |            82,620 |            82,909 |
| `challenge`                                      |            14,398 |            14,307 |
| `ntt`                                            |            20,166 |            22,045 |
| `invntt`                                         |            32,699 |            24,222 |
| `use_hint`                                       |            11,200 |            10,564 |
| `poly_chknorm` (1 poly, after unpack)            |             8,460 |             8,972 |
| `pointwise`                                      |             5,634 |             5,890 |
| `reduce`                                         |             3,587 |             3,075 |
| `polyz_unpack`                                   |             3,085 |             2,825 |
| `t1_unpack`                                      |             2,061 |             2,058 |
| `w1_pack`                                        |             1,421 |             1,421 |
| `hint_unpack`                                    |               121 |               125 |
| `zeroize_a` (whole `mld_polymat`, `sol_memset_`) |                23 |               135 |

**Cross-checks [M] / [D].** Kernels and segments agree where the same code runs:

| Function                 |    Segment (per call) |  Kernel |
| ------------------------ | --------------------: | ------: |
| reference `poly_uniform` | 1,966,666/30 = 65,556 |  65,556 |
| candidate `poly_uniform` | 1,933,664/30 = 64,455 |  64,435 |
| `tr`                     |               180,512 | 180,480 |

The reference `invntt` costs 32,699 CU, against 24,222 in the candidate (v2): −26%.

## 6. Instrumentation integrity, equivalence and overhead

**Equivalence [M].**

- On all 225 inputs (positive, negative and malformed), the segmented copy returns the
  same result as the library call, and both match the host `fips204` verdict.
- The original `verify.so` and `candidate.so` give the same verdicts in the staged
  workflow.
- The malformed inputs exercise the canonical-encoding checks: z out of bound, more than
  ω hints, unordered hint indices, and nonzero hint padding.

**Overhead and reconciliation [M].**

| Binary    | Marks |           Segmented − library |           Segment sum corrected − library (residual) |
| --------- | ----: | ----------------------------: | ---------------------------------------------------: |
| reference |   145 | 37,862–37,916 (median 37,884) | median **+20,764 CU (+0.656%)**, range 20,742–20,796 |
| candidate |    73 |    8,307–8,432 (median 8,356) |      median **−52 CU (−0.0018%)**, range −101 to +24 |

- **Candidate.** The segment sum matches the uninstrumented library to within 101 CU.
- **Reference.** A residual of about 20.8 k CU remains unexplained and is reported as is.
  It is not distributed over the segments.
  - **[E]** A plausible cause is code generation in the instrumented sBPF v1 copy: 145
    syscall marks inside the lazy row loop increase register spilling under v1's fixed
    4 KiB frames, so each mark costs about 143 CU more than in the calibration loop.
    This has not been proven.
  - The reference breakdown should therefore be read with ±20.8 k CU uncertainty. The
    candidate breakdown is the primary one.

**Dead-code elimination.**

- Kernels: the input is restored on each iteration; results fold into a 64-bit
  checksum that the program returns; counts are runtime values from the instruction
  data.
- **[M]** SBF disassembly shows that `sqp_kernel` keeps calls to `sq_keccakf1600_permute`,
  `sq_poly_uniform`, `sq_shake256`, `sq_poly_challenge`, `sq_poly_ntt`, `mld_H` and
  (candidate) `sq_poly_invntt_tomont`; the other kernels are inlined.
- **[M]** Every kernel has a positive per-call cost that is stable across vectors.
- The segmented path cannot be eliminated because its result is the verdict.

**Profiling faults found and fixed during this milestone (for the record).**

1. "unsupported BPF instruction" at the first mark. Cause: the `sol_remaining_compute_units`
   syscall was not registered in the VM (§5.1). An earlier hypothesis blamed stack-frame
   size; the disassembly and the feature probe ruled that out.
2. Access violation at address 0 in sBPF v2 kernels. Cause: a sixth C argument, passed
   on the caller stack, was read back as null with a 35 KB frame. Fix: the kernel entry
   now takes five arguments.

## 7. Ranked bottlenecks (candidate, corrected, % of 2,966,692 CU) [M]

| Rank | Bottleneck                              |                                        CU |           % | What it is             |
| ---: | --------------------------------------- | ----------------------------------------: | ----------: | ---------------------- |
|    1 | ExpandA (30 × `poly_uniform`, SHAKE128) |                                 1,933,664 |       65.18 | depends only on ρ ⊂ pk |
|    2 | tr = SHAKE256(pk), 1,952 B              |                                   180,512 |        6.08 | depends only on pk     |
|    3 | inverse NTT × 6                         |                                   145,314 |        4.90 | per signature          |
|    4 | NTT(t1·2^d) × 6                         |                                   132,252 |        4.46 | depends only on pk     |
|    5 | NTT(z) × 5                              |                                   110,218 |        3.72 | per signature          |
|    6 | Â·ẑ accumulate (pointwise + add)        |                                    87,595 |        2.95 | per signature          |
|    7 | final H(μ‖w1)                           |                                    82,891 |        2.79 | per signature          |
|    8 | use_hint × 6                            |                                    46,545 |        1.57 | per signature          |
|    9 | sub + reduce × 6                        |                                    36,876 |        1.24 | per signature          |
|   10 | c·t1 pointwise × 6                      |                                    35,322 |        1.19 | per signature          |
|   11 | caddq × 6 / ‖z‖ check                   |                           30,714 / 30,748 | 1.03 / 1.04 | per signature          |
|   12 | t1 unpack + shift × 6                   |                                    24,582 |        0.83 | depends only on pk     |
|   13 | μ, NTT(c), unpack z, challenge, w1 pack | 24,159 / 22,042 / 19,247 / 14,314 / 7,686 |  ≤0.81 each | per signature          |

Grouping:

- **[M]** Key-only work (ranks 1, 2, 4 and 12) totals **2,271,010 CU (76.6%)**.
- **[D]** The per-signature work is the remainder, 695,682 CU.

**Keccak share [D].** 1,952 B / 136 B rate gives 15 absorb permutations for tr; one
`poly_uniform` squeezes 5 SHAKE128 blocks; μ, final hash and challenge add about 10.
About 175 permutations × 10,565 CU ≈ 1.85 M CU, or 62% of verification, for the
permutation alone.

**`sol_keccak256` [E].** This syscall computes Keccak-256 (fixed output, legacy Keccak
padding). It is not a SHAKE128/256 extendable-output function and exposes no
permutation, so it cannot replace FIPS 202 SHAKE without changing FIPS 204 semantics.
It was not considered further.

## 8. Precomputation feasibility (analysis only; nothing implemented)

**Candidates:**

- Â = ExpandA(ρ), in the NTT domain;
- t̂1′ = NTT(t1·2^d), one per row;
- tr = H(pk).

All three are deterministic functions of the public key alone.

### 8.1 Costs

**Verification savings [D].** Precomputation removes 2,271,010 CU (§7), leaving about
**695,682 CU**. The remainder must still pay for:

- reading 36.9 KB of account data;
- binding the key (§8.2): a `sol_sha256` over 1,952 B, an order of 1 k CU **[E]**;
- an optional defensive range check of 36 × 256 coefficients, an order of tens of k CU
  **[E]**.

This figure has not been measured. M5.4.1 must measure it before any claim against
1,400,000 CU.

**Storage and rent [M for rent, from the simulator].**

- Â is 30 × 256 × 4 B = 30,720 B.
- t̂1′ is 6 × 1,024 B = 6,144 B.
- tr is 64 B.
- With a 160 B header, the account is about 37,088 B.

| Data                 | Rent-exempt balance (LiteSVM default rent sysvar) |
| -------------------- | ------------------------------------------------- |
| 37,088 B (all three) | 259,023,360 lamports (≈0.259 SOL)                 |
| Â only (30,720 B)    | 214,702,080 lamports                              |

The deposit is refundable when the account is closed. Rent parameters on a real
cluster may differ: there are pending rent features, for example SIMD-0437.

**Initialization constraints [E].** An account larger than 10,240 B cannot be grown in
one inner-instruction realloc. It must be created with its full size, for example by a
top-level `create_account`, or grown over several instructions. Transaction size (1,232
B) is irrelevant if the values are computed on-chain, as required below, and not uploaded.

**Registration CU [D].** Computing the values on-chain costs about 2,271,010 CU plus
writes and bookkeeping. With 1,400,000 CU per transaction this needs at least 2, and
realistically 3–4, transactions. For example, ≤ 15 `poly_uniform` per transaction gives
about 0.97 M CU, with tr and the six t̂1′ in another.

**Break-even [D].** In CU terms, registration costs about one verification and each later
verification saves about 2.27 M CU. So precomputation pays off in CU from the first
verification after registration. In lamports, the dominant cost is the rent deposit:

- per verification saved: (≥ 2 fewer transaction signatures, at a 5,000-lamport base
  fee each) + (priority fee × about 2.27 M CU);
- break-even in lamports therefore depends on the priority-fee price, and holds only if
  the deposit is treated as locked capital rather than spent.

### 8.2 Security requirements (normative for any M5.4.1 design)

1. **Derivation must be proven on-chain.**
   - The program itself computes every precomputed value from the registered key bytes,
     using the same library routines as verification.
   - Values supplied by a client, and values "verified" only against a hash commitment,
     are not acceptable: a hash shows only that bytes are unchanged, not that they were
     derived correctly.
   - There is no trusted off-chain computation.
2. **Binding to the public key.**
   - The precompute account is a PDA derived from the key-account address. It is owned
     by the program, and it stores the SHA-256 of the 1,952 key bytes it was computed
     from.
   - Each verification recomputes that hash (cheap syscall) and compares it, or relies on
     the key account being immutable after registration, with immutability enforced by
     the program.
   - On a mismatch, verification fails closed.
3. **Authenticity, ownership and substitution.**
   - Only the program writes the account, and each entry is written at most once (a
     bitmap of completed entries).
   - The account becomes usable only when every entry is complete; then it is frozen.
   - A different key's precompute account cannot be passed, because the PDA seeds and the
     stored hash must both match the key account used by the verification instruction.
4. **Malicious registration.**
   - Every output is a deterministic function of public data, so a third party who
     registers or completes the steps cannot change any value. They can only pay for
     them.
   - To prevent griefing by a half-finished registration, the steps should be
     permissionless to continue. Alternatively, initialization is restricted to the
     key's registered signer.
5. **Corruption.** Integrity comes from program ownership (writes only by the program,
   only in registration steps, only to entries not yet written). An optional range check
   of coefficients at verification time gives defence in depth.
6. **Canonical encoding.**
   - Store coefficients exactly as the library's `poly_uniform` and NTT outputs (`int32`
     within the bounds those functions guarantee).
   - Specify byte order and layout in a versioned header: algorithm id, parameter set,
     format version, key hash, completion bitmap.
   - Reject unknown versions.
7. **DoS.** Verification against an incomplete or mismatched account fails before any
   expensive work. Registration costs are borne by the registrant.
8. **Lifecycle.**
   - Closing the account (to reclaim rent) must invalidate it atomically.
   - Key rotation uses a new key account, hence a new PDA.
   - Closing must not be possible while a verification session refers to it (relevant to
     B and C).
9. **FIPS 204 equivalence.**
   - The values are the same deterministic intermediates that `Verify` computes, so the
     verdict is unchanged.
   - This must be shown by differential testing against the unmodified library on
     positive, negative and malformed inputs. No formal proof is claimed.
   - The signature, the challenge and every check are unchanged.

## 9. Architecture comparison

|                                 | A: single transaction                                 | B: distributed verification                                         | C: hybrid (on-chain validated precomputation)                            |
| ------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Max CU per tx                   | 2,967,509 [M] today; must be ≤ 1.4 M, so needs −52.8% | ≤ 1.4 M by construction; ≥ 3 verification steps [D]                 | registration steps ≤ 1.4 M each; verification ≈ 0.70 M [D, not measured] |
| Aggregate CU per verification   | ≈ 2.97 M [M]                                          | ≈ 2.97 M + per-step reload and state I/O [E: +0.1–0.3 M]            | ≈ 0.70 M + binding check [D/E]                                           |
| One-time cost                   | none                                                  | none                                                                | ≈ 2.27 M CU over 3–4 tx [D]; ≈ 0.259 SOL refundable deposit [M]          |
| Recurring cost                  | 1 tx (if it fit)                                      | ≥ 3 tx + a session account (≈ 12 KB state [E])                      | 1 tx                                                                     |
| Storage                         | key 1,952 B + stage 3,427 B                           | + session state (accumulators w′ 6 KB, ẑ 5 KB, ĉ 1 KB, μ, step) [E] | + 37,088 B per key                                                       |
| Security assumptions            | today's                                               | intermediate-state binding (below), session locking                 | on-chain derivation and binding (§8.2)                                   |
| Operational complexity          | low                                                   | high: multi-tx ordering, partial failures, expiry across steps      | medium: one-time registration flow, then simple                          |
| Feasible without other changes? | **No.** Even a 2× Keccak-f leaves ≈ 2.04 M [D]        | yes (CU-wise), not measured                                         | likely (CU-wise), not measured                                           |

**State binding for B (and for C's registration).**

- A session account (a PDA from the stage account and nonce) is owned by the program and
  written only by it. It records:
  - the algorithm id and parameter set;
  - the key-account address and the SHA-256 of the key;
  - the SHA-256 of the staged signature;
  - μ, which binds tr and the 162-byte intent: genesis, program, key, counter, nonce
    and expiry;
  - the expected counter value;
  - the step index and a format version.
- At session start the stage account is locked, and stays immutable until the session is
  closed.
- Every step checks the recorded hashes against the current accounts and the expected
  step index, then advances.
- The final step:
  - compares c̃ in constant time;
  - checks expiry;
  - calls `policy::advance` (replay protection unchanged);
  - closes or invalidates the session.
- Any failure aborts the session without acceptance. Intermediate values are never taken
  from instruction data.

## 10. Security impact assessment of this milestone

- **Production paths.** No production code, verification semantics, parameters or checks
  were changed. `stage.rs`, `low.c`, `low.rs`, `build.sh`, `run.py`, `compare.mjs`,
  manifests, lockfiles, toolchain files, CI and security policies are untouched.
- **New `unsafe`.** It is limited to one FFI block in `profile/profile.rs`, with
  documented invariants: pointer validity, lengths, alignment, lifetime, no aliasing, no
  heap, no callbacks. `profile.rs` is outside the Cargo workspace and outside `packages/`,
  so the `unsafe_code = "forbid"` policy and `scripts/check-unsafe.sh` are unaffected.
- **Exposure.** The profiling programs are not part of the SDK or any distribution.
  They are built into `target/local-sbf/`, which is ignored. They are not deployable by
  any script.
- **Corpus.** The vectors are synthetic test data from published seeds. They are not
  keys of value.
- **Precomputation and distribution.** Both introduce new state whose integrity becomes
  security-critical (§8.2, §9). Neither is implemented here.

## 11. Recommended M5.4.1 plan (proposal; requires separate approval)

1. **Precomputation variant (architecture C), experimental, isolated.**
   - Add a verification entry that takes Â, t̂1′ and tr from a program-owned account.
     Reaching library internals needs a narrowly scoped change to `low.c` or a new
     experimental C unit, which requires explicit approval.
   - Add on-chain registration in bounded steps, using the §8.2 layout and binding.
2. **Measure, not estimate.**
   - Single-transaction verification CU on the M5.4.0 corpus, the registration CU per
     step, and the rent.
   - Accept the 1.4 M target only from these measurements, with margin for the policy
     and instruction overhead.
3. **Differential and negative testing.** On every M5.4.0 input:
   - precomputed vs library verdicts;
   - a mismatched precompute account (another key, a hash mismatch, an incomplete
     bitmap, a wrong version);
   - attempts to substitute or replay a session;
   - SDK/WASM interoperability unchanged.
4. **Secondary levers (only after step 2).**
   - Keccak-f[1600] code generation on SBF (10.5 k CU per permutation).
   - NTT and inverse-NTT code generation (the v1/v2 `invntt` gap shows sensitivity).
   - All must keep FIPS 202/204 semantics.
5. **Architecture B** only if C is rejected, with the §9 binding and a measured
   multi-transaction prototype.
6. **Security review** of the account formats, the binding and the lifecycle before any
   non-experimental use.

## 12. Measured vs derived vs estimated

| Figure                                                                                       | Kind                            |
| -------------------------------------------------------------------------------------------- | ------------------------------- |
| All CU in §3, §4.1, §5.2, §5.3, §6 (except the reference-residual explanation), the §7 table | [M]                             |
| Rent balances in §8.1                                                                        | [M] (simulator rent sysvar)     |
| Key-only total 2,271,010; per-signature remainder 695,682                                    | [D] (sums of measured segments) |
| ≈ 175 Keccak permutations, ≈ 1.85 M CU; 2× Keccak still ≈ 2.04 M                             | [D]                             |
| Verification with precomputation ≈ 0.70 M; registration ≈ 2.27 M over 3–4 tx                 | [D] (not measured)              |
| Overheads of B, session-state size, binding-check costs, range-check costs                   | [E]                             |
| Cause of the reference residual (+20.8 k)                                                    | [E] (unexplained)               |

## 13. Documentation findings (for a future approved correction; not changed here)

1. `experiments/sbf/VM-VERIFY.md` still says "Apply this patch to aaf9c4941…", although
   the change is merged on `main`.
2. `experiments/sbf/README.md` says no CU figure for on-chain signature verification is
   available. That refers to the `fips204` probe, while `VM-VERIFY.md` reports about
   3.17 M CU. The two statements need reconciling.
3. `experiments/sbf/low.rs` contains a pre-existing `unsafe` FFI block outside the
   workspace lint scope. It is not introduced here; it is noted for policy consistency.
4. litesvm 0.15.2 (solders 0.29.0) does not register `sol_remaining_compute_units`
   unless `remaining_compute_units_syscall_enabled` is activated explicitly, because the
   feature is absent from its mainnet list. Any future in-program CU profiling should
   document this. Whether the feature is active on a real cluster was not verified.
5. The `compare.mjs` method (random keys) cannot reproduce exact historical figures
   (§3). The deterministic corpus here could serve as a reproducible complement, if
   approved.

## 14. Validation matrix

See `DELIVERY.md` in the delivery archive for the commands, exit codes and log digests.
The matrix below is the result of that run.

| Check                                   | Command                                                                                                                                      | Result                     | Evidence                                                                                                                                                                              |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rust format                             | `cargo fmt --all -- --check`; `rustfmt --check` on `profile.rs`, `vectors/main.rs`                                                           | PASS                       | exit 0                                                                                                                                                                                |
| cargo check                             | `cargo check --locked --workspace --all-targets`                                                                                             | PASS                       | exit 0                                                                                                                                                                                |
| cargo test                              | CI split: `test-fast` (workspace minus runtime and FIPS 205) and `test-crypto` (`--release -p solqrypt-runtime -p solqrypt-backend-fips205`) | PASS                       | 85 + 37 passed, 0 failed                                                                                                                                                              |
| clippy                                  | `cargo clippy --locked --workspace --all-targets -- -D warnings`; also `vectors/` with `-D warnings`                                         | PASS                       | exit 0                                                                                                                                                                                |
| cargo doc                               | `cargo doc --workspace --no-deps --locked`                                                                                                   | PASS                       | exit 0                                                                                                                                                                                |
| unsafe policy                           | `scripts/check-unsafe.sh`, `scripts/check-lint-parity.sh`                                                                                    | PASS                       | exit 0                                                                                                                                                                                |
| ML-DSA tests                            | ML-DSA tests in the workspace and SDK suites (above and below); host check of all 25 corpus vectors (`fips204 =0.5.1`)                       | PASS                       | all pass; 25/25 verify                                                                                                                                                                |
| Negative and malformed tests            | 200 derived inputs × 4 implementations (host, `verify.so`, `candidate.so`, library, segmented copy); existing rejection tests                | PASS                       | 225/225 agree                                                                                                                                                                         |
| SBF build                               | `experiments/sbf/build.sh` (unchanged) and `profile/build.sh`                                                                                | PASS                       | digests identical to §2                                                                                                                                                               |
| LiteSVM tests                           | `demo.mjs`, `demo.mjs --vm-verify`                                                                                                           | PASS                       | 435/436/436/433 CU; budget exhausted at 1.4 M; diagnostic run verified and rejected as expected                                                                                       |
| Benchmark suite                         | `compare.mjs` (4th run: medians 3,165,990 / 2,967,529, 6.27%); `run_profile.py` final run                                                    | PASS                       | final results identical to the delivered `results/`                                                                                                                                   |
| SDK and interoperability                | `npm run format:check`, `lint`, `typecheck`, `test`; `profile.mjs`                                                                           | PASS                       | 26 files, 767 passed, 2 skipped; 25/25 interop. The first `npm test` attempt failed only because the native addon had not been built; it passed after `npm run build:node`, as in CI. |
| `wasm32-unknown-unknown` target install | `rustup target add`                                                                                                                          | BLOCKED                    | HTTP 403 from the proxy. The SDK WASM used by the tests above is the disclosed non-standard build (§2).                                                                               |
| fips204 SBF probe                       | `experiments/sbf/verifier/probe.sh`                                                                                                          | BLOCKED (expected, exit 2) | stack-frame diagnostics in `fips204` (for example `inv_ntt` frame 8,320 B)                                                                                                            |
| Rattle                                  | —                                                                                                                                            | NOT RUN                    | native execution not available                                                                                                                                                        |
| Cluster deployment                      | —                                                                                                                                            | NOT RUN                    | not authorized                                                                                                                                                                        |
