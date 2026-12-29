# M5.6 P1 — sBPF v3 port: report

Baseline `60ddbb1b28556659244d0b69d5208164b5eac393`, local branch `milestone-5.6-devnet-sdk`
(not committed). Scope: P1 only (isolated `registry-v3` directory, Pinocchio migration, sBPF v3
memory management, reproducible build, ELF and stack diagnostics, runtime probe, first
measurements). All results come from LiteSVM (solders 0.29.0) and host tests with synthetic
identities. Nothing was deployed, funded or airdropped.

Labels: **[M]** measured in this run, **[D]** derived from measured values, **[S]** statement
of design or source inspection.

## 1. P1 acceptance gates

| Gate                                      | Result   | Evidence                                                                                                            |
| ----------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------- |
| Valid sBPF v3 ELF                         | **PASS** | e_flags 3, EM_BPF, no dynamic sections, `.rodata` at 0 (R), `.text` at 0x1_0000_0000 (X), all 5 outputs [M]         |
| No stack overflow diagnostics             | **PASS** | none in two builds; the unchanged M5.4.1 verifier had one (10,688-byte frame) [M]                                   |
| Reproducible SHA-256                      | **PASS** | two builds and one build from a different absolute path: identical [M]                                              |
| No cryptographic correctness regression   | **PASS** | 225 host inputs (run twice) v3 = M5.4.1 = fips204; 200/200 malformed and 25/25 context proofs rejected on-chain [M] |
| Every measured transaction ≤ 1,400,000 CU | **PASS** | maximum 1,046,443 (precompute T3); verification maximum 910,731 [M]                                                 |
| Every legacy transaction ≤ 1,232 bytes    | **PASS** | asserted at send time for every transaction; largest recorded 1,216 [M]                                             |
| Maximum, median, remaining CU margin      | reported | section 4                                                                                                           |
| M5.4.1 and M5.5 files unchanged           | **PASS** | `git diff 60ddbb1` empty; only `experiments/sbf/registry-v3/` added; both regressions identical [M]                 |

No mandatory gate failed. One build-reproducibility defect was found and fixed during P1
(section 2).

## 2. Build

Toolchain: platform-tools v1.59 (rustc 1.95.0-dev, clang 22.1.2), target `sbpfv3-solana-solana`
(`target_feature="static-syscalls"`), mldsa-native v2.1.0 (`MLD_CONFIG_REDUCE_RAM`), Pinocchio
0.10.2 with `solana-account-view` 1.0.0, `solana-address` 2.10.0, `solana-define-syscall`
4.0.1 and 5.4.0, `solana-instruction-view` 1.0.0, `solana-program-error` 3.0.1 (versions of a
cargo resolution for the target, crate archives SHA-256 checked).

| Binary                      |  Bytes | SHA-256                                                            |
| --------------------------- | -----: | ------------------------------------------------------------------ |
| `registry-v3-localnet.so`   | 95,232 | `66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc` |
| `registry-v3-devnet.so`     | 95,280 | `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324` |
| `registry-v3-altnet.so`     | 95,232 | `ee6901c6951778dd6dd84a14031f52b4d4caa3311311bfb3645846b82996d03d` |
| `registry-v3-guard.so`      | 95,624 | `67c78175f89f878732e04f32880d9a84ed9060c4a2a4c844d51c614fb85c7d55` |
| `registry-v3-boundprobe.so` | 95,264 | `55f9530e5f8ab1d7e47b0d4e44eaea17e27286ca6937d98f4721c94061d0b2be` |

The acceptance ELF has 84,880 bytes of text and 2,632 bytes of read-only data [M]; it is 3.5 %
smaller than the M5.5 v1 binary (98,736 bytes). It is not stripped (symbol table included).

**Defect found and fixed.** The first validation run produced different hashes for two builds:
a panic location string in `solana-address` contained the temporary build directory. `build.sh`
now passes `--remap-path-prefix` to rustc and `-ffile-prefix-map` to clang; the fixed build is
reproducible, including from another absolute path [M].

## 3. Runtime compatibility probe (LiteSVM, solders 0.29.0)

| Probe                                                | Result [M]                                                                                         |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Load and execute each v3 binary                      | all 5 load; unsupported tag 0x2e returns Custom(108) in 24 CU                                      |
| Static syscalls                                      | SHA-256 (key sealing), PDA derivation and sysvar syscalls work in every workflow                   |
| Deploy through loader-v3 (buffer, 96 writes, deploy) | v3 ELF deployed and invoked                                                                        |
| Same for the M5.5 sBPF v1 ELF                        | also deployed: **LiteSVM does not enforce SIMD-0500**; Devnet acceptance is not proven locally     |
| Heap bound probe                                     | "Access violation in heap section at address 0x300008000 of size 1": heap mapped up to 32 KiB      |
| Scratch guard build                                  | enrollment, 3 increments, revocation succeed (guard intact, scratch zeroized); tampered proof → 65 |

Whether a cluster with SIMD-0500 active accepts the ELF can only be shown by a local validator
or Devnet (P4/P5, separate approval). The format checks of section 1 are what P1 can prove.

## 4. Measurements: 25 synthetic identities (acceptance build)

Workflow of `../registry/run_registry.py::identity_run`, unchanged, on
`registry-v3-localnet.so` [M]. CU includes the 150-CU budget instruction where present.

| Step                                      |     Median CU | Range               | Bytes |
| ----------------------------------------- | ------------: | ------------------- | ----: |
| Begin + CreateStage                       |        52,778 | 48,278–69,278       |   407 |
| UploadKey 1/2                             |         3,941 | 3,941               | 1,216 |
| UploadKey 2/2 (seal)                      |         5,101 | 5,101               | 1,216 |
| Precompute T1 (init, grow ×3, derive 0–6) |       439,884 | 439,884–447,384     |   476 |
| Precompute T2 (derive 7–21)               |     1,019,489 | 1,019,441–1,019,569 |   314 |
| Precompute T3 (derive 22–36, finalize)    |     1,046,379 | 1,046,331–1,046,443 |   322 |
| Proof fragments 1–3, each                 |   4,112/4,084 | fixed               | 1,199 |
| Proof fragment 4                          |         4,082 | fixed               |   736 |
| Activate (proof of possession)            |       908,692 | 908,521–908,923     |   343 |
| **Enrollment total (11 transactions)**    | **3,494,163** | 3,488,015–3,512,023 | 8,627 |

| Verification transaction | n   |     Min |  Median |     Max | Margin to 1.4 M [D] | M5.5 v1 median |
| ------------------------ | --- | ------: | ------: | ------: | ------------------: | -------------: |
| Increment                | 75  | 910,239 | 910,430 | 910,731 |             489,269 |        995,031 |
| Activate                 | 25  | 908,521 | 908,692 | 908,923 |             491,077 |        993,305 |
| Revoke                   | 25  | 908,496 | 908,709 | 908,870 |             491,130 |        993,326 |

- **Heaviest transaction:** 1,046,443 CU (precompute T3); remaining margin **353,557 CU** [D].
- **Heaviest verification:** 910,731 CU; remaining margin **489,269 CU** [D].
- **Diagnostic guard build** (not an acceptance build; byte loops over 32 KiB): maximum
  1,108,836 CU.
- Verification is about 84,600 CU (8.5 %) cheaper than the M5.5 sBPF v1 reference; the
  precomputation costs the same within 300 CU per transaction [D]. Not investigated further in P1.
- Rent (LiteSVM default rate) and CloseRevoked recovery (288,645,120 lamports per identity)
  are identical to M5.5 [M].

## 5. Correctness

**Host, AddressSanitizer + UndefinedBehaviorSanitizer** (gcc 13.3, `-fno-sanitize-recover=all`)
[M]: the 225 inputs of the M5.4.0 corpus (25 valid, 200 negative or malformed), run twice.
Correction (P2): the P1 files `results/p1-host-corpus-a.json` and `results/p1-host-corpus-b.json`
are two repeated runs of one corpus, not two independent corpora: `corpus-a.json` and
`corpus-b.json` are byte-identical (SHA-256 `38888fa3…3fb8`), so P1 covered 225 distinct inputs.
P2 adds a distinct corpus C (`host/make_corpus.py`; see `REPORT-P2.md`). For every input, all 37 derivation tasks succeed into exact-size allocations; `precompute_v3.c`
returns exactly what `precompute.c` returns; acceptance equals the fips204 verdict; the
scratch is zeroized after every call, with an exact-size allocation and with a 32 KiB guard
pattern. NULL, short (by one byte) and misaligned (1–31 bytes) scratch pointers return
`SQK_BAD_ARGUMENT` without writing. A negative control (one write past an exact-size
allocation) is reported by AddressSanitizer. No sanitizer report otherwise.

**On-chain, LiteSVM** [M]:

- 200/200 malformed proofs (8 kinds × 25) rejected with Custom(65), in agreement with fips204;
  25/25 context-signed proofs rejected; 25 activations, 75 increments, 25 revocations accepted;
  post-revocation checks and CloseRevoked as in M5.5.
- **Replay gates** (amendment 5), 25 identities: resubmitting a consumed stage → `StageIncomplete`
  (0x69); uploading the previously accepted authorization again, byte for byte with its
  original nonce and expiry → `NonceMismatch` (0x67), the actual nonce replay; the same
  signature staged under the current nonce → Custom(65). Counter = 1 and sequence = 2 after
  each sequence.
- **Network binding:** the Devnet build accepts a proof signed for the Devnet identity and
  rejects one signed for `01..01`; the localnet build does the opposite.
- Two runs produce byte-identical results.

## 6. Regression

| Check                                                                               | Result [M] |
| ----------------------------------------------------------------------------------- | ---------- |
| M5.5 binaries rebuilt from unchanged sources = recorded SHA-256                     | PASS       |
| M5.5 `run_registry.py` (both configurations) = delivered results                    | PASS       |
| M5.4.1 binaries rebuilt = recorded SHA-256; `run_precompute.py` = delivered results | PASS       |
| No tracked file changed (`git diff 60ddbb1`)                                        | PASS       |

## 7. Validation matrix

| Check                                                             | Result                                   |
| ----------------------------------------------------------------- | ---------------------------------------- |
| rustfmt (repository configuration) of `program.rs`                | PASS                                     |
| Host clippy `-D warnings`, five cfg combinations                  | PASS                                     |
| `check_precompute_diff.py`                                        | PASS                                     |
| Two builds identical; build from another path identical           | PASS                                     |
| No stack diagnostics                                              | PASS                                     |
| `check_elf.py` (5 binaries)                                       | PASS                                     |
| Host ASan/UBSan, one corpus run twice (corrected in P2)           | PASS                                     |
| LiteSVM probe and measurements, two identical runs                | PASS                                     |
| M5.5 and M5.4.1 regressions                                       | PASS                                     |
| `unsafe` only in the `ffi` module of `program.rs` (3 blocks)      | PASS                                     |
| `cargo fmt --all --check`, `npm run format:check`, `npm run lint` | PASS                                     |
| Workspace tests, npm tests                                        | NOT RUN (no file in their scope changed) |
| Standard WASM build                                               | NOT RUN (CI evidence, decision E12)      |
| Deployment acceptance under SIMD-0500 (local validator or Devnet) | NOT RUN (P4/P5)                          |
| Rattle                                                            | NOT RUN (separate procedure, E11)        |

## 8. Limitations

- LiteSVM (solders 0.29.0) does not enforce SIMD-0500, so deployment acceptance is shown only
  by the ELF format checks; it must be confirmed on a local validator or Devnet.
- CU figures are LiteSVM figures; a validator may differ.
- The Devnet network identity must be confirmed against `solana genesis-hash -u devnet`.
- The scratch argument relies on the documented runtime memory map and Pinocchio's
  `no_allocator!` contract, checked by source inspection of `solana-sbpf` 0.32.0 and
  `solana-program-runtime` 4.5.1 and by the bound probe in LiteSVM; it is not a formal proof.
- The binary is not stripped; deployment rent could be reduced in a later phase.
- No audit, no formal verification, no FIPS validation.
