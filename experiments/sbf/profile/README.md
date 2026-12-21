# M5.4.0 compute-unit profiling (experimental, local only)

This directory measures where ML-DSA-65 verification spends compute units (CU) on
Solana SBF. It is a measurement tool, not an optimization. It does not change the
verification programs, their build, or the historical benchmark method.

Findings and analysis: [REPORT.md](REPORT.md). Raw results: [results/](results/).

Nothing here is deployable, part of the SDK, or part of any distribution artifact. Do not
deploy the profiling programs to any cluster. They use synthetic accounts in LiteSVM only.

## Contents

| File             | Purpose                                                                                                                                                                                                          |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `profile.c`      | Includes pinned mldsa-native v2.1.0 with the exact `low.c` configuration. Provides the unmodified library call, a segmented copy of `verify` with CU marks, mark calibration and isolated kernels.               |
| `profile.rs`     | Pinocchio entry point of the profiling program. It contains the only `unsafe` code here: one documented FFI block. This is approved option A, scoped to this directory.                                          |
| `build.sh`       | Builds `target/local-sbf/profile-reference.so` (sBPF v1, `MLD_CONFIG_REDUCE_RAM`) and `profile-candidate.so` (sBPF v2, serial FIPS 202). It uses the same pins, digests and flags as `experiments/sbf/build.sh`. |
| `vectors/`       | Host-only Rust tool `m540-vectors` with its own workspace and lockfile. It generates the deterministic corpus and checks verdicts with `fips204 =0.5.1`. Secret keys are never printed.                          |
| `run_profile.py` | Harness. Runs the original `verify.so` / `candidate.so` staged workflow and the profiling programs on every corpus input, checks equivalence, and writes raw JSON.                                               |
| `summarize.py`   | Derives statistics, the breakdown, the reconciliation and kernel costs from a results file. It changes no measurement.                                                                                           |
| `profile.mjs`    | SDK/WASM interoperability check of the corpus.                                                                                                                                                                   |
| `results/`       | Raw results, summary and interoperability output of the delivered run.                                                                                                                                           |

## Reproduce (Linux or WSL2; bash)

Prerequisites:

- the environment of `experiments/sbf/README.md`: platform-tools v1.59 extracted, and Python with `solders==0.29.0`;
- Rust 1.97.0, the version pinned in `rust-toolchain.toml`;
- for `profile.mjs`, the built SDK (`npm ci`, `npm run build:wasm`, `npm run build`).

```bash
# 1. Original programs (unchanged build) and profiling programs.
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/build.sh
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/profile/build.sh
# Optional: SQ_ARCHIVES=/dir/with/pin.crate+ml.tar.gz for offline builds. Digests are still checked.

# 2. Deterministic corpus (25 vectors). Run it twice and compare: both must be byte-identical.
cargo build --locked --release --manifest-path experiments/sbf/profile/vectors/Cargo.toml \
  --target-dir target/m540-vectors
target/m540-vectors/release/m540-vectors generate 25 > corpus-a.json
target/m540-vectors/release/m540-vectors generate 25 > corpus-b.json
sha256sum corpus-a.json corpus-b.json   # expected 38888fa3…3fb8 for both

# 3. Measurements (about 2 minutes) and summary.
python experiments/sbf/profile/run_profile.py corpus-a.json \
  target/m540-vectors/release/m540-vectors results.json
python experiments/sbf/profile/summarize.py results.json summary.json

# 4. SDK/WASM interoperability on the same corpus.
node experiments/sbf/profile/profile.mjs corpus-a.json > interop.json
```

Expected digests for the delivered run are listed in `REPORT.md`, section 2. Results are
deterministic for a given corpus and binaries: two independent runs gave identical
measurements.

## Method in brief

- **Corpus.** ξ and rnd for vector _i_ are SHAKE256 of a fixed label and _i_. Key
  generation and signing use `fips204` 0.5.1 with these seeds. Each message is the
  162-byte intent of `stage.rs` with nonce _i_ and expiry 100 + _i_.
- **Inputs.** Each vector yields up to 9 inputs: the valid one, plus derived negative
  and malformed inputs. These include tampered c̃ or z, z out of bound, too many hints,
  unordered hint indices, nonzero hint padding, wrong key and wrong message. The host
  verdict, both original programs, the library call and the segmented copy must all
  agree on every input, or the run stops.
- **Original programs.** Same staged workflow as `experiments/sbf/run.py`: four
  uploads, verification with a 5,000,000 CU diagnostic budget, replay rejection, and an
  ordinary 1,400,000 CU attempt. The VM is unmodified `LiteSVM()`.
- **Segment marks.** These use the `sol_remaining_compute_units` syscall. In litesvm
  0.15.2 that syscall is gated by `remaining_compute_units_syscall_enabled`
  (`5TuppMutoyzhUSfuYdhgzD47F92GL1g89KpCZQKqedxP`), which is not in litesvm's mainnet
  feature list. The profiling VM therefore activates that one feature. The harness
  re-measures the uninstrumented library call in the unmodified VM, and the results
  record that the two values are equal.
- **Corrections.** Each mark's cost is calibrated (0 to 128 marks) and reported. The
  segment sum is reconciled against the uninstrumented library call, and any residual
  is reported as is, never forced to zero.
- **Kernels.** Each library function is called 0, 4 and 16 times, with the input
  restored and the result folded into a returned checksum so that the call cannot be
  removed as dead code. Kernel figures are kept separate from segment figures.
