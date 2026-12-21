# M5.4.1 authenticated public-key precomputation (experimental, local only)

ML-DSA-65 verification on Solana SBF, with the public-key-only work (ExpandA, tr = H(pk),
NTT(t1·2^d)) computed once per key by the program itself and stored in an authenticated
PDA.

| Document                             | Content                                                            |
| ------------------------------------ | ------------------------------------------------------------------ |
| [REPORT.md](REPORT.md)               | results, statistics, economics, validation and limitations         |
| [ARCHITECTURE.md](ARCHITECTURE.md)   | architectures compared, the selected design and the account layout |
| [STATE-MACHINE.md](STATE-MACHINE.md) | lifecycle specification and invariants                             |
| [THREAT-MODEL.md](THREAT-MODEL.md)   | threat model                                                       |

Nothing here is deployable, audited, FIPS validated or certified, or formally verified.
It is not part of the SDK, the workspace or any distribution artifact. Never deploy
these programs to any cluster; they are tested only in LiteSVM with synthetic accounts.

## Contents

| File                | Purpose                                                                                                                                                                                                                                  |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `lifecycle.rs`      | Account layout, task map and state machine. Pure Rust, no `unsafe`; shared by the program and the host model.                                                                                                                            |
| `program.rs`        | Pinocchio program: staging (the `stage.rs` rules), Init, Grow, Derive, Finalize, Close and Verify. Its only `unsafe` code is the `ffi` module: two FFI calls and the SHA-256 syscall, with documented invariants.                        |
| `precompute.c`      | Includes pinned mldsa-native v2.1.0 with the `low.c` configuration. `sqk_derive` performs one registration task; `sqk_verify` is the library verifier with only H(pk), ExpandA and NTT(t1·2^d) replaced by aligned, range-checked loads. |
| `build.sh`          | Builds the acceptance programs (`precompute-reference.so`, v1; `precompute-candidate.so`, v2) and the diagnostic `-nointegrity` / `-checksonly` builds into `target/local-sbf/`, with the pins and flags of `experiments/sbf/build.sh`.  |
| `model/`            | Host crate (its own workspace, no dependencies): exhaustive tests of `lifecycle.rs`.                                                                                                                                                     |
| `vectors/`          | Host tool `m541-vectors` (fips204 =0.5.1, sha3 =0.10.9, as M5.4.0): recurring and non-empty-context signatures for the corpus keys. Secret keys are never printed.                                                                       |
| `reference.py`      | Independent stdlib-only FIPS 204 computation of Â, t̂1′ and tr, to check stored values.                                                                                                                                                   |
| `run_precompute.py` | LiteSVM harness: registration, value checks, differential run on the 225 M5.4.0 inputs, recurring and context vectors, diagnostic builds, adversarial suite.                                                                             |
| `summarize.py`      | Statistics, workflow, economics and amortization from a results file.                                                                                                                                                                    |
| `results/`          | Raw results and summary of the delivered run.                                                                                                                                                                                            |

## Reproduce (Linux or WSL2; bash)

Prerequisites, as for `experiments/sbf/profile/README.md`:

- platform-tools v1.59;
- Python with `solders==0.29.0`;
- Rust 1.97.0;
- the original programs from `experiments/sbf/build.sh` (`verify.so`, and `candidate.so`
  via `--candidate`).

```bash
# 1. Programs.
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/build.sh --verify
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/build.sh --candidate
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/precompute/build.sh

# 2. Inputs: the M5.4.0 corpus and the M5.4.1 extra vectors (each deterministic).
cargo build --locked --release --manifest-path experiments/sbf/profile/vectors/Cargo.toml --target-dir target/m540-vectors
cargo build --locked --release --manifest-path experiments/sbf/precompute/vectors/Cargo.toml --target-dir target/m541-vectors
target/m540-vectors/release/m540-vectors generate 25 > corpus.json      # SHA-256 38888fa3…3fb8
target/m541-vectors/release/m541-vectors generate 5 10 > extra.json     # SHA-256 d976b213…e7dd

# 3. Host model tests.
cargo test --locked --manifest-path experiments/sbf/precompute/model/Cargo.toml --target-dir target/m541-model

# 4. Measurements and summary (about 30 seconds).
python experiments/sbf/precompute/run_precompute.py corpus.json extra.json \
  target/m540-vectors/release/m540-vectors results.json
python experiments/sbf/precompute/summarize.py results.json summary.json
```

The run stops on any verdict disagreement. Adversarial cases are recorded as pass or fail
and printed at the end of each configuration.

Acceptance figures come from an unmodified `LiteSVM()`. Registration and Verify
transactions request `SetComputeUnitLimit(1,400,000)`. Staging uploads carry no
compute-budget instruction, so that they fit the 1,232-byte legacy limit. The harness
asserts that limit on every transaction. Only the original programs, which do not fit that limit,
run with the 5,000,000 CU diagnostic budget.
