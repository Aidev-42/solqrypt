# M5.6 P1–P4: sBPF v3 key registry (experimental)

The M5.5 ML-DSA-65 key registry rebuilt for sBPF v3, the only format Solana clusters accept
for new deployments (SIMD-0500). Same instructions, accounts, messages, layouts, error codes
and state machine as `../registry/`; see that directory for the protocol documentation.

| Document                                   | Content                                                                                              |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| [REPORT.md](REPORT.md)                     | P1 results: build, ELF, runtime probe, measurements, gates, limitations                              |
| [PORT.md](PORT.md)                         | what changed for sBPF v3 and the memory-safety argument for the scratch area                         |
| [REPORT-P2.md](REPORT-P2.md)               | P2 results: adversarial validation, corpus C, regressions, local validator                           |
| [REPORT-P3.md](REPORT-P3.md)               | P3 results: the TypeScript client `@solqrypt/registry` (`sdk/registry/`), gates S1–S11               |
| [REPORT-P4.md](REPORT-P4.md)               | P4 results: the client end to end on a local Agave validator, measurements                           |
| [DEVNET-READINESS.md](DEVNET-READINESS.md) | P5 Phase 0: Devnet readiness, documentation review, exact SOL requirements                           |
| [REPORT-P5-PHASE0.md](REPORT-P5-PHASE0.md) | P5 Phase 0 results: Devnet tooling, local rehearsal, validation                                      |
| [REPORT-P5-REV1.md](REPORT-P5-REV1.md)     | P5 Phase 0 revision 1: findings F11–F14, Devnet-ELF rehearsal, validation                            |
| [REPORT-P5-REV2.md](REPORT-P5-REV2.md)     | P5 Phase 0 revision 2: findings F15–F17 (evidence integrity)                                         |
| [REPORT-P5-REV3.md](REPORT-P5-REV3.md)     | P5 Phase 0 revision 3: output readiness, preflight filenames, step correspondence                    |
| [REPORT-P5-REV4.md](REPORT-P5-REV4.md)     | P5 Phase 0 revision 4: crash-safe evidence, authoritative step correspondence                        |
| [REPORT-P5-REV5.md](REPORT-P5-REV5.md)     | P5 Phase 0 revision 5: fail-closed broadcasts, full signature reconciliation                         |
| [REPORT-P5-REV6.md](REPORT-P5-REV6.md)     | P5 Phase 0 revision 6: evidence completeness, non-inclusion proof, RPC validation, recovery outcomes |
| [REPORT-P5-REV7.md](REPORT-P5-REV7.md)     | P5 Phase 0 revision 7: final closure candidate; no non-inclusion from RPC indicators; risk register  |
| [REPORT-P5-REV8.md](REPORT-P5-REV8.md)     | P5 Phase 0 revision 8: D5 replay timing (F-R7-01)                                                    |

Nothing here is deployed, audited, FIPS validated or certified, or formally verified. These
programs run only in LiteSVM and on a disposable local `solana-test-validator`, with synthetic
identities. Devnet deployment requires a separate explicit approval; there is no Mainnet build.

## Contents

| File                       | Purpose                                                                                                            |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `program.rs`               | Pinocchio 0.10.2 port of `../registry/program.rs`; `unsafe` only in the `ffi` module                               |
| `precompute_v3.c`          | `../precompute/precompute.c` with the `sqk_verify` polynomial locals in a caller-provided scratch area             |
| `build.sh`                 | reproducible sBPF v3 build (pinned, SHA-256 checked inputs); five outputs in `target/local-sbf/`                   |
| `check_precompute_diff.py` | proves that `precompute_v3.c` differs from `precompute.c` only by the scratch change                               |
| `check_elf.py`             | checks sBPF v3 ELF properties (e_flags 3, no dynamic sections, v3 segment layout)                                  |
| `host/`                    | host AddressSanitizer/UndefinedBehaviorSanitizer harness, driver and corpus C generator (guard and argument tests) |
| `run_registry_v3.py`       | LiteSVM probe and measurements (25 identities, replay gates, network binding, guard and bound-probe builds)        |
| `run_adversarial_v3.py`    | P2 adversarial validation in LiteSVM: M5.5 suite, replay, heap, account and malformed-input groups                 |
| `validator/`               | P2 local validator evidence (pinned Agave v4.4.2): SIMD-0500 enforcement, deployment, workflow over JSON-RPC       |
| `REPORT-P2.md`             | P2 report                                                                                                          |
| `make_client_vectors.py`   | P3: generates the TypeScript client's vectors and LiteSVM account fixtures (`sdk/registry/test/fixtures/`)         |
| `client-vectors/`          | P3: Rust host check of those vectors with the unchanged M5.5 `registry_lifecycle.rs` (no dependencies)             |
| `REPORT-P3.md`             | P3 report                                                                                                          |
| `REPORT-P4.md`             | P4 report (integration scripts in `sdk/registry/integration/`)                                                     |
| `results/`                 | raw results of the delivered run                                                                                   |

## Build outputs

| File                        | Purpose                                                                    |
| --------------------------- | -------------------------------------------------------------------------- |
| `registry-v3-localnet.so`   | acceptance build, network identity `01..01`                                |
| `registry-v3-devnet.so`     | network identity = Devnet genesis hash (to be confirmed before deployment) |
| `registry-v3-altnet.so`     | diagnostic: network identity `A5..A5`                                      |
| `registry-v3-guard.so`      | diagnostic: scratch guard pattern and zeroization check                    |
| `registry-v3-boundprobe.so` | diagnostic: reads one byte past the 32 KiB heap (must fault)               |

## Reproduce (Linux or WSL2; bash)

Prerequisites: platform-tools v1.59, Python with `solders==0.29.0`, gcc with
AddressSanitizer, the M5.4.0 corpus and `m540-vectors` (see `../profile/README.md`), and the
`m55-signer` host tool (`../registry/signer/`).

```bash
# 1. Build (twice: the SHA-256 must not change).
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/registry-v3/build.sh
python experiments/sbf/registry-v3/check_elf.py target/local-sbf/registry-v3-*.so
python experiments/sbf/registry-v3/check_precompute_diff.py

# 2. Host sanitizer tests of the scratch change (225 inputs per corpus). Corpus A is the
#    M5.4.0 corpus; corpus C (vectors 25..49 of the same generator) has no vector in common.
python experiments/sbf/registry-v3/host/make_corpus.py m540-vectors corpus-c.json
python experiments/sbf/registry-v3/host/run_host_tests.py corpus-a.json m540-vectors ml.tar.gz host-a.json
python experiments/sbf/registry-v3/host/run_host_tests.py corpus-c.json m540-vectors ml.tar.gz host-c.json

# 3. LiteSVM probe and measurements (25 identities; about one minute).
python experiments/sbf/registry-v3/run_registry_v3.py m55-signer results.json 25

# 4. P2 adversarial validation (362 cases; a few minutes).
python experiments/sbf/registry-v3/run_adversarial_v3.py m55-signer adversarial.json

# 5. P2 local validator evidence (pinned Agave v4.4.2; local only, see validator/).
AGAVE_BIN=/path/to/solana-release/bin SIGNER=m55-signer \
  bash experiments/sbf/registry-v3/validator/run_local_validator.sh evidence/ 2

# 6. P3 client vectors (writes sdk/registry/test/fixtures/; ML-DSA signatures differ per run).
python experiments/sbf/registry-v3/make_client_vectors.py \
  target/local-sbf/registry-v3-localnet.so m55-signer sdk/registry/test/fixtures
(cd experiments/sbf/registry-v3/client-vectors && cargo test)

# 7. P4 local validator integration, native and WASM backends and interoperability
#    (pinned Agave v4.4.2; local only; about 8 minutes).
AGAVE_BIN=/path/to/solana-release/bin bash sdk/registry/integration/run-local.sh /tmp/p4 all

# 8. P5 Phase 0: rehearsal of the Devnet tooling on a local validator (loopback only).
#    The Devnet procedure itself is in sdk/registry/devnet/README.md (owner-run, after review).
AGAVE_BIN=/path/to/solana-release/bin bash sdk/registry/devnet/rehearse-local.sh /tmp/p5-rehearsal
```

`ml.tar.gz` is the mldsa-native v2.1.0 archive pinned in `build.sh`. On Windows, run these
steps in WSL2 (Ubuntu 24.04).
