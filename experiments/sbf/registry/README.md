# M5.5 on-chain ML-DSA-65 key registry (experimental, local only)

A Solana program that enrolls an ML-DSA-65 public key for an owner address, activates it
only after an on-chain proof of possession, and then accepts replay-protected
operations authorized by that key: a demonstration counter and revocation. Verification
uses the M5.4.1 authenticated precomputation unchanged.

| Document                             | Content                                                        |
| ------------------------------------ | -------------------------------------------------------------- |
| [REPORT.md](REPORT.md)               | results, costs, validation matrix, Rattle outcome, limitations |
| [ARCHITECTURE.md](ARCHITECTURE.md)   | accounts, message encoding, instructions, design choices       |
| [STATE-MACHINE.md](STATE-MACHINE.md) | lifecycle specification and invariants                         |
| [THREAT-MODEL.md](THREAT-MODEL.md)   | registration trust model, classical-signature limits, threats  |

Nothing here is deployable, audited, FIPS validated or certified, or formally verified.
It is not part of the SDK, the workspace or any distribution artifact. Never deploy
these programs to any cluster; they are tested only in LiteSVM with synthetic
identities. The network identity is a build-time constant and does not authenticate the
cluster (THREAT-MODEL.md, section 4).

## Contents

| File                           | Purpose                                                                                                                                                                     |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `registry_policy.rs`           | Identity state machine: one pure function shared by the program, the host model and the Rattle model.                                                                       |
| `registry_lifecycle.rs`        | Account layouts, parsers, canonical 162-byte message encoding, instruction decoding, error codes, network identity. No `unsafe`.                                            |
| `program.rs`                   | Pinocchio program. Reuses `../precompute/lifecycle.rs`, `../precompute/precompute.c` and `../../rattle/receiver.rs` unchanged. Its only `unsafe` code is the `ffi` module.  |
| `build.sh`                     | Builds `registry-reference.so` (sBPF v1), `registry-candidate.so` (sBPF v2) and the `-altnet` builds into `target/local-sbf/`, with the pins of `experiments/sbf/build.sh`. |
| `model/`                       | Host crate (its own workspace, no dependencies): exhaustive state-machine tests, layout tests and the message vectors.                                                      |
| `signer/`                      | Host tool `m55-signer` (fips204 =0.5.1, sha3 =0.10.9): synthetic ML-DSA keys from public labels, signing and independent verification. Secret keys are never printed.       |
| `vectors/message-vectors.json` | Cross-implementation vectors of the 162-byte message (`make_message_vectors.py` regenerates them).                                                                          |
| `check_message_vectors.mjs`    | Independent JavaScript encoder; checks every vector.                                                                                                                        |
| `registry_client.py`           | Python client: PDAs, instruction builders, independent message encoding, size and CU assertions.                                                                            |
| `demo_registry.py`             | End-to-end demonstration with synthetic identities (enrollment, use, replay, cancellation, revocation).                                                                     |
| `run_registry.py`              | Harness: 25 identities per configuration, 200 malformed proofs, 25 context-signed proofs, 127 adversarial cases.                                                            |
| `summarize.py`                 | Statistics and limit checks from a results file.                                                                                                                            |
| `rattle/`                      | Rattle model of the lifecycle (`registry.rt`, `registry.expected`), the Rattle runner and an ordinary-Rust runner.                                                          |
| `results/`                     | Raw results, summary and demonstration transcripts of the delivered run.                                                                                                    |

## Reproduce (Linux or WSL2; bash)

Prerequisites, as for `experiments/sbf/precompute/README.md`: platform-tools v1.59,
Python with `solders==0.29.0`, Rust 1.97.0 and Node 24 or 26.

```bash
# 1. Programs (four binaries in target/local-sbf/).
PLATFORM_TOOLS=/path/to/platform-tools bash experiments/sbf/registry/build.sh

# 2. Host tool and host tests.
cargo build --release --locked --manifest-path experiments/sbf/registry/signer/Cargo.toml
cargo test --locked --manifest-path experiments/sbf/registry/model/Cargo.toml
node experiments/sbf/registry/check_message_vectors.mjs
bash experiments/sbf/registry/rattle/run-as-rust.sh   # ordinary Rust, not Rattle

# 3. Demonstration and measurements (each under a minute).
S=experiments/sbf/registry/signer/target/release/m55-signer
python experiments/sbf/registry/demo_registry.py $S reference
python experiments/sbf/registry/run_registry.py $S results.json 25
python experiments/sbf/registry/summarize.py results.json summary.json
```

Two runs produce byte-identical raw results; the delivered files in `results/` are the
same data formatted by Prettier.

To attempt the real Rattle build (needs a bootstrapped compiler; see REPORT.md):

```bash
RATTLE_ROOT=/absolute/path/to/rattle/rattle bash experiments/sbf/registry/rattle/check-registry-rattle.sh
```
