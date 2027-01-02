# SolQrypt

An open-source post-quantum security toolkit for the Solana ecosystem.

> **Status: experimental private Preview 2 preparation (0.1.0-preview.2).**
> Not independently security-audited.
> SolQrypt performs real ML-DSA-44, ML-DSA-65 and SLH-DSA (all 12 FIPS 205 variants) signing
> and ML-KEM-768 key encapsulation through established libraries, from Rust, from
> Node.js (native addon) and from browsers (WebAssembly). The algorithms follow
> FIPS 203, FIPS 204 and FIPS 205, but SolQrypt is **not FIPS validated or
> certified**. It does **not** provide post-quantum protection for Solana accounts
> or wallets, and it must not be used for security purposes before an independent
> review.

## Start here

- [Developer Quick Start](docs/developer-quickstart.md): offline SDK use, private
  installation and the demonstrated local-only registry preview.
- [Registry API guide](docs/registry-api.md): application-level ML-DSA-65
  authorization, explicit network binding and operation outcomes.
- [Runtime and packaging notes](docs/runtimes.md): runtime selection, platform
  limits and historical validation.

The Rev8 native Devnet Alpha (M5.6) was closed after its recorded acceptance
and independent evidence review on 2026-12-26. M6.1 and M6.2 were subsequently
accepted for limited local use: the evidence verifier's cluster policy and raw
terminal journal records were corrected. The M6 source has not been exercised
on public Devnet. M6.3 demonstrated the private installed-package workflow on WSL2 with Node-native and WASM-on-Node, including the registry lifecycle on two disposable local validators. M6.6 subsequently accepted runtime validation, offline preview packaging and local integration on Linux and Windows. Publication requires separate authorization. HOLD DEVNET remains active. Earlier A9 full-suite
exceptions remain open. No result here establishes production readiness.

## Private Preview 2 candidate

M8.9 accepted ML-DSA-44 and the other 14 algorithms in the private Linux and Windows
native/WASM developer kit. Preview 2 is a new versioned source candidate: fresh
builds and installed-consumer acceptance are pending. See [Preview 2 validation](docs/preview2-validation.md).
HOLD DEVNET and HOLD PUBLICATION remain active.

## Project vision

SolQrypt aims to give developers tools to integrate, test and evaluate
post-quantum cryptography in Solana applications, built only on published NIST
standards and established libraries. It is production-_oriented_ in its
engineering practices; it is not production-ready. It has no token and no
financial functionality.

## What exists today

- Algorithm identifiers and FIPS parameter sizes (Rust and TypeScript).
- Interfaces for keys, signatures, key encapsulation, serialization and errors.
- A wiping, redacted container for secret bytes (Rust).
- Recorded Solana runtime limits that constrain post-quantum designs.
- ML-DSA-44 and ML-DSA-65 (FIPS 204), ML-KEM-768 (FIPS 203) and all 12 SLH-DSA (FIPS 205) variants,
  each with a linked backend, and the Keystore v1 format.
- A shared Rust runtime with two bindings: a Node.js native addon and WebAssembly.
  See [docs/runtimes.md](docs/runtimes.md).
- Integrity verification of the Node.js native addon before it is loaded: the SDK loads only
  an addon whose size and SHA-256 match its own integrity manifest for the running host, with
  extra directory checks on Windows. This narrows, but does not remove, the risks of loading
  native code; see [docs/native-integrity.md](docs/native-integrity.md) for the trust model and
  its limits.
- A CLI that lists known algorithms and generates keys for all of them.
- An experimental ML-DSA-65 application-level key registry (sBPF v3) and its
  TypeScript client, with localnet and Devnet profiles. See
  [sdk/registry/README.md](sdk/registry/README.md).
- Tests, linting and CI configuration.

| Algorithm identifier | Standard | Purpose           | Implemented |
| -------------------- | -------- | ----------------- | ----------- |
| ML-DSA-65            | FIPS 204 | Signature         | Yes         |
| ML-DSA-44            | FIPS 204 | Signature         | Yes         |
| SLH-DSA-SHA2-128s    | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHAKE-128s   | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHA2-128f    | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHAKE-128f   | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHA2-192s    | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHAKE-192s   | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHA2-192f    | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHAKE-192f   | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHA2-256s    | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHAKE-256s   | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHA2-256f    | FIPS 205 | Signature         | Yes         |
| SLH-DSA-SHAKE-256f   | FIPS 205 | Signature         | Yes         |
| ML-KEM-768           | FIPS 203 | Key encapsulation | Yes         |

"Implemented" means a backend is linked and passes the project's own tests. It does not
mean that any implementation is FIPS-validated or certified: SolQrypt has not been
through CMVP/CAVP validation, and the `fips205` crate it relies on is a third-party
implementation that is not itself validated. SLH-DSA signing is pure (not pre-hash)
and hedged (randomized). Signature sizes range from 7,856 bytes (`-128s`) to 49,856
bytes (`-256f`), see [docs/architecture.md](docs/architecture.md).

## Architecture overview

```text
 solqrypt-cli ───────┐
 solqrypt-solana ────┤
                     ▼
              solqrypt-core ◀── backend-fips204 (ML-DSA-44/65)
                     ▲          backend-fips205 (12 SLH-DSA variants)
                     │          backend-fips203 (ML-KEM-768)
                     │          keystore (Keystore v1)
                     │                 ▲
                     └── solqrypt-runtime (shared facade: handles, error codes)
                               ▲                    ▲
                    solqrypt-node (napi)    solqrypt-wasm (wasm-bindgen)
                               ▲                    ▲
                     @solqrypt/sdk/node      @solqrypt/sdk/wasm
                               └──── @solqrypt/sdk (TypeScript, no cryptography) ────┘

 @solqrypt/registry --> @solqrypt/sdk (authorization backend)
                   --> @solana/kit (classical transaction layer)
                   --> experimental registry-v3 program (application state)

 programs/quantum-verifier: original proposal, documentation only
```

The TypeScript SDK contains no cryptographic implementation: both entry points
call the same Rust code. Details, capability levels and limits are in
[docs/runtimes.md](docs/runtimes.md).

See [docs/architecture.md](docs/architecture.md),
[docs/solana-integration.md](docs/solana-integration.md) and the
[decision records](docs/adr/).

## Repository structure

| Path                          | Contents                                            |
| ----------------------------- | --------------------------------------------------- |
| `packages/core`               | `solqrypt-core`: identifiers and interfaces         |
| `packages/backend-fips204`    | ML-DSA-44/65 backend (FIPS 204)                     |
| `packages/backend-fips203`    | ML-KEM-768 backend (FIPS 203)                       |
| `packages/backend-fips205`    | SLH-DSA backend, 12 variants (FIPS 205)             |
| `packages/keystore`           | Keystore v1: Argon2id and AES-256-GCM               |
| `packages/runtime`            | `solqrypt-runtime`: facade shared by bindings       |
| `packages/node`               | `solqrypt-node`: Node.js native addon (napi)        |
| `packages/wasm`               | `solqrypt-wasm`: WebAssembly bindings               |
| `packages/solana`             | `solqrypt-solana`: runtime limits                   |
| `packages/cli`                | `solqrypt-cli`: the `solqrypt` binary               |
| `sdk/typescript`              | `@solqrypt/sdk` (experimental preview)              |
| `sdk/registry`                | Experimental `@solqrypt/registry` preview client    |
| `experiments/sbf/registry-v3` | Experimental sBPF v3 registry program and reports   |
| `programs/quantum-verifier`   | Reserved for a future on-chain program              |
| `scripts`                     | Addon and WebAssembly builds, browser tests, checks |
| `tests`                       | Fixtures shared across languages                    |
| `benchmarks`, `examples`      | Reserved                                            |
| `docs`                        | Architecture, Solana analysis, decision records     |
| `.github`                     | CI workflows and Dependabot                         |

## Technology stack

- Rust 1.97.0, edition 2024; `thiserror` and `zeroize`
- TypeScript 6.0 (ESM), ESLint, Prettier, Vitest
- Node.js 22.13+ (22 and 24 are used in CI)
- napi (Node.js addon) and wasm-bindgen (WebAssembly)
- GitHub Actions, `cargo-deny`, `npm audit`

## Development setup

Reference environment: Ubuntu 24.04 LTS.

```bash
sudo apt-get update && sudo apt-get install -y build-essential git curl

# Rust: install rustup from https://rustup.rs, then inside the repository
rustup toolchain install          # reads rust-toolchain.toml

# Node.js 22 (see .nvmrc), installed with your preferred version manager
npm ci

# Optional, for the dependency policy check
cargo install cargo-deny --locked
```

The Solana CLI is not required for offline SDK operations. The experimental
registry's local validator workflow additionally requires the pinned Agave and
platform tools; see the [Developer Quick Start](docs/developer-quickstart.md).
The general development commands above are not an instruction to fetch new
dependencies or contact public networks during restricted offline validation.

## Build and test

```bash
# Rust
cargo fmt --all -- --check
cargo check --workspace --locked
cargo test --workspace --locked   # very slow in debug builds, see below
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run -p solqrypt-cli -- algorithms

# Runtimes (see docs/runtimes.md and docs/native-integrity.md)
npm run build:node       # Node.js native addon and its local integrity manifest
npm run build:wasm       # WebAssembly; needs the wasm32-unknown-unknown target
npm run build            # compiles the SDK; needed before the tests below

# TypeScript (format, lint, type check, test, build)
npm run check

npm run test:package          # packed SDK installed into a clean project
npm run test:native-packages  # locally generated native platform package
npm run test:browser          # conformance and interoperability in a Chromium-based browser (set CHROME outside Linux)

# Dependencies
cargo deny check
npm audit
```

The SLH-DSA tests in `solqrypt-runtime` and `solqrypt-backend-fips205` take about 20
minutes in a debug build. CI runs them in release mode as the `test-crypto` job
(`cargo test --release --locked -p solqrypt-runtime -p solqrypt-backend-fips205`) and
runs every other package in `test-fast`; together the two jobs cover the whole workspace.

With a local integrity manifest, `npm pack` in `sdk/typescript` is expected to fail: release
packaging accepts only a release manifest. Local builds are packed with
`npm run pack:private-test -- OUTPUT_DIRECTORY`, where `OUTPUT_DIRECTORY` is a directory of your
choice.

Both `Cargo.lock` and `package-lock.json` are committed. Use `--locked` and
`npm ci` for reproducible dependency resolution. Bit-for-bit reproducible
binaries are not claimed.

## Roadmap

Later items are proposals, each subject to approval.

| Milestone | Scope                                                                                       | Status                                          |
| --------- | ------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| 1         | Foundation and repository architecture                                                      | Delivered                                       |
| 2         | Cross-platform SDK: Node.js native addon and WebAssembly; ML-DSA-65 and ML-KEM-768 backends | Delivered                                       |
| 3         | SLH-DSA: all 12 variants in the Rust backend, TypeScript SDK and CLI (ML-KEM is in M2)      | Implemented (M3.3)                              |
| 4         | TypeScript bindings to the Rust core                                                        | Implemented in M2; Preview 1 released           |
| 5         | On-chain verification research on local validator and Devnet                                | Experimental registry; Rev8 native Alpha closed |
| 6         | Local evidence hardening and developer preview                                              | M6.6 local acceptance complete                  |
| 7         | Public developer preview release                                                            | Preview 1 released; Preview 2 private           |

Milestone 4 ("TypeScript bindings to the Rust core") has no separate scope definition
in this repository beyond that roadmap line. Its binding work was implemented as part of
Milestone 2: the Node.js native addon and the WebAssembly module over the shared Rust
runtime, and the `@solqrypt/sdk/node` and `@solqrypt/sdk/wasm` entry points
(see [ADR 0006](docs/adr/0006-runtimes.md) and [docs/runtimes.md](docs/runtimes.md)).
What is not done: Preview 2 has not been published to npm, and no Milestone 4
acceptance criteria are recorded. The row is therefore marked as implemented in
Milestone 2, with the open items above, rather than as a separately delivered milestone.

### Historical verification status (Milestone 3.3)

Results are listed separately by where they were obtained. Local counts and GitHub
Actions results are different measurements and must not be mixed. See
[docs/runtimes.md](docs/runtimes.md).

**GitHub Actions**, run on commit `97e0dcb126ef00d62d6bb44a75cfcc7b40002990` of the
`milestone-3.2-slh-dsa` branch. The maintainer verified these results; they were not
re-observed when this document was written.

| Workflow   | Jobs                                                                               | Status |
| ---------- | ---------------------------------------------------------------------------------- | ------ |
| Rust       | `format`, `compile`, `test-fast`, `test-crypto`, `clippy`, `docs`                  | PASS   |
| TypeScript | `checks` on Node.js 22 and Node.js 24                                              | PASS   |
| Runtimes   | `node-and-browser` (standard `wasm32-unknown-unknown` build, Chrome browser tests) | PASS   |
| Security   | `cargo-deny`, `npm-audit`                                                          | PASS   |

**Local review** (Linux container, before the commit above; counts are not CI counts):

| Item                                     | Result                               |
| ---------------------------------------- | ------------------------------------ |
| Rust workspace tests                     | PASS (122 tests)                     |
| TypeScript SDK and Node.js tests         | PASS (109 tests)                     |
| Browser conformance and interoperability | PASS (26 tests, headless Chrome 158) |

A passing test suite is not a security audit, and none of this is a FIPS validation
or certification. The Rust tests are split into `test-fast` and `test-crypto` in CI
because the SLH-DSA tests are very slow without compiler optimizations; see
[docs/runtimes.md](docs/runtimes.md).

ML-DSA-44 was not implemented in the public preview described above. The private
M8.9 developer kit adds it and passed local runtime acceptance. Preview 2 must
be rebuilt and revalidated. Independent security review has not happened.

The results of later milestones are recorded in [docs/runtimes.md](docs/runtimes.md) (package
layout and native platform packages, Milestone 4.1) and in
[docs/native-integrity.md](docs/native-integrity.md) (native addon integrity, Milestone
4.2.1b). The GitHub Actions results above predate them.

## Security disclaimer

SolQrypt is experimental software with no independent security audit. Using post-quantum algorithms in an application does **not**
make a Solana account, wallet or transaction quantum-resistant. Native Solana
transaction and consensus integration is outside the accepted scope. The native addon's integrity check does not make
loading native code safe against an attacker who can change the SDK, the process or the host. See
[SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Released under the [MIT License](LICENSE).
