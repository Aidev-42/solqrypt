# SolQrypt

An open-source post-quantum security toolkit for the Solana ecosystem.

> **Status: foundation (Milestone 1). SolQrypt performs no cryptography yet.**
> It cannot generate keys, sign, verify, encapsulate, or protect any account or
> asset. Do not use it for security purposes. It has not been audited.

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
- A CLI that lists known algorithms.
- Tests, linting and CI configuration.

| Algorithm identifier | Standard | Purpose           | Implemented |
| -------------------- | -------- | ----------------- | ----------- |
| ML-DSA-65            | FIPS 204 | Signature         | No          |
| SLH-DSA-SHA2-128s    | FIPS 205 | Signature         | No          |
| SLH-DSA-SHAKE-128s   | FIPS 205 | Signature         | No          |
| ML-KEM-768           | FIPS 203 | Key encapsulation | No          |

The SLH-DSA and ML-KEM parameter sets are provisional.

## Architecture overview

```text
 solqrypt-cli ──────┐
                    ├──▶ solqrypt-core ◀── future backends (established libraries)
 solqrypt-solana ───┘          ▲
                               ┊ shared fixture now, bindings later
                       @solqrypt/sdk (TypeScript)

 programs/quantum-verifier: documentation only
```

See [docs/architecture.md](docs/architecture.md),
[docs/solana-integration.md](docs/solana-integration.md) and the
[decision records](docs/adr/).

## Repository structure

| Path                        | Contents                                        |
| --------------------------- | ----------------------------------------------- |
| `packages/core`             | `solqrypt-core`: identifiers and interfaces     |
| `packages/solana`           | `solqrypt-solana`: runtime limits               |
| `packages/cli`              | `solqrypt-cli`: the `solqrypt` binary           |
| `sdk/typescript`            | `@solqrypt/sdk` (not published)                 |
| `programs/quantum-verifier` | Reserved for a future on-chain program          |
| `tests`                     | Fixtures shared across languages                |
| `benchmarks`, `examples`    | Reserved                                        |
| `docs`                      | Architecture, Solana analysis, decision records |
| `.github`                   | CI workflows and Dependabot                     |

## Technology stack

- Rust 1.97.0, edition 2024; `thiserror` and `zeroize`
- TypeScript 6.0 (ESM), ESLint, Prettier, Vitest
- Node.js 22.13+ (22 and 24 are used in CI)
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

The Solana CLI and SDK are not required yet.

## Build and test

```bash
# Rust
cargo fmt --all -- --check
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run -p solqrypt-cli -- algorithms

# TypeScript (format, lint, type check, test, build)
npm run check

# Dependencies
cargo deny check
npm audit
```

Both `Cargo.lock` and `package-lock.json` are committed. Use `--locked` and
`npm ci` for reproducible dependency resolution. Bit-for-bit reproducible
binaries are not claimed.

## Roadmap

Only Milestone 1 is defined and delivered. Later items are proposals, each
subject to approval.

| Milestone | Scope                                                              | Status    |
| --------- | ------------------------------------------------------------------ | --------- |
| 1         | Foundation and repository architecture                             | Delivered |
| 2         | Off-chain ML-DSA through an established library, with NIST vectors | Proposed  |
| 3         | SLH-DSA and ML-KEM                                                 | Proposed  |
| 4         | TypeScript bindings to the Rust core                               | Proposed  |
| 5         | On-chain verification research on local validator and devnet       | Proposed  |

## Security disclaimer

SolQrypt is experimental software with no cryptographic functionality and no
security audit. Using post-quantum algorithms in an application does **not**
make a Solana account, wallet or transaction quantum-resistant: transactions
are still authorized with Ed25519 signatures. See
[SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Released under the [MIT License](LICENSE).
