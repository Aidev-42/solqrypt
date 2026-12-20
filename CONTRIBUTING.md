# Contributing to SolQrypt

Contributions are welcome. By contributing you agree that your work is licensed
under the MIT License.

## Ground rules

1. **No custom cryptography.** No home-made primitives, modes, hybrids or
   protocols. Use published standards and established libraries.
2. **No fake implementations.** No stubs that pretend to sign or verify, not
   even as examples. Missing functionality must be visibly missing.
3. **No unproven claims.** Do not describe something as working, secure or
   audited unless there is evidence.
4. **Tests are required** for every behaviour change.
5. **No tokens or financial functionality.**
6. **No secrets** in the repository, including test keypairs for live clusters.
7. **No mainnet deployments** from this repository.

## Workflow

1. Open an issue first for anything that changes architecture or adds a dependency.
2. Branch from `main` and keep pull requests focused.
3. Run the checks below. CI must pass.
4. Record significant decisions in `docs/adr/`.

```bash
cargo fmt --all -- --check
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
npm ci && npm run check && npm audit
```

Before the TypeScript checks, build the runtimes and the SDK. `npm run check` runs the tests
before its own build step, and some Windows tests run the compiled SDK:

```bash
npm run build:node && npm run build:wasm && npm run build
npm run test:package && npm run test:native-packages && npm run test:browser
```

Outside Linux, set `CHROME` to a Chromium-based browser for the browser tests. The workflow,
including the expected refusal of `npm pack` with a local integrity manifest, is in
[docs/native-integrity.md](docs/native-integrity.md).

## Native addon integrity

- Never commit `sdk/typescript/native-integrity.json`, built addons or WebAssembly artifacts.
- Never edit a manifest by hand. `npm run build:node` writes the local one, and
  `scripts/native-manifest.mjs` generates a release one from explicit artifact files.
- Pack local builds only with `npm run pack:private-test`.
- Changes to the native loader or to these scripts must keep the order "verify, then load" and
  must add tests showing that the loader is not reached after a refusal.

## Conventions

- `unsafe` Rust is forbidden by the workspace lints.
- Shared crate versions live in `[workspace.dependencies]`.
- npm development dependencies are pinned to exact versions.
- GitHub Actions are pinned to full commit SHAs.
- Adding an algorithm means updating the Rust registry, the TypeScript registry
  and `tests/fixtures/algorithms.tsv` together.

## New dependencies

State why it is needed, its license, maintenance status and, for anything
cryptographic, its audit history and test-vector coverage.
