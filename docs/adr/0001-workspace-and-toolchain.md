# ADR 0001: Workspace layout and toolchain

Date: 2026-12-04. Status: accepted.

## Decision

- One repository with a Cargo workspace (`packages/*`) and an npm workspace (`sdk/typescript`).
- Rust pinned to 1.97.0, edition 2024, resolver 3. Lockfiles committed.
- Lints defined once at workspace level; `unsafe_code` forbidden; CI denies warnings.
- Shared dependency versions in `[workspace.dependencies]`.
- Crates are `publish = false` and the npm package is `private` until a release is decided.
- `programs/quantum-verifier` is not a workspace member until it contains a program;
  on-chain builds will need their own toolchain constraints.

## Consequences

Toolchain upgrades are explicit changes. The pin has to be maintained by hand.
