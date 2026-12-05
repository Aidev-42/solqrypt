# ADR 0003: TypeScript SDK

Date: 2026-12-04. Status: accepted.

## Decision

- ESM only, one export entry point, strict compiler settings.
- No cryptography in TypeScript; operations will come from the Rust core.
- The binding technology is not chosen yet. `Backend` is the seam.
- Private keys are opaque handles so key bytes can stay in Rust-owned memory.
- A shared fixture checks the registry against the Rust one.
- TypeScript is held at 6.0.3: `typescript-eslint` 8.74.0 declares support for
  versions below 6.1.0 only. Revisit when it supports TypeScript 7.

## Consequences

Registry data is duplicated until bindings exist.
