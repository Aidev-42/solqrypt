# ADR 0006: Node.js and WebAssembly runtimes

Date: 2026-12-06. Status: proposed (Milestone 2 review).

## Decision

- One shared Rust facade (`solqrypt-runtime`) is the only place where operations,
  handles and error codes are defined. The Node.js and WebAssembly crates are thin
  adapters over it.
- The TypeScript SDK has no cryptography. `@solqrypt/sdk/node` and `@solqrypt/sdk/wasm`
  are separate entry points; only the Node.js one imports Node.js built-ins.
- The ML-KEM-768 private key is the 64-byte seed. The 2400-byte expanded key is
  informational. Keystore v1 is unchanged and pinned by regression vectors.
- Shared secrets are explicit objects with `expose()` and `destroy()`; the copies this
  creates are documented, and complete zeroization is not claimed.
- `unsafe_code = "deny"` applies only to `packages/node`, because napi-derive output
  conflicts with `forbid`. Scripts enforce the exception.
- Behaviour is specified once, as runtime-neutral conformance cases, and run against
  the native addon, WebAssembly under Node.js, and WebAssembly in Chrome. Interoperability
  is tested in both directions.

## Consequences

- Two new build artifacts that are generated, not committed.
- napi adds a dependency tree (MSRV 1.88) and an ISC-licensed transitive crate.
- The WebAssembly build depends on a `wasm-bindgen` CLI that must match the library.
- ML-DSA-44 and SLH-DSA remain outside this milestone.
