# Runtimes: Node.js and WebAssembly

Status: Milestone 2, under review. Not audited.

SolQrypt performs all cryptography in the Rust core. The TypeScript SDK contains no
cryptographic implementation. It reaches the Rust core through one of two bindings
that expose the same interface:

```text
 @solqrypt/sdk ── Backend ──┬── @solqrypt/sdk/node ──▶ packages/node (napi) ──┐
 (TypeScript)               └── @solqrypt/sdk/wasm ──▶ packages/wasm (wasm-bindgen) ──┤
                                                                                 ▼
                                    packages/runtime ──▶ backends + keystore ──▶ core
```

| Crate                    | Role                                                   | Unsafe code       |
| ------------------------ | ------------------------------------------------------ | ----------------- |
| `solqrypt-runtime`       | Shared facade: handles, stable error codes, operations | `forbid`          |
| `solqrypt-node`          | Node-API adapter (napi). No cryptographic logic.       | `deny`, see below |
| `solqrypt-wasm`          | wasm-bindgen adapter. No cryptographic logic.          | `forbid`          |
| core, backends, keystore | Unchanged cryptography and formats                     | `forbid`          |

## Capability levels

`backend.capabilities()` reports, per algorithm, four nested levels:

1. **known**: the algorithm has a registry entry;
2. **implemented**: the SDK ships an implementation (ML-DSA-65, ML-KEM-768 and the 12 SLH-DSA variants of FIPS 205);
3. **available**: the loaded artifact has a backend linked for it;
4. **runtimeSupported**: a real round trip succeeded on this host (randomness,
   key generation, sign/verify or encapsulate/decapsulate). It is computed once
   and cached.

All 14 registry entries are implemented. "Implemented" describes software support in
this repository; it is not a FIPS validation or certification. Algorithms outside the
registry, such as ML-DSA-44, are not implemented, and asking for one fails with
`UNKNOWN_ALGORITHM` or `ALGORITHM_NOT_IMPLEMENTED`; there is no fallback to another
algorithm.

## ML-KEM-768 private key formats

| Format                 | Size       | Role                                                                   |
| ---------------------- | ---------- | ---------------------------------------------------------------------- |
| Seed (`d \|\| z`)      | 64 bytes   | **Canonical.** What `export`, `import` and Keystore v1 use.            |
| Expanded decapsulation | 2400 bytes | Informational only (`expandedPrivateKey`). Never imported or exported. |

The existing backend stores the 64-byte seed, and Keystore v1 files contain it. Passing
2400 bytes to import fails with `INVALID_LENGTH`. Regression tests pin this, and
`packages/keystore/tests/fixtures/keystore-v1/` holds files written by the code that
existed before Milestone 2; every runtime must open them.

## Handles and shared secrets

- A private key is an opaque `PrivateKeyHandle`. Its bytes cannot be read. Call
  `destroy()` explicitly; garbage collection gives no deterministic cleanup. A
  destroyed handle fails with `HANDLE_DESTROYED`.
- A handle belongs to the backend that created it (`FOREIGN_HANDLE` otherwise).
- A KEM shared secret is a `SharedSecret` with explicit `expose()` and `destroy()`.
  **Every `expose()` creates an additional copy in JavaScript memory.** `destroy()`
  zeroes the Rust-side secret and the copies still reachable from the SDK, but
  complete erasure cannot be guaranteed: the JavaScript engine may have moved or
  duplicated bytes (garbage collection, JIT), and WebAssembly linear memory is never
  returned to the host. Never log or persist shared secrets.
- Passwords are byte arrays so that callers can wipe them. The SDK keeps no reference.

## Keystore

The Keystore v1 format is unchanged (Argon2id 64 MiB, t=3, p=1; AES-256-GCM). It is
identical in every runtime. Key derivation takes noticeable time and 64 MiB of memory:
in a browser, call `seal` and `open` from a Web Worker.

`peekAlgorithm` reads the algorithm from the header without a password. The result is a
routing hint and is **not authenticated**; `open` authenticates it. A wrong password and
a modified file both fail with `KEYSTORE_AUTHENTICATION_FAILED`.

## Randomness

Randomness always comes from the operating system or the browser:
`getrandom` in the Node.js addon, `crypto.getRandomValues` in WebAssembly. There is no
fallback. If the source is missing, key generation fails and `capabilities()` reports the
algorithm as not runtime-supported. The WebAssembly crate enables the `getrandom`
JavaScript backends only for `wasm32-unknown-unknown`, for both `getrandom` 0.2
(feature `js`) and 0.4 (feature `wasm_js`).

## Errors

Errors carry a stable code (for example `INVALID_LENGTH`, `VERIFICATION_FAILED`,
`HANDLE_DESTROYED`, `KEYSTORE_AUTHENTICATION_FAILED`, `RUNTIME_UNAVAILABLE`). Messages
never contain passwords, keys, seeds or shared secrets. Errors of unknown origin are
reported as a generic `BACKEND` error without the original text.

## Node.js addon and `unsafe_code`

The workspace forbids unsafe code. `forbid` cannot be overridden, and the `#[napi]`
macros expand to code containing `#[allow(unsafe_code)]`, which `forbid` rejects (E0453).
Therefore `packages/node` alone uses `unsafe_code = "deny"` and a copy of the workspace
lint tables. Handwritten `unsafe` is still an error there, and none exists.
Two scripts enforce this:

- `scripts/check-unsafe.sh`: no handwritten `unsafe` anywhere under `packages/`;
- `scripts/check-lint-parity.sh`: every crate inherits the workspace lints, except the
  documented exception, whose tables must equal the workspace ones apart from that line.

## Building and testing

```sh
npm run build:node      # native addon (Rust toolchain from rust-toolchain.toml)
npm run build:wasm      # WebAssembly module and glue
npm test                # unit, conformance, interoperability (Node.js)
npm run test:browser    # conformance and interoperability in a Chromium-based browser
```

`build:wasm` needs the `wasm32-unknown-unknown` target and a `wasm-bindgen` command line
whose version equals the pinned library (`=0.2.130`); the script checks this. Generated
files go to `sdk/typescript/native/` and `sdk/typescript/wasm/` and are not committed.

`test:browser` needs a system Chrome or compatible Chromium executable (set `CHROME` to override) and fails if it is
missing. It runs the shared conformance cases inside the page, then exchanges keys,
signatures, ciphertexts and Keystore files with the Node.js addon in both directions.
Only digests of shared secrets are compared.

### Verification results (local review)

The standard `wasm32-unknown-unknown` release build completed successfully
with Rust 1.97.0. No `-Zbuild-std` or `RUSTC_BOOTSTRAP` workaround was used.

The browser conformance and interoperability suite passed 24/24 tests
in Microsoft Edge 158 (Chromium, headless), including Node.js native
addon interoperability.

The Milestone 2 GitHub Actions workflow has not yet been executed.
Its CI status remains pending.

## Dependencies added in Milestone 2

| Crate                   | Version           | License           | MSRV | Used by         |
| ----------------------- | ----------------- | ----------------- | ---- | --------------- |
| wasm-bindgen, js-sys    | 0.2.130 / 0.3.107 | MIT OR Apache-2.0 | 1.81 | `solqrypt-wasm` |
| napi                    | 3.16.3            | MIT               | 1.88 | `solqrypt-node` |
| napi-derive             | 3.7.2             | MIT               | 1.88 | `solqrypt-node` |
| napi-build              | 2.7.0             | MIT               | 1.88 | `solqrypt-node` |
| libloading (transitive) | 0.9.1             | ISC               |      | via napi-sys    |

`cargo deny --all-features --locked check` passed with no advisories. `npm audit --audit-level=moderate` reported zero vulnerabilities. `cargo audit` was not run.
`deny.toml` gained one narrow license exception for `libloading` (ISC). The maintainer
must confirm it.
