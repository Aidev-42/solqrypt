# Runtimes: Node.js and WebAssembly

Status: experimental private Preview 2 preparation.

M6.6 accepted offline runtime and packaging validation for
`0.1.0-preview.1`. The current `0.1.0-preview.2` candidate requires fresh
builds and acceptance; its publication remains unauthorized.
Historical results below refer to their named milestones and hosts.

SolQrypt has not been independently security-audited.
The algorithms follow FIPS 203, 204 and 205; SolQrypt is not
FIPS validated or certified and does not provide post-quantum
protection for Solana accounts or wallets.

SolQrypt performs all cryptography in the Rust core. The TypeScript SDK contains no
cryptographic implementation. It reaches the Rust core through one of two bindings
that expose the same interface:

```text
 @solqrypt/sdk -- Backend --+-- @solqrypt/sdk/node --> packages/node (napi) ------------+
 (TypeScript)               |                                                          |
                            +-- @solqrypt/sdk/wasm --> packages/wasm (wasm-bindgen) ---+
                                                                                       |
                                                                                       v
                                    packages/runtime --> backends + keystore --> core
```

| Crate                    | Role                                                   | Unsafe code       |
| ------------------------ | ------------------------------------------------------ | ----------------- |
| `solqrypt-runtime`       | Shared facade: handles, stable error codes, operations | `forbid`          |
| `solqrypt-node`          | Node-API adapter (napi). No cryptographic logic.       | `deny`, see below |
| `solqrypt-wasm`          | wasm-bindgen adapter. No cryptographic logic.          | `forbid`          |
| core, backends, keystore | Unchanged cryptography and formats                     | `forbid`          |

## Developer preview boundary

M6.6 validated offline installations on Linux x64 glibc and
Windows x64 MSVC, including automatic native package selection,
WASM-only installations and Registry consumers.

The validation used Node.js 26.14.0 on Linux and 26.15.1 on Windows,
with npm 11.21.3. Microsoft Edge was used for the final Windows
browser checks. This does not establish support across every
declared Node.js version, browser, bundler or operating system.

The SDK and Registry target version is `0.1.0-preview.2`.
The public preview packaging command stages the exact optional
native dependencies without modifying the source SDK manifest.
Local test archives remain private and use local integrity manifests.

See [Developer Quick Start](developer-quickstart.md) and
[Public Preview Packaging](public-preview-packaging.md).

M6.3 private bundle evidence remains historical.
HOLD DEVNET remains active.

## Capability levels

`backend.capabilities()` reports, per algorithm, four nested levels:

1. **known**: the algorithm has a registry entry;
2. **implemented**: the SDK ships an implementation (ML-DSA-44, ML-DSA-65, ML-KEM-768 and the 12 SLH-DSA variants of FIPS 205);
3. **available**: the loaded artifact has a backend linked for it;
4. **runtimeSupported**: a real round trip succeeded on this host (randomness,
   key generation, sign/verify or encapsulate/decapsulate). It is computed once
   and cached.

Preview 1 implements 14 registry entries. M8.9 accepted private artifacts with
ML-DSA-44 as a fifteenth entry. Fresh Preview 2 artifacts remain pending. "Implemented" describes software support in
this repository; it is not a FIPS validation or certification. Algorithms outside the
registry, such as ML-DSA-87, are not implemented, and asking for one fails with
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
npm run build:node      # native addon (Rust toolchain from rust-toolchain.toml) and local integrity manifest
npm run build:wasm      # WebAssembly module and glue
npm run build           # SDK to sdk/typescript/dist/; needed before npm test
npm test                # unit, conformance, interoperability (Node.js)
npm run test:browser    # conformance and interoperability in a Chromium-based browser
```

`npm run build:node` also writes `sdk/typescript/native-integrity.json`, a `local` integrity
manifest that pins the addon it just built. The Node.js entry point loads an addon only after
checking it against that manifest. See [native-integrity.md](native-integrity.md) for the trust
model, its limits and the development and release workflows.

`build:wasm` needs the `wasm32-unknown-unknown` target and a `wasm-bindgen` command line
whose version equals the pinned library (`=0.2.130`); the script checks this. Generated
files go to `sdk/typescript/native/` and `sdk/typescript/wasm/` and are not committed.

On a Rust host that links with MSVC (`*-windows-msvc`), a release `build:node` runs
`cargo rustc -p solqrypt-node --locked --release -- -C link-arg=/Brepro`. The linker option
reaches only the addon crate, not its dependencies, and is not added to `RUSTFLAGS`. With it,
the PE timestamp and the debug-directory fields are derived from the content rather than the
link time, and the PE carries a REPRO debug entry. On one Windows x64 machine, two clean builds
in different directories with the same toolchain produced byte-identical addons with the
option and different ones without it. Nothing more is claimed: other machines, toolchain
versions and Visual Studio versions were not tested. Debug builds, other hosts
(`*-windows-gnu`, Linux, macOS) and the WebAssembly build are unchanged. If the host cannot be
read from `rustc -vV` on Windows, the build stops instead of continuing without the option.

`build:node` builds the addon for the Rust host only. A Cargo build target set with
`CARGO_BUILD_TARGET`, or with `build.target` in a Cargo configuration file (the repository, its
parent directories or `CARGO_HOME`), is refused before anything is built, on every platform,
even when it names the host. Such a setting makes Cargo write the addon to
`target/<triple>/<profile>/`, so the script would otherwise copy a stale file from
`target/<profile>/`. The check is textual and errs on the side of refusing; `target-dir` and
`[target.<triple>]` tables are allowed. For the same reason, a Windows release build refuses a
compiler override (`RUSTC`, `CARGO_BUILD_RUSTC` or `build.rustc`). The host it reads from
`rustc -vV` must be the host of the compiler Cargo uses. The settings are never overridden:
remove them for the build, or select the toolchain with rustup. Cross-compiling the addon is
not supported by this script. `build:wasm` passes `--target wasm32-unknown-unknown` itself and
is unaffected.

On Linux, a release `build:node` needs GNU strip from GNU binutils on `PATH` (Debian and Ubuntu:
the `binutils` package). It writes the addon with `strip --strip-all -o <destination>.partial`
from Cargo's output, then renames the result to the destination. This removes the static symbol
table (`.symtab`, `.strtab`) and keeps `.comment`. Cargo's own output is left as built.
Measured on one Linux x64 machine (binutils 2.42), the executable code, read-only data, dynamic
symbol table and `napi_register_module_v1` were byte-identical before and after stripping. Only
the ELF header fields that describe the section-header table changed. If `strip` is missing,
or its `--version` does not start with "GNU strip", the build stops before Cargo runs. Other
strip programs are not used, and there is no fallback to an unstripped addon. Before a Linux
release build starts, any addon already at the destination is moved to
`target/solqrypt-previous-addon/`, outside the SDK. If the build then fails for any reason, the
destination stays empty and the error says where the previous addon is. An old binary is
therefore never left where the SDK and the platform packages take it from. Debug builds, other
platforms and the WebAssembly build are not stripped. No minimum binutils version is claimed:
another version may produce a file with a different hash.

`test:browser` needs a system Chrome or compatible Chromium executable and fails if it is missing. Only
standard Linux locations are searched: elsewhere, including Windows, set `CHROME` to the executable (for
example Microsoft Edge or Brave); `test:package` uses the same variable. It runs the shared conformance cases inside the page, then exchanges keys,
signatures, ciphertexts and Keystore files with the Node.js addon in both directions.
Only digests of shared secrets are compared.

## Package layout (Milestones 4.1.1, 4.1.2 and 4.1.3)

`@solqrypt/sdk` has a public preview packaging workflow, but Preview 2 npm publication remains pending. Private test archives remain separate. Its package layout is:

| Subpath                     | Target                                                   | Notes                                                  |
| --------------------------- | -------------------------------------------------------- | ------------------------------------------------------ |
| `@solqrypt/sdk`             | `dist/index.js`                                          | Registry, errors, validation. No runtime code.         |
| `@solqrypt/sdk/node`        | `dist/node.js`                                           | Only under the `node` export condition.                |
| `@solqrypt/sdk/wasm`        | `dist/wasm.js`                                           | `loadWasmBackend`. Imports nothing from Node.js.       |
| `@solqrypt/sdk/wasm/glue`   | `wasm/solqrypt_wasm.js`, types in `types/wasm-glue.d.ts` | JavaScript glue generated by `wasm-bindgen`.           |
| `@solqrypt/sdk/wasm/module` | `wasm/solqrypt_wasm_bg.wasm`                             | The compiled module, to be read or fetched by the app. |

- The package is ESM only. There is no `require` condition and CommonJS is not supported.
- `@solqrypt/sdk/node` has no `default` condition, so a bundler that targets a browser
  does not silently include the Node.js entry. The Node.js entry is the only module that
  imports Node.js built-ins.
- The declarations do not need the DOM library or the Node.js type definitions. The
  declarations that `wasm-bindgen` generates do reference DOM types, so they are not
  packed; `types/wasm-glue.d.ts` describes the same functions with the types of
  `@solqrypt/sdk/wasm`.
- `npm pack` runs `scripts/check-package-artifacts.mjs` (`prepack`), which fails unless
  `dist/` and the generated `wasm/` files exist and `native-integrity.json` is a valid
  **release** integrity manifest for the exact SDK version. Build with `npm run build` and
  `npm run build:wasm` first. The local manifest that `npm run build:node` writes is refused
  here; a local build is packed only through the private test-packing workflow
  (`scripts/private-test-pack.mjs`, used by `test:package` and `test:native-packages`).
  `prepack` guards the documented workflow; it is not an unbypassable boundary, because npm
  skips it with `--ignore-scripts`.
- The SDK package does **not** contain the native addon: `native/` is not packed.
  The source SDK manifest declares no optional native dependencies.
  The public preview packaging workflow adds both exact native package
  versions to the staged SDK manifest. No installation lifecycle scripts
  are introduced.

- The package ships the repository's MIT `LICENSE` (a byte-identical copy, checked by the tests) and its own `README.md`.
  `npm run test:package` packs the SDK, installs the real tarball into a clean project and runs Node.js, TypeScript
  and Chrome consumers against it (run `npm run build` and `npm run build:wasm` first). No bundler is exercised.
- `WasmCompiledModule` is a weak structural type, so it needs neither the DOM nor Node.js type packages. It accepts a
  `WebAssembly.Module` and rejects unrelated objects; both directions are covered by consumer compilation tests.
- The `.wasm` artifact must come from the standard `wasm32-unknown-unknown` build (`npm run build:wasm`) before any
  release. A build made with `-Zbuild-std` or `RUSTC_BOOTSTRAP=1` is a local workaround and is not a release artifact.

| Item                                                                                                                 | Status                                                                     |
| -------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Export map, DOM-free declarations, packed file list, WebAssembly backend from packed files                           | Implemented and tested (Linux x64 glibc; Windows x64, see below)           |
| Packed tarball installed into a clean project and used from a browser through an import map (`npm run test:package`) | Implemented and tested (Chrome 158 on Linux x64; Brave 159 on Windows x64) |
| `./wasm/module` URL resolution in a bundler                                                                          | Implemented, not tested                                                    |
| Browser run through the repository's own Chrome harness (not through the packed package)                             | Implemented and tested                                                     |
| Native addon from locally generated platform packages (`npm run test:native-packages`)                               | Implemented and tested (Linux x64 glibc; Windows x64 MSVC, see below)      |
| Publishing the SDK or the platform packages to npm                                                                   | Prepared and validated offline; publication pending                        |
| CommonJS                                                                                                             | Unsupported                                                                |

### Verification results

Results are listed by where they were obtained. Local counts and GitHub Actions
results are different measurements and are not interchangeable.

#### GitHub Actions

Commit `97e0dcb126ef00d62d6bb44a75cfcc7b40002990` on the `milestone-3.2-slh-dsa`
branch. The maintainer verified that all four workflows succeeded; this repository
cannot re-observe a GitHub Actions run.

- Rust: all jobs passed, including `test-fast` (debug build, every package except
  `solqrypt-runtime` and `solqrypt-backend-fips205`) and `test-crypto` (release build of
  those two packages).
- TypeScript: the checks passed on Node.js 22 and Node.js 24.
- Runtimes: `node-and-browser` passed. It builds the standard `wasm32-unknown-unknown`
  target (no `-Zbuild-std` and no `RUSTC_BOOTSTRAP`) and runs the browser tests in Chrome.
- Security: `cargo-deny` and `npm-audit` passed.

This document records no CI test counts or durations, because none were observed here.

### Native platform packages (Milestone 4.1.3)

The native addon is distributed as one package per supported platform, generated from an already compiled addon. Local test packages are private. The public preview packaging workflow generates public release candidates with release integrity manifests. Publication is pending. Installing one compiles nothing and runs no script.

| Package                               | Platform                                      | Status                                                                                                                                                                       |
| ------------------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@solqrypt/sdk-native-linux-x64-gnu`  | Linux x64, glibc                              | Implemented. Generated, installed and loaded from tarballs on Linux x64 (glibc), Node.js 22.                                                                                 |
| `@solqrypt/sdk-native-win32-x64-msvc` | Windows x64                                   | Implemented. Generated, installed and loaded from tarballs on one Windows x64 test machine (Node.js 26.14.0), as reported by the maintainer. See "Windows x64 verification". |
| any other platform                    | macOS, Linux musl, arm64, ia32, other systems | **Unsupported.** No package exists; `loadNodeBackend()` fails with `RUNTIME_UNAVAILABLE`.                                                                                    |

Generate a package with
`node scripts/make-platform-package.mjs --addon ADDON_FILE --manifest sdk/typescript/native-integrity.json --out OUTPUT_DIRECTORY`
(replace the uppercase names with paths) after `npm run build:node`, which writes the local integrity manifest. The command refuses an
addon of the wrong binary format, a non-empty output directory, and an addon whose size and
SHA-256 differ from the manifest entry of its target; `--release` also requires a release
manifest. A package made from a local manifest is a private test package (its README says so). `npm run test:native-packages` generates the package of the current
host, packs it and the SDK, installs both tarballs into a clean project and runs the checks
below (it needs `npm run build`, `npm run build:wasm` and `npm run build:node` first).

`loadNodeBackend()` looks for the addon in this order and stops at the first match:

1. `options.addonPath`, if given. No other location is tried when it is wrong. A relative path is
   resolved against `process.cwd()` (not against the SDK); an empty or non-string value is
   rejected. Error messages give the resolved absolute path.
2. The installed platform package of the host, found by Node.js module resolution from the SDK.
   The package name comes from a fixed table, never from the environment. The package is used only
   if its name, `os`, `cpu` and SolQrypt marker match the host and the addon file
   (`solqrypt-node.node`, a constant) exists next to its `package.json`, and both its `version` and
   the `solqrypt.sdkVersion` recorded in its marker equal the version of the SDK. A package that is
   installed but does not match is an error: it is not skipped. The package counts as absent only
   when no entry of its name exists in any directory that Node.js's resolver searches; an
   incomplete package (for example a directory without `package.json`, or a broken link) is
   refused.
3. The development build `native/solqrypt-node.<platform>-<arch>.node` made by `npm run build:node`,
   only when the SDK's integrity manifest is a `local` one (a released SDK never uses it).

Version consistency is exact: the SDK, its platform package and the addon are released together,
so no version range is accepted. After the addon file is loaded, whatever its source (platform
package, development build or explicit `addonPath`), `nativeVersion()` must return exactly the SDK
version; otherwise the call rejects with `RUNTIME_UNAVAILABLE`. There is no option or environment
variable to skip this check. It detects a mismatched build; it is **not** an integrity check: the
addon's code runs when the file is loaded, before its version can be read, so a malicious binary is
not stopped by it.

Before any of these files is loaded, its size and SHA-256 must equal the entry for the running host
in the SDK's own `native-integrity.json`, whatever its source; an explicit `addonPath` must be the
pinned file as well. On Windows the addon's directory must also pass a directory check (no DLLs; a
platform package contains exactly its four files). Verification runs on every call and every
failure is `RUNTIME_UNAVAILABLE`, without trying another source. Verification is not atomic with
loading and does not make loading tamper-proof. The trust model and its residual limitations
(non-atomic loading, module and loader caching, Windows DLL resolution, the SDK as trust anchor)
are in [native-integrity.md](native-integrity.md).

If nothing is found, or the host is unsupported, the call rejects with `RUNTIME_UNAVAILABLE` and
an explicit message. It never falls back to WebAssembly, never compiles anything and reads no
environment variable. On Linux the C library is detected explicitly (glibc or musl) from the
Node.js diagnostic report; musl and an undetermined library are refused. The generated manifests
have `os` and `cpu` but no `libc` field, and npm's `libc` field is not used for selection.

The source SDK manifest intentionally contains no optional native
dependencies. Public preview packaging adds the exact version of both
supported native packages to the staged SDK manifest.

#### Installing verified private test archives

The private SDK and matching native platform archives must be produced
using the local integrity manifest and installed together from verified
local files. Do not mix private local artifacts with public release
artifacts.

The public preview workflow and its required inputs are documented in
[Public Preview Packaging](public-preview-packaging.md).

Without a matching native package, `loadNodeBackend()` rejects with
`RUNTIME_UNAVAILABLE`. It does not silently select WebAssembly.
Select `loadWasmBackend()` explicitly for WASM-only installations.

Public registry installation remains pending separate authorization.

#### Linux glibc and musl

- Only glibc is supported. A musl host (for example Alpine) is detected and refused.
- Minimum glibc: the dynamic symbol table of the addon built for this review (on Ubuntu 24.04,
  glibc 2.39, Rust 1.97.0) requires symbol versions up to `GLIBC_2.34`, so glibc 2.34 or newer is
  needed. This was read from that one binary with `objdump -T`; it was not tested on any other
  distribution, and a binary built elsewhere can need a different version.

#### Windows MSVC

The Windows package targets `x86_64-pc-windows-msvc` (`win32-x64-msvc`). The accepted addon
imports `VCRUNTIME140.dll` (the Visual C++ runtime) and Universal C runtime API sets
(`api-ms-win-crt-*`), besides system DLLs; the release packaging check requires exactly this
import set (see [native-integrity.md](native-integrity.md)). On the maintainer's machine the
Visual C++ x64 runtime 14.51.36247 was installed and `VCRUNTIME140.dll` was present in System32.
A clean machine without that runtime was not tested.

Not verified for native packages: the glibc requirement on any distribution other than the build
host, Windows on any machine other than the one tested (including a clean machine without
development tools, so the Visual C++ runtime dependency is untested), macOS, musl, other
architectures, Node.js versions other than those recorded in the historical and M6.6 validation evidence, and any bundler.
This is experimental software that has not been independently audited and is not FIPS validated.

#### Native integrity, Milestone 4.2.1b

Functional and regression results; they are not an independent security audit.

Windows x64, reported by the maintainer (one machine, Node.js 26.14.0, Microsoft Edge
159.0.4402.72, Windows PowerShell 5.1), for phase 3 revision 3 with the Windows test correction:
`npm test` 699 passed and 63 skipped, `npm run test:package` 27 passed, `npm run
test:native-packages` 30 passed, `npm run test:browser` 26 passed (782 passed, 63 skipped, 0
failed). Format, lint, typecheck and `git diff --check` passed, the import table of the real
Windows addon matched the allowlist, and release packaging refused the local manifest. The
skipped tests include the Linux-only FIFO and file-system tests and the replacement-after-load
test, which this machine's Windows refused to perform. These results were not produced in the
author's review environment.

Linux x64 (glibc), in the author's review environment, Node.js 22.23.5 and 24.22.3: the counts are
recorded in the milestone's delivery report; the same four suites passed on both Node.js versions.

#### Windows x64 verification (reported by the maintainer)

Run by the maintainer on one Windows 11 x64 machine, for Milestones 4.1.1, 4.1.2 and 4.1.3. These
results were not produced in this review environment. The exact commit was not recorded here. They
describe that machine only: they are not evidence about other Windows versions, other machines or
a clean machine.

- Toolchain: Rust 1.97.0, Node.js 26.14.0, npm 11.8.0, Brave Browser 159.1.101.66.
- The standard `wasm32-unknown-unknown` build (`npm run build:wasm`) succeeded, as did
  `npm ci` (0 reported vulnerabilities), `npm run build:node` and `npm run build`.
- `npm test`: 157 passed, 0 failed.
- `npm run test:package`: 24 passed, 0 failed. The installed tarball declarations compiled
  without the DOM or Node.js type packages and with `skipLibCheck=false`.
- `npm run test:native-packages`: 12 passed, 0 failed. The SDK tarball and the
  `@solqrypt/sdk-native-win32-x64-msvc` tarball installed together offline, and
  `loadNodeBackend()` loaded the native backend from the installed platform package without an
  explicit path. ML-DSA-65 key generation, signing and verification succeeded. Without the
  platform package, `loadNodeBackend()` rejected with `RUNTIME_UNAVAILABLE`. An explicit
  `addonPath` was honoured, and a platform package with mismatched metadata was refused.
- `npm run format:check`, `npm run typecheck` and `git diff --check` passed. `npm run lint`
  passed after a local, untracked diagnostic file (`tar-diagnostic.mjs`) was moved out of the
  repository; that file is not part of this change.
- Brave ran the WebAssembly backend from the installed package: ML-DSA-65 key generation, signing
  and verification succeeded and a modified message was rejected. The browser loaded no Node.js
  entry point or built-in and requested nothing outside the installed package.

Not verified: macOS, Windows CPU architectures other than x64, other Windows versions, a clean
Windows machine (the Visual C++ runtime dependency of the addon is untested), Firefox, Safari, and
loading `./wasm/module` through a bundler (the browser tests use a native import map).

The historical packages described in this verification subsection were private and unpublished. M6.6 subsequently accepted public preview packaging offline; Preview 2 npm publication remains pending. This is not a security
audit and not a FIPS validation or certification, and the project is not production-ready.

#### Local review

Run in a Linux container with Rust 1.97.0 before the commit above:

- Rust workspace tests: 122 passed (85 in `test-fast` and 37 in `test-crypto`).
- TypeScript SDK tests, native addon and WebAssembly under Node.js: 109 passed.
- Browser conformance and interoperability: 26 passed in headless Chrome 158, including
  interoperability with the Node.js native addon. The WebAssembly module used for these
  local runs was built with a non-standard `-Zbuild-std` toolchain because the standard
  target could not be installed in that container; it is not evidence about the standard
  build, which is covered by the Runtimes workflow above.

#### Test duration

The runtime and FIPS 205 tests generate keys and sign with all 12 SLH-DSA variants.
The runtime test binary alone took about 20 minutes in a debug build and about 20 seconds
in a release build, so CI runs these tests in release mode (`overflow-checks` stay
enabled). No test is skipped or reduced.

A passing test suite is not a security audit and not a FIPS validation or certification.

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
