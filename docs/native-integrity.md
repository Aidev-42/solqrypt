# Native addon integrity

Status: Milestone 4.2.1b. Experimental and **not independently security-audited**. This
document describes how `@solqrypt/sdk/node` checks the native addon before loading it, what that
check relies on, and what it does not protect against. It is not a security certification, and
nothing here makes the SDK production-ready. The checks are functional and regression tested.
They have not been reviewed by an independent security auditor.

The native addon is compiled Rust code that runs inside the Node.js process with the process's
full privileges as soon as it is loaded. The integrity check exists so that the SDK loads only
the addon file that its own release (or, for a developer, its own local build) pinned. It does not
make native loading safe against an attacker who can already change the SDK, the process or the
host.

## 1. Trust model

| Element                                         | What the SDK does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SDK-owned manifest                              | `native-integrity.json`, located next to the SDK's own `package.json`, is the **only** source of expected digests. Nothing else can authorize an addon: not a platform package, an environment variable, a file in the working directory, a caller option or other configuration.                                                                                                                                                                                                                                                                                                                                                                 |
| Strict canonical JSON                           | The manifest is read with a bounded, non-blocking read (at most 16,384 bytes) and must be byte-identical to its canonical serialization: no BOM, valid UTF-8, fixed key order, no unknown or duplicate keys, two-space indentation, LF line endings, one final newline. Anything else is refused. The manifest is never generated, repaired or rewritten at run time.                                                                                                                                                                                                                                                                             |
| Exact SDK version binding                       | `sdkVersion` must equal the running SDK's version exactly. A manifest for another version is refused.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Host and target binding                         | The entry is chosen from the actual host: `process.platform`, `process.arch` and, on Linux, the C library from Node.js's diagnostic report. Supported targets are `linux-x64-gnu` and `win32-x64-msvc`. Linux musl, an undetermined C library and every other platform are refused. This holds for an explicit `addonPath` too: a file pinned for another target is never accepted.                                                                                                                                                                                                                                                               |
| Local and release channels                      | A `release` manifest pins every supported target and is the only kind that release packaging (`npm pack`, through `prepack`) accepts. A `local` manifest pins exactly one target. It is written by `npm run build:node` for a developer's own build, and only a local manifest allows the development-build fallback.                                                                                                                                                                                                                                                                                                                             |
| SHA-256 and exact size                          | The addon file must be a regular file with exactly the pinned size. The size is checked on the opened descriptor before any byte is read. The SHA-256 of the bytes actually read must equal the pinned digest. Artifacts above 64 MiB are never pinned.                                                                                                                                                                                                                                                                                                                                                                                           |
| Platform package metadata as secondary evidence | An installed platform package must match the host (`name`, `os`, `cpu`, SolQrypt marker) and the SDK version exactly. A present `solqrypt.addonSha256` must equal the manifest digest, and it is compared only **after** the file itself matched, so it never authorizes anything. `solqrypt.integrityChannel` is informational only.                                                                                                                                                                                                                                                                                                             |
| Verification before native loading              | `createRequire(...)` is called only after every check above has passed, and only with the canonical (real) path of the verified file.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| No fallback after an integrity failure          | Any failure is `RUNTIME_UNAVAILABLE`, and no other source or location is tried. A platform package that is present but broken, incomplete or tampered is refused, never skipped. An invalid explicit `addonPath` never leads to another source. There is no fallback to WebAssembly.                                                                                                                                                                                                                                                                                                                                                              |
| Windows directory restrictions                  | On Windows, the canonical directory of the addon is listed before loading, because the Windows loader searches the addon's own directory for its DLL dependencies. Any `.dll` entry is refused, for every source. A platform package directory must contain exactly `package.json`, `solqrypt-node.node`, `LICENSE` and `README.md`, all regular files: none missing, nothing else, no subdirectories, no links or junctions. A development directory may contain only `solqrypt-node.<platform>-<arch>.node` files. Next to an explicit `addonPath`, unrelated non-DLL files are allowed. If the directory cannot be listed, loading is refused. |
| Windows PE import allowlist                     | When a Windows **release** platform package is generated, the addon's import table, including delay-load imports, must equal the approved set exactly. The six approved non-API-set DLLs are `kernel32.dll`, `ntdll.dll`, `advapi32.dll`, `bcrypt.dll`, `bcryptprimitives.dll` and `vcruntime140.dll`; the accepted API-set imports are the four `api-ms-win-*` names of the accepted artifact. This is a packaging check (`scripts/pe-imports.mjs`), not a run-time check.                                                                                                                                                                       |
| Native version after loading                    | After loading, `nativeVersion()` must return exactly the SDK version, otherwise `RUNTIME_UNAVAILABLE`. This detects a mismatched build; it is not an integrity check, because the addon's code has already run.                                                                                                                                                                                                                                                                                                                                                                                                                                   |

### Sources and order

`loadNodeBackend()` takes exactly one source:

1. `options.addonPath`, if given. A relative path is resolved against `process.cwd()`. An empty or
   non-string value is rejected.
2. Otherwise, the installed platform package of the host, found from the SDK the way Node.js's
   resolver finds packages. The package counts as absent only if no entry of its name exists in any
   directory that the resolver searches. If an entry exists, it must be a directory (links are
   followed) whose `package.json` is a regular file of at most 65,536 bytes, and the resolver must
   resolve the package to that same file. Otherwise the package is refused. These checks happen
   before the resolver reads the file.
3. Otherwise, only with a `local` manifest, the development build
   `native/solqrypt-node.<platform>-<arch>.node` inside the SDK.

Every source goes through the same verification:

1. supported host;
2. SDK `package.json`, then manifest;
3. host entry;
4. canonical path, which must stay inside the package (or development) directory;
5. Windows directory check;
6. size and SHA-256;
7. platform metadata consistency;
8. loading;
9. `nativeVersion()`.

Verification runs on **every** call, and nothing is cached.

### How files are read

Every file is opened read-only and non-blocking where the platform supports it (`O_NONBLOCK`; it
does not exist on Windows), and the file type is checked on the opened descriptor. A directory,
FIFO, socket or device is refused.

Reads are bounded:

- the addon: at most its pinned size plus one byte;
- the manifest: 16,384 bytes;
- `package.json` files: 65,536 bytes.

An early end of file, extra bytes or an invalid read count are refused. Descriptor metadata (device, inode, size, modification and change
times) is compared before and after reading, and the path must still name the same file
afterwards. Every descriptor is closed on every path. Equal timestamps are not taken as proof that
the content did not change.

### Error messages

Every failure is a `SolQryptError` with code `RUNTIME_UNAVAILABLE`. The message names the channel,
the target and the expected and actual values (size, SHA-256, version, file names) where these
help, and the action to take, for example `npm run build:node`. It never contains file contents
or secrets.

## 2. Residual limitations

These are not defects to be fixed later inside this design. They are the limits of checking a
file and then asking the platform to load it.

- **Verification and loading are not atomic.** The SDK verifies a path, then Node.js loads that
  path. A file replaced between the two steps is loaded unverified. This window was measured in
  this project's review. Nothing in the SDK closes it.
- **TOCTOU in metadata checks as well.** The checks of the platform package's location and
  `package.json`, which happen before Node.js's resolver reads it, are subject to the same race. A
  file replaced or grown in between is read by the resolver, and is refused only afterwards, by
  the bounded read. The resolver also reads other `package.json` files itself, with ordinary
  blocking, unbounded reads.
- **Node.js module caching.** Within one process, the module that Node.js returns for a canonical
  path is the one first loaded under that path, by whoever loaded it. Verifying the file again
  later says nothing about code that was loaded earlier. The SDK does not touch `require.cache`.
- **Operating system loader caching.** A shared library that is already mapped, or a DLL already
  loaded under the same name, is reused by the operating system loader without reading the file
  again.
- **Windows dependent DLL resolution.** The directory check covers only the addon's own directory.
  The other dependencies are resolved by Windows, outside that directory. `VCRUNTIME140.dll`, which
  is neither a Known DLL nor normally loaded before the addon, is searched for in System32, the
  Windows directories, the current directory and `PATH`. DLL redirection (`.local`), side-by-side
  assemblies and application manifests, modules already loaded by other code, and changes to
  system folders are host configuration that the SDK neither inspects nor controls. A check that
  the Visual C++ runtime is present in System32 (decision D7) was evaluated and deferred: presence
  of a file does not prove which file the loader resolves.
- **Linux loader configuration.** `LD_LIBRARY_PATH`, `LD_PRELOAD`, `/etc/ld.so.*` and the system
  libraries are host configuration.
- **Trusted SDK distribution.** The SDK package is the trust anchor. If the SDK files, including
  `native-integrity.json`, can be changed by an attacker, the check proves nothing. The same is true
  for any code already running in the process.
- **Cooperative lock.** The build scripts serialize writes to `native-integrity.json` with
  `target/solqrypt-native-integrity.lock`. The lock coordinates those scripts only. It does not
  stop another program, a hand edit or a writer that reaches the file through another path. A
  lock left by a killed process must be removed by hand.
- **npm lifecycle scripts can be skipped.** The release packaging check runs as `prepack`, and npm
  skips it with `--ignore-scripts`. A tarball can also be built without npm. A release
  workflow must run the checks explicitly and inspect the tarballs it produces (section 4).
- **Platform-specific test limitations.**
  - FIFO tests and the real file-system tests of platform package presence run only on Linux; on
    Windows, injected file systems cover the same logic.
  - The test that replaces an addon after it was loaded is skipped where Windows refuses to rename
    over a loaded image; an injected test covers it.
  - Windows results come from one maintainer machine (Windows x64, Node.js 26.14.0), and only
    synthetic PE images are parsed by the automated tests.
  - macOS, musl, other architectures, other Windows machines and a clean Windows machine without
    development tools were not tested.
- **Cross-machine reproducibility is unproven.** With the linker option `/Brepro`, two clean
  Windows builds on one machine were byte-identical. Linux builds are stripped of their static
  symbol table, and repeatability was not measured further. Byte-identical builds across machines,
  toolchain versions or Visual Studio versions have not been shown. A release manifest therefore
  pins particular artifacts, not "the" build of a source tree.

## 3. Development workflow

### Prerequisites

- Rust from `rust-toolchain.toml` (installed with rustup).
- Node.js 22.13 or later, then `npm ci`.
- For WebAssembly: the `wasm32-unknown-unknown` target and the `wasm-bindgen` command line
  tool, at exactly the version pinned in `packages/wasm/Cargo.toml`.
- On Linux: GNU strip (binutils).
- On Windows: the MSVC toolchain.
- For the browser tests: a Chrome or Chromium-based browser.

### Build, then verify

```sh
npm ci
npm run build:node      # native addon for this host; writes the local manifest
npm run build:wasm      # standard wasm32-unknown-unknown build and glue
npm run build           # compiles the SDK to sdk/typescript/dist/
```

`npm run build:node` publishes the addon to `sdk/typescript/native/solqrypt-node.<platform>-<arch>.node`
and a canonical `local` manifest that pins exactly that file. Its handling of an existing
`sdk/typescript/native-integrity.json` (implemented in `scripts/native-publication.mjs`) is:

- **Preflight, which changes nothing.** The build takes the cooperative lock, then classifies the
  existing manifest:
  - a valid **`release`** manifest is never overwritten: the build is refused and asks for the
    manifest's explicit removal;
  - a file that cannot be read, is not a regular file, or is not a valid canonical manifest is
    also refused, and is never assumed to be a local manifest;
  - a missing manifest, or a valid **`local`** manifest, lets the build continue.

  Special files at the addon destination or its backup location are refused too. A refusal at
  this stage leaves the previous addon and manifest as they were.

- **Invalidation (quarantine and recovery).** A valid local manifest is not deleted by name. It is
  renamed into a private quarantine directory under `target/`, and the moved file is classified
  again. Only a valid local manifest is then deleted. Anything else, for example a release
  manifest written after the preflight by a program that ignored the lock, is put back with a hard
  link, which never replaces a file, and the build is refused. If it cannot be put back, it stays
  in the quarantine directory and the error names it. A release manifest is never deleted.
- **Build and publication.** The previous addon is moved to `target/solqrypt-previous-addon/`. The
  new addon is built, measured, staged outside the SDK and pinned. Then the addon and, last, the
  manifest are published with hard links (which never replace a file) and checked again.
- **Publication failure.** A failure after invalidation removes everything that this attempt
  published (the manifest before the addon) and its staged files. The error reports what is
  actually present at the destination, and where the previous addon was kept. The previous
  **local** manifest is not restored: it was already deleted during invalidation, and the previous
  addon stays in `target/solqrypt-previous-addon/`. The SDK then finds no manifest and refuses to
  load anything until `npm run build:node` succeeds. A manifest that this attempt did not publish
  is never removed.
- **Residual limitations.** These are separate file-system operations, not one atomic transaction.
  Between the two publications, and during cleanup after a failure, the destination can briefly
  hold the new addon without a manifest, and an addon without a manifest entry is never
  authorized. The lock coordinates the supported writers only. It does not stop other programs or
  hand edits, and no step is atomic against them.

Verify the result with:

```sh
# Linux x64 (glibc)
node scripts/native-manifest.mjs check --manifest sdk/typescript/native-integrity.json \
  --channel local --target linux-x64-gnu=sdk/typescript/native/solqrypt-node.linux-x64.node
```

```powershell
# Windows x64 (PowerShell)
node scripts/native-manifest.mjs check --manifest sdk/typescript/native-integrity.json `
  --channel local --target win32-x64-msvc=sdk/typescript/native/solqrypt-node.win32-x64.node
```

Run `npm run build` before `npm test`. The Windows tests that load the real addon run it in a
child process from the compiled `dist/`. These tests fail if `dist/` is missing or older than
`src/`. The root `npm run check` script runs the tests before its own build step, so on a fresh
checkout run `npm run build` first.

### Private test packaging and regression tests

```sh
npm test                       # SDK unit, conformance and interoperability tests
npm run test:package           # packs the SDK privately, installs it, Node.js, TypeScript and browser consumers
npm run test:native-packages   # generates, packs and installs the platform package of this host
npm run test:browser           # conformance and interoperability in a Chromium-based browser
npm run format:check && npm run lint && npm run typecheck
```

A local build is packed only through `npm run pack:private-test -- OUTPUT_DIRECTORY` (replace
`OUTPUT_DIRECTORY` with a directory of your choice), which produces
`solqrypt-sdk-0.1.0-private-test-local.tgz` for the current version. These tarballs are private test packages, never
releases.

The browser tests look for Chrome in standard Linux locations only. On Windows (and anywhere else),
set `CHROME` to the browser executable, for example in Windows PowerShell:

```powershell
$env:CHROME = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
npm run test:browser
npm run test:package
```

### Expected refusal

With the local manifest in place, release packaging must fail:

```sh
cd sdk/typescript && npm pack --dry-run    # refused by prepack: a local manifest is not a release manifest
```

This refusal is the expected result of a development checkout.

## 4. Intended release workflow

In the commands below, uppercase names such as `LINUX_ADDON_FILE`, `ADDON_FILE` and
`OUTPUT_DIRECTORY` stand for paths that you choose; replace them before running a command.

No release has been made, and no official release manifest exists. The steps below describe the
intended process. They have not been carried out end to end. Never generate a release manifest
from experimental or local artifacts, such as the artifacts built during review.

1. **Build the final artifacts** for every supported target (`linux-x64-gnu`, `win32-x64-msvc`)
   from one reviewed commit, with the pinned toolchain, each on its own host.
   - Build WebAssembly with the standard target only: never with `-Zbuild-std` or
     `RUSTC_BOOTSTRAP`.
   - Record the toolchain, the host and the commit for each artifact.
2. **Verify the artifacts.**
   - Run every regression gate on each host.
   - Check the Windows addon with `node scripts/pe-imports.mjs WINDOWS_ADDON_FILE`, which must exit 0.
   - Record each artifact's size and SHA-256, and compare them between the build host and the
     machine that assembles the release.
3. **Generate the complete release manifest from explicit trusted inputs.**
   - Move the local manifest away first: `--out` never overwrites a file.
   - Then run `node scripts/native-manifest.mjs generate --channel release --target linux-x64-gnu=LINUX_ADDON_FILE --target win32-x64-msvc=WINDOWS_ADDON_FILE --out sdk/typescript/native-integrity.json`.
   - The digests are computed from the named files, never copied from another manifest.
4. **Validate the release manifest**: `node scripts/native-manifest.mjs check --manifest sdk/typescript/native-integrity.json --channel release --target …` with the same files, and
   `node scripts/check-package-artifacts.mjs`.
5. **Package the SDK**: `npm pack` in `sdk/typescript`. `prepack` refuses anything but a release
   manifest for the exact version. Also run that check explicitly, because `prepack` can be
   skipped.
6. **Package the platform-specific addons**: `node scripts/make-platform-package.mjs --release --addon ADDON_FILE --manifest sdk/typescript/native-integrity.json --out OUTPUT_DIRECTORY`
   for each target. The size and SHA-256 must match the manifest, and the Windows import table
   must equal the allowlist.
7. **Verify the resulting packages.**
   - List each tarball's contents.
   - Check that the packed `native-integrity.json` is byte-identical to the validated one, and that
     each platform package contains exactly its four files and the pinned addon.
   - Install the tarballs into a clean project on each platform and run the consumer tests.
8. **Record checksums and provenance.** Record:
   - the SHA-256 of every tarball and artifact;
   - the commit;
   - the toolchain versions;
   - the build hosts;
   - who built and who verified each artifact.

Publication is out of scope: every package is `private`, and publication settings are unchanged.

## 5. Related documents

- [runtimes.md](runtimes.md): runtimes, package layout, platform packages and verification results.
- [ADR 0007](adr/0007-native-addon-integrity.md): the decision recorded for this design.
- [ADR 0006](adr/0006-runtimes.md): Node.js and WebAssembly runtimes.
- [SECURITY.md](../SECURITY.md): reporting and scope.
