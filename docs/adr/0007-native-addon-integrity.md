# ADR 0007: Native addon integrity verification

Date: 2026-12-19. Status: proposed (Milestone 4.2.1b), awaiting the maintainer's acceptance.

## Context

`@solqrypt/sdk/node` loads a compiled native addon into the Node.js process. Before Milestone
4.2.1b, it loaded the first matching file from three sources and checked only the version that the
addon reported. That check ran after the addon's code had already executed.

## Decision

- The SDK carries its own integrity manifest, `native-integrity.json`. It pins the size and
  SHA-256 of the addon for each supported target (`linux-x64-gnu`, `win32-x64-msvc`), for the
  exact SDK version.
  - The manifest is the only source of expected digests.
  - It must be canonical JSON.
  - It is never written at run time.
- There are two channels:
  - a `release` manifest pins every target and is the only one release packaging accepts;
  - a `local` manifest pins one developer build and is the only one that allows the
    development-build fallback.
- Every source of the addon is verified on every call, before `createRequire` loads the canonical
  path: platform package, development build and explicit `addonPath`.
  - Files are read with bounded, non-blocking, descriptor-based reads.
  - Every failure is `RUNTIME_UNAVAILABLE`, with no fallback.
  - The existing `createRequire` loading mechanism is kept. There is no `process.dlopen`, no
    descriptor-based loading and no `require.cache` manipulation.
- Platform package metadata (`addonSha256`) is secondary evidence. It must agree with the manifest
  but never authorizes a file.
- On Windows, the addon's directory may contain no DLLs, and a platform package directory must
  contain exactly its four files.
- Windows release packaging requires the addon's import table to equal an approved allowlist.
- Deferred: a caller-supplied digest option (D3), and a check of the Visual C++ runtime's location
  (D7).

The design record is the external document `M4.2.1b-NATIVE-INTEGRITY-DESIGN.md`. The user-facing
description is [docs/native-integrity.md](../native-integrity.md).

## Consequences

- A developer checkout needs `npm run build:node` before the Node.js entry point can load anything.
- `npm pack` of a developer build is refused by design. Local builds are packed with
  `npm run pack:private-test`.
- Verification is not atomic with loading. It trusts the SDK's own files, and it cannot control
  how the operating system resolves the addon's dependencies or reuses loaded modules. These limits
  are documented, not removed.
- A release needs a manifest generated from the final artifacts of every target. This has not been
  done yet.
