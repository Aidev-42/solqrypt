# Public Developer Preview Packaging

## Status

SolQrypt version 0.1.0-preview.2 is an experimental
developer preview source candidate; not published. Fresh version-matched
builds and consumer validation are required. See [Preview 2 validation](preview2-validation.md).

M6.6 Phase 1 runtime validation and Phase 2 offline npm
packaging and consumer validation have been accepted within
their documented scopes.

HOLD DEVNET remains active. Packaging does not authorize
publication, deployment, funding or public network activity.

SolQrypt has not undergone an independent cryptographic
security audit and is not FIPS validated or certified.
It must not be used to protect real assets.

## Packages

The public preview consists of four coordinated packages:

- @solqrypt/sdk
- @solqrypt/registry
- @solqrypt/sdk-native-linux-x64-gnu
- @solqrypt/sdk-native-win32-x64-msvc

All packages use the exact preview version.

The SDK includes WebAssembly and declares both native
platform packages as optional dependencies in staged
release metadata.

Consumers must not compile native addons during installation.

## Packaging prerequisites

Use freshly built, accepted artifacts of the exact target version (not the M8.9 binaries):

- Compiled SDK and Registry TypeScript distribution files.
- WebAssembly module and matching JavaScript glue.
- Canonical release native integrity manifest.
- linux-x64-gnu.node.
- win32-x64-msvc.node.

The verified packaging environment is Linux x64 glibc,
with Node.js 26.14.0, npm 11.21.3 and Python 3.

A local native integrity manifest is not a release manifest.

## Offline packaging

Run from the repository root in an isolated offline environment:

    npm run pack:public-preview -- INPUTS_DIRECTORY OUTPUT_DIRECTORY

Replace both directory placeholders with actual paths.

The input directory must contain the two approved native addons.
The output directory must be new and outside the repository.

The workflow validates release integrity, stages the SDK
and Registry, adds pinned optional native dependencies,
generates native packages, normalizes file modes to 0644,
packs without lifecycle scripts and verifies every archive.

The result consists of four tarballs and preview-manifest.json.

The repository SDK metadata and workspace lockfile are not
rewritten by the packaging command.

The command does not compile cryptographic code or publish anything.

Direct SDK packing is not a substitute for this coordinated
four-package workflow.

## Tests

Run the public preview packaging unit tests with:

    npm run test:public-preview

These tests are also included in the repository root test command.

Existing TypeScript and Runtimes CI workflows invoke the
root test command. Hosted CI must still be verified separately.

## Validation scope

Offline consumer configurations have been validated on
Linux x64 glibc and Windows x64 MSVC.

Validation includes automatic native selection, WASM-only
installation, Registry installation, locked offline reinstall
and native/WASM interoperability.

Packaging repeatability is limited to the verified Linux
packaging environment and does not establish cross-machine
reproducibility.

The historical private local preview workflow is separate
from public preview packaging. Its private-package requirements
are not relaxed.

Public npm registry availability and publication remain
outside the accepted offline validation scope.
