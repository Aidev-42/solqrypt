# Preview 2 validation boundary (M9.0)

Target: `0.1.0-preview.2`. Private preparation only.

**HOLD DEVNET / HOLD PUBLICATION.** No remote deployment, funding, public
transaction submission, npm publication, GitHub push or release is authorized.

## Accepted predecessor

M8.9 was accepted by the maintainer on Linux x64 glibc and Windows x64 MSVC,
using both Node-native and WASM-on-Node. Each of the four combinations passed
15 algorithm smoke checks and eight fixed signature fixture checks. M8.8 also
passed 30 directional native/WASM algorithm checks on Windows. The M8.2
reference checks included 15 NIST signature-verification cases per runtime
and cross-implementation checks using a pinned independent library.

These results apply to the accepted M8 artifacts, **not** to freshly versioned
Preview 2 binaries. They are not an audit, FIPS validation, consensus validation
or proof of cross-machine build reproducibility.

The M8.9 accepted kit SHA-256:
`48d76d3e3c2939857e74f0838b7e1aa55c14a6e913059365c54fe88244c44d1a`.

## Scope

- ML-DSA-44, ML-DSA-65, ML-KEM-768 and all 12 SLH-DSA variants.
- Existing ML-DSA-65 application-level registry; no native transaction or
  consensus integration and no mainnet support claim.
- The separate M8 research verifier checks signatures only, not finality.
  The experimental TxV2 layout inspector checks structure only, not validity,
  network activation or transaction authorization. Neither research tool is
  exported as an SDK capability by this version update.

## Release gates

1. Source inventory, version consistency and packaging-policy unit tests.
2. Fresh pinned Linux native and WASM builds, Rust/TypeScript tests.
3. Fresh Windows native build and native/WASM interoperability.
4. Stage all four matching npm packages privately, verify release integrity
   metadata and test detached installed consumers without network.
5. Review provenance, license notices, dependency/security findings and
   consumer-facing documentation. Review the current upstream specifications
   before asserting interoperability with Solana native features.
6. Obtain separate maintainer authorization before any publication or public
   network activity.

Old native addons, WASM binaries or integrity manifests must not be relabeled
as Preview 2. Existing public-release metadata is retained for later staging;
it is not authorization to publish. Do not execute npm publish.
