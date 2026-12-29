# Security Policy

## Current security status

SolQrypt is **experimental** and has had **no independent security audit**. It performs real
ML-DSA-65, SLH-DSA (12 variants) and ML-KEM-768 operations through established libraries, and it
includes a password-based Keystore format. The algorithms follow FIPS 203, 204 and 205, but
SolQrypt is **not FIPS validated or certified**. Post-quantum security of the implementation is
not guaranteed. SolQrypt must not be relied on to protect anything of value. It does not make
Solana accounts, wallets or transactions quantum-resistant.

## Supported versions

Developer preview versions are experimental and carry no production security support guarantees. Only the `main` branch receives fixes.

## Reporting a vulnerability

Please report suspected security vulnerabilities privately to
[security@solqrypt.xyz](mailto:security@solqrypt.xyz).

Do not disclose vulnerabilities through public issues, discussions,
pull requests or social media before coordinated disclosure.

Please include, where applicable:

- The affected commit or version.
- A description of the vulnerability.
- Steps to reproduce the issue.
- The affected platform and runtime.
- The potential security impact.

Do not include real private keys, seed phrases, passwords, access tokens
or other sensitive information. Use synthetic test data whenever possible.

GitHub private vulnerability reporting will be listed here once it has
been enabled and verified.

No response time or bug bounty is promised.

## Scope

In scope:

- the code, CI configuration and dependencies of this repository;
- the build and packaging scripts, including the native addon integrity manifest and its
  checks ([docs/native-integrity.md](docs/native-integrity.md));
- documentation that overstates a security property.

Out of scope, because the design documents them as limitations: attacks that require changing
the installed SDK files, code already running in the same process, or control of the host's
dynamic loader configuration.

## Design commitments for cryptographic code

- Established libraries and NIST standards (FIPS 203, 204, 205) only.
- Validation against official NIST test vectors before a feature is called implemented. **Not
  yet met:** the test suite does not include official NIST/ACVP known-answer vectors. The
  algorithms are tested with round trips, cross-runtime interoperability and regression
  fixtures only.
- Secrets wiped on drop and never logged, printed or put in error messages.
- Explicit statements about side-channel resistance, based on the chosen library.

## Known limits

- Memory wiping is best-effort and cannot cover swap, core dumps or earlier copies.
- JavaScript cannot guarantee that memory is erased.
- Post-quantum checks inside a program do not change how Solana authenticates
  transactions, validators or program upgrade authorities.
- The Node.js native addon is checked against the SDK's own integrity manifest before it is
  loaded. The check is not atomic with loading, and it relies on the SDK files being trustworthy.
  It cannot control how the operating system resolves the addon's dependencies. See
  [docs/native-integrity.md](docs/native-integrity.md).
- Release packaging checks run as npm lifecycle scripts, which can be skipped. Local preview artifacts and SHA-256 verification records exist. These do not establish public registry provenance, independent auditing or production readiness.
