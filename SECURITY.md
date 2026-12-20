# Security Policy

## Current security status

SolQrypt is **experimental** and has had **no independent security audit**. It performs real
ML-DSA-65, SLH-DSA (12 variants) and ML-KEM-768 operations through established libraries, and it
includes a password-based Keystore format. The algorithms follow FIPS 203, 204 and 205, but
SolQrypt is **not FIPS validated or certified**. Post-quantum security of the implementation is
not guaranteed. SolQrypt must not be relied on to protect anything of value. It does not make
Solana accounts, wallets or transactions quantum-resistant.

## Supported versions

No version has been released. Only the `main` branch receives fixes.

## Reporting a vulnerability

Please do not open a public issue, discussion or pull request for a suspected vulnerability.

- **Preferred, once enabled:** GitHub private vulnerability reporting ("Security" tab, then
  "Report a vulnerability"). GitHub offers this feature for public repositories. Until the
  maintainer has enabled it for this repository and checked that the button appears, it is not
  available.
- **Until then:** contact the maintainer privately through the channel listed here.

  > **Outstanding maintainer decision:** no private contact channel is listed yet. The
  > maintainer must add one (for example a dedicated address or another private channel of
  > their choice) before the repository is made public, and keep it until GitHub private
  > vulnerability reporting is enabled and verified.

Include the affected commit, a description, reproduction steps and the impact.
No response time or bounty is promised.

> Maintainers, publication sequence: (1) list a private contact channel above; (2) make the
> repository public; (3) enable private vulnerability reporting in the repository's security
> settings right away; (4) check that "Report a vulnerability" appears on the "Advisories" page;
> (5) only then describe GitHub private vulnerability reporting as available here.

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
- Release packaging checks run as npm lifecycle scripts, which can be skipped. No release
  artifacts, checksums or provenance records exist yet.
