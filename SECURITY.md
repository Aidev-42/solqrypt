# Security Policy

## Current security status

SolQrypt is at the foundation stage. It implements **no cryptography**, has had
**no security audit**, and must not be relied on to protect anything.

## Supported versions

No version has been released. Only the `main` branch receives fixes.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub private vulnerability reporting
("Security" tab, "Report a vulnerability").

> Maintainers: enable private vulnerability reporting in the repository
> settings before making the repository public.

Include the affected commit, a description, reproduction steps and the impact.
No response time or bounty is promised.

## Scope

In scope: code, CI configuration and dependencies of this repository, and
documentation that overstates a security property.

## Design commitments for future cryptographic code

- Established libraries and NIST standards (FIPS 203, 204, 205) only.
- Validation against official NIST test vectors before a feature is called implemented.
- Secrets wiped on drop and never logged, printed or put in error messages.
- Explicit statements about side-channel resistance, based on the chosen library.

## Known limits

- Memory wiping is best-effort and cannot cover swap, core dumps or earlier copies.
- JavaScript cannot guarantee that memory is erased.
- Post-quantum checks inside a program do not change how Solana authenticates
  transactions, validators or program upgrade authorities.
