# ADR 0002: Interfaces first, no custom cryptography

Date: 2026-12-04. Status: accepted.

## Decision

- Milestone 1 defines traits and metadata only. No stubs, mocks or placeholder operations.
- Future backends wrap established libraries implementing FIPS 203, 204 and 205.
- Signature and KEM identifiers are separate enums, marked `non_exhaustive`.
- One concrete type per parameter set implements a scheme trait.
- Secrets use `zeroize`; private keys must implement `ZeroizeOnDrop`.
- `solqrypt-core` is `no_std` with `alloc`.
- Provisional parameter sets: ML-DSA-65 (requested), SLH-DSA-SHA2-128s,
  SLH-DSA-SHAKE-128s, ML-KEM-768.

## Consequences

The traits may change once a real backend exercises them. Static dispatch is
assumed; a runtime registry can be added if a use case requires it.
