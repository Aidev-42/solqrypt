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

## Update (M3.3)

This section records the current state. The decisions above are unchanged and remain the
historical record of Milestone 1.

- The backends announced above now exist for FIPS 203, FIPS 204 and FIPS 205. All 12
  SLH-DSA variants of FIPS 205 are implemented, not only the two 128s sets named as
  provisional here. The parameter sets are the ones in the algorithm registry and in
  `tests/fixtures/algorithms.tsv`.
- The traits were exercised by real backends and are used as described above.
- Implementation of these standards is not FIPS validation or certification.

## Consequences

The traits may change once a real backend exercises them. Static dispatch is
assumed; a runtime registry can be added if a use case requires it.
