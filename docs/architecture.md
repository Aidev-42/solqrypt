# Architecture

Status: experimental; M6.3 private local developer preview: local workflow demonstrated; final review pending.
Not independently security-audited. This
document describes boundaries. The runtime layers added in Milestone 2 and the SLH-DSA
backend added in Milestone 3 are described in [runtimes.md](runtimes.md); the integrity
verification of the Node.js native addon (Milestone 4.2.1b) is described in
[native-integrity.md](native-integrity.md). The
FIPS 203, 204 and 205 backends follow the standards but are not FIPS validated or
certified.

## Goals

- One place that defines what an algorithm, key and signature are.
- Cryptography supplied by replaceable backends built on established libraries.
- Rust as the source of truth, TypeScript as the developer-facing SDK.
- Honest surface: anything not implemented is absent, not simulated.

## Components

| Component         | Depends on             | Responsibility                    |
| ----------------- | ---------------------- | --------------------------------- |
| `solqrypt-core`   | `thiserror`, `zeroize` | Identifiers, interfaces, errors   |
| `solqrypt-solana` | core                   | Solana limits; later, integration |
| `solqrypt-cli`    | core                   | Command-line interface            |
| `@solqrypt/sdk`   | none at runtime        | TypeScript types and validation   |

Dependencies point towards the core. The core knows nothing about Solana.

The implemented experimental registry is separate from the original
`programs/quantum-verifier` proposal. `sdk/registry` draws ML-DSA-65 authorization
from the selected SDK backend and uses `@solana/kit` for classical transaction
encoding, signing and RPC. The sBPF v3 program in
`experiments/sbf/registry-v3` controls its own application state. It does not
replace Ed25519 transaction authorization or protect arbitrary wallet funds.
See [Registry API guide](registry-api.md) and
[Solana integration](solana-integration.md).

## Core module boundaries

| Concern                  | Rust                 | TypeScript                   |
| ------------------------ | -------------------- | ---------------------------- |
| Algorithm identification | `algorithm`          | `algorithms.ts`              |
| Keys                     | `keys`, `secret`     | `keys.ts`                    |
| Signatures               | `signature`          | `signature.ts`, `context.ts` |
| Key encapsulation        | `kem`                | `kem.ts`                     |
| Serialization            | `serialization`      | `serialization.ts`           |
| Errors                   | `error`              | `errors.ts`                  |
| Backend seam             | implement the traits | `backend.ts`                 |

`solqrypt-core` is declared `no_std` (with `alloc`) to keep future constrained
targets possible. This has not been verified by cross-compiling, and does not
imply that it, or any backend, can run on Solana.

## Interface design

- **Signatures and KEMs are different types.** ML-KEM cannot be used as a signer.
- **Verification returns a result**, never a boolean.
- **Context strings** (up to 255 bytes) are part of the signature interface, as
  in FIPS 204 and 205. Pre-hash variants (HashML-DSA, HashSLH-DSA) are not modelled.
- **Private keys** are not `Clone` or `Debug` by contract, must wipe on drop,
  and export only into `SecretBytes`.
- **Serialization** covers raw fixed-length FIPS encodings. A tagged container
  format, and PKCS#8 / X.509 encodings, are deferred.
- **Errors** carry public metadata only.

## Parameter sizes (bytes)

| Algorithm               | Public key | Private key | Signature | Ciphertext | Shared secret |
| ----------------------- | ---------- | ----------- | --------- | ---------- | ------------- |
| ML-DSA-65               | 1952       | 4032        | 3309      |            |               |
| SLH-DSA-SHA2/SHAKE-128s | 32         | 64          | 7856      |            |               |
| SLH-DSA-SHA2/SHAKE-128f | 32         | 64          | 17088     |            |               |
| SLH-DSA-SHA2/SHAKE-192s | 48         | 96          | 16224     |            |               |
| SLH-DSA-SHA2/SHAKE-192f | 48         | 96          | 35664     |            |               |
| SLH-DSA-SHA2/SHAKE-256s | 64         | 128         | 29792     |            |               |
| SLH-DSA-SHA2/SHAKE-256f | 64         | 128         | 49856     |            |               |
| ML-KEM-768              | 1184       | 64 (seed)   |           | 1088       | 32            |

The ML-KEM-768 private key is the 64-byte seed (`d || z`, FIPS 203). The 2400-byte
expanded decapsulation key is listed in the registry as `expandedPrivateKey` for
information only: it is never imported or exported by SolQrypt. See
[runtimes.md](runtimes.md#ml-kem-768-private-key-formats).

Cross-checked on 2026-12-04 against the constants of the `fips203`, `fips204`
and `fips205` crates (used for the check only; they are not dependencies).

## Testing

- Unit tests next to the code.
- Integration tests in each crate's `tests/` directory and in `sdk/typescript/test/`.
- `tests/fixtures/algorithms.tsv` keeps the Rust and TypeScript registries equal.
- The traits are implemented by the FIPS 203, 204 and 205 backends, and the same
  conformance cases run against the native addon and WebAssembly. No mock cryptography is
  used. Official NIST/ACVP known-answer vectors are not part of the suite yet.

## Open decisions

- ML-DSA-44 alongside ML-DSA-65: private M8.1 source candidate, validation pending.
- Seeded key generation for known-answer tests.
- Documenting whether ML-DSA-65 signing is hedged or deterministic (the backend calls the
  `fips204` crate's default signing function; this document makes no claim about it).

Decided since this list was first written: the backend libraries (`fips203`, `fips204`,
`fips205`), hedged (randomized) SLH-DSA signing, and both binding technologies, a Node.js native addon
and WebAssembly ([ADR 0006](adr/0006-runtimes.md)).
