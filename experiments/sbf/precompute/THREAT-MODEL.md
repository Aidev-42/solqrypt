# M5.4.1 threat model

Scope: the experimental precomputation program (`program.rs`, `precompute.c`,
`lifecycle.rs`) in LiteSVM.

**Not covered:**

- real clusters;
- key provenance;
- the SDK;
- mldsa-native's own correctness, which is pinned at v2.1.0 and not audited here.

## Assets

- The verdict of each recurring ML-DSA-65 verification.
- The replay counter.
- The precomputation account's integrity, its availability and its rent deposit.

## Adversary

The adversary can:

- submit any transaction, in any order and any number of times, with any accounts and
  instruction data;
- create, prefund or supply accounts owned by other programs;
- front-run registrations;
- reuse old signatures.

The adversary cannot:

- forge Solana signatures;
- break SHA-256, SHAKE or ML-DSA-65;
- write the data of accounts owned by this program except through its instructions;
- sign for this program's PDAs.

## Security properties, kept separate

| Property                   | Meaning here                                                                                      | Mechanism                                                                                                                                       | What it does not give                                                                                                                         |
| -------------------------- | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Cryptographic authenticity | An intent is accepted only with a valid ML-DSA-65 signature under the key held in the key account | FIPS 204 verification (`sqk_verify`, C4–C5); precomputed values derived on chain (I5); differential tests                                       | nothing about who controls the key account or the precomputation account                                                                      |
| Account integrity          | The values used by Verify are the ones the program derived and finalized, for exactly this key    | program ownership; canonical PDA; exact key comparison; finalized state immutable (I4); integrity commitment re-check; coefficient range checks | the commitment is not a derivation proof; correctness of derivation comes from I5                                                             |
| Registration authorization | Only the authority of a namespace can initialize, mutate, finalize or close accounts in it        | authority signature, PDA seed 2                                                                                                                 | **not** proof of ML-DSA private-key ownership                                                                                                 |
| Account availability       | A finalized account exists for the key when a verification needs it                               | registration by any authority; anyone can register under their own authority                                                                    | the authority of a namespace can close its account at any time                                                                                |
| Program upgrade trust      | The program code is the code tested here                                                          | none in this experiment (LiteSVM fixture)                                                                                                       | a real deployment would require the upgrade authority to be trusted, or the program to be immutable; an upgrade could change every rule above |

## Threats and mitigations

| Threat                                                                      | Mitigation                                                                                                                                                           | Tests                                   |
| --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| Forged precomputed values                                                   | values only computed on chain from the verified key bytes; no instruction takes them as input                                                                        | V03 (Â, t̂1′, tr changes), D01           |
| Public-key substitution (other key, changed ρ or t1)                        | key digest in PDA seeds; byte-for-byte comparison with the key account at every instruction                                                                          | V08–V10, R05–R07                        |
| Cross-account substitution (non-PDA copy, other owner, other key's account) | owner; canonical PDA re-derivation; header key fields                                                                                                                | V05–V08, V12, V13                       |
| Cross-version or cross-parameter reuse                                      | version in PDA seed 1 and in the header; algorithm and parameter-set fields                                                                                          | V03 (version, algorithm, parameter set) |
| Skipped, duplicated or reordered derivation                                 | `start == cursor`, bounded count, checked end                                                                                                                        | R17–R25                                 |
| Premature use or finalization                                               | FINALIZED required for Verify; cursor = 37 required for Finalize                                                                                                     | V01, V02, R12, R26                      |
| Reinitialization                                                            | Init requires an empty, system-owned account                                                                                                                         | R10, R32                                |
| Namespace front-running                                                     | authority in the PDA namespace                                                                                                                                       | R36, R37                                |
| Prefunding griefing                                                         | Transfer + Allocate + Assign path when lamports are present                                                                                                          | R35                                     |
| Unauthorized mutation, finalization, closure                                | authority signature on every lifecycle instruction; no write path once FINALIZED except Close                                                                        | R13, R14, R20, R27, R30–R32, R37–R39    |
| Corrupted header or data                                                    | exact header checks; integrity commitment; range checks                                                                                                              | V03, V04, D01                           |
| Account aliasing                                                            | distinct-address checks                                                                                                                                              | R08, V12, V13                           |
| Replay and expiry                                                           | unchanged counter and `policy::advance`; the stage header binds the nonce                                                                                            | P01–P03, R43                            |
| Replay reset by recreation                                                  | the counter is never touched by the lifecycle                                                                                                                        | R43                                     |
| Compute exhaustion                                                          | ≤ 16 tasks per Derive. Init's bump search costs 1,500 CU per attempt; measured Init ≤ 77,147 CU, and even 255 attempts (≈ 0.38 M CU more) would keep T1 under 1.4 M. | registration measurements               |
| Arithmetic overflow, out of bounds                                          | checked arithmetic; constant regions; tiling test                                                                                                                    | model tests                             |

## Denial of service and trust assumptions

- **The authority can close its account at any time.** Users who need availability
  should register under an authority they control. Any authority's finalized account is
  equivalent for verification (V11).
- **A malicious authority** can only close, or decline to finish, its own registration.
  It cannot change finalized values: no instruction allows it (R30–R32). It cannot affect
  other namespaces or the replay counter.
- **Prefunding** cannot block Init (R35). The sender's lamports end up refunded to the
  recipient chosen by the authority.
- **Payer.** The payer funds the 273,277,440-lamport deposit (recoverable on Close) and the Init transaction. It must be a different account from the authority and the recipient (R44, R45). The fees of the later registration transactions (about 2.47 M CU in total over 3 transactions) are paid by whoever is the fee payer. The authority may pay them itself (R46).
- **Key accounts.** As in `stage.rs`, key accounts are harness-provided fixtures. This
  repository has no on-chain key registration or key-ownership model. Binding is to the
  key account address and its exact bytes.

## Explicit non-claims

- No production security.
- No independent audit.
- No FIPS validation or certification.
- No formal verification (Rattle NOT RUN).
- No claim about real-cluster fees, rent parameters, loaded-data costs or sBPF v2
  availability.
- A Solana authority signature is not proof of ML-DSA private-key ownership.
