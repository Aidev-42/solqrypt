# M5.5 key registry: state machine

Normative description of the identity lifecycle. The transition function is
`registry_policy::step`, compiled unchanged into the SBF program, the host model
(`model/`) and the Rattle model (`rattle/registry.rt`).

## 1. States

| Value | State         | Meaning                                                               |
| ----: | ------------- | --------------------------------------------------------------------- |
|     0 | ABSENT        | no identity account (never stored)                                    |
|     1 | EMPTY         | identity exists, no enrollment in progress (after creation or Cancel) |
|     2 | ENROLLING     | key account of the current generation exists, upload incomplete       |
|     3 | PENDING_PROOF | key sealed; precomputation may be built; awaiting proof of possession |
|     4 | ACTIVE        | key verified by its own ML-DSA signature; usable                      |
|     5 | REVOKED       | terminal; the identity record remains as a tombstone                  |

The identity record holds `(state, generation, sequence)`. Only `step` changes them.

## 2. Transitions

`proof` means: the ML-DSA-65 signature in the stage verified against the identity's
sealed key and finalized precomputation, for the message of the operation's type with
the identity's current generation, nonce = sequence, and slot ≤ expiry, and
sequence < 2^64 − 1.

| Operation     | From                     | Requires                               | To            | generation | sequence |
| ------------- | ------------------------ | -------------------------------------- | ------------- | ---------- | -------- |
| BEGIN         | ABSENT, EMPTY            | owner signature                        | ENROLLING     | =          | =        |
| SEAL          | ENROLLING                | owner signature, second key chunk      | PENDING_PROOF | =          | =        |
| PRECOMPUTE    | PENDING_PROOF            | owner signature                        | PENDING_PROOF | =          | =        |
| ACTIVATE      | PENDING_PROOF            | owner signature **and** proof (type 1) | ACTIVE        | =          | +1       |
| CANCEL        | ENROLLING, PENDING_PROOF | owner signature, generation < 2^64 − 1 | EMPTY         | +1         | =        |
| INCREMENT     | ACTIVE                   | proof (type 2), any submitter          | ACTIVE        | =          | +1       |
| REVOKE        | ACTIVE                   | proof (type 3), any submitter          | REVOKED       | =          | +1       |
| CLOSE_REVOKED | REVOKED                  | owner signature                        | REVOKED       | =          | =        |
| ROTATE        | any                      | –                                      | rejected      |            |          |
| RECOVER       | any                      | –                                      | rejected      |            |          |

Any other combination is rejected (InvalidState, 0x65). UploadKey's first chunk and the
precomputation steps do not change the record. CreateStage, fragments, CloseStage and
CreateCounter are not identity transitions: CreateStage and fragments are refused for a
REVOKED identity, CreateCounter is allowed only in ACTIVE.

Side effects:

- BEGIN creates the identity (if ABSENT) and the key PDA for the current generation, and
  records it; it clears the recorded digest and precomputation.
- SEAL records the key digest.
- CANCEL closes the key account and, if one exists, the precomputation (rent to the
  owner), and clears the identity's key, digest and precomputation fields.
- ACTIVATE records the activation slot; REVOKE records the revocation slot.
- INCREMENT adds exactly 1 to the identity's counter and stores the consumed nonce.
- Every successful ACTIVATE, INCREMENT and REVOKE consumes the stage it used.
- CLOSE_REVOKED closes the key and precomputation accounts (rent to the owner). The
  identity keeps its REVOKED record.

## 3. Lifecycle paths

- **Complete enrollment**: ABSENT → BEGIN → ENROLLING → UploadKey ×2 (SEAL) →
  PENDING_PROOF → PrecomputeInit, Grow ×3, Derive ×n, Finalize → ACTIVATE → ACTIVE.
- **Incomplete registration**: an identity may stay in ENROLLING or PENDING_PROOF
  indefinitely. Nothing it holds can authorize anything. The owner can CANCEL at any
  time to reclaim the key and precomputation rent; a new BEGIN then starts the next
  generation.
- **Cancellation**: owner only, before activation. Uploads, precomputations and proofs
  made for the cancelled generation can never be used again (the generation is part of
  the key PDA seeds, the precomputation seeds and every signed message).
- **Use**: INCREMENT repeatedly; each needs a fresh authorization for the next nonce.
- **Revocation**: REVOKE with an ML-DSA authorization; then optionally CLOSE_REVOKED.
- **Rotation and recovery**: explicitly unsupported (tags 0x2e and 0x2f return
  Unsupported, 0x6c). A lost ML-DSA key leaves the identity ACTIVE and unusable; a
  revoked owner address cannot enroll again.

## 4. Invariants

| Id  | Invariant                                                                                                   | Evidence                                                                   |
| --- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| I1  | generation and sequence never decrease                                                                      | model (exhaustive), Rattle model run as ordinary Rust, harness             |
| I2  | ACTIVE is left only by a proved REVOKE; REVOKED is terminal                                                 | model, Rattle-model transcript, adversarial "ACTIVE:" and "REVOKED:" cases |
| I3  | a classical signature alone never activates, replaces, revokes or reactivates a key                         | model (proof flag), adversarial cases, demo                                |
| I4  | every proved operation consumes exactly one nonce (sequence + 1); a nonce is never accepted twice           | model, replay and concurrent-relayer cases                                 |
| I5  | a proof is valid only for its operation type, program, network id, owner, key digest, generation and expiry | eleven single-field mutation cases, cross-implementation vectors           |
| I6  | the identity account is never closed or reinitialized                                                       | no close path; `write_identity` refuses non-zero data; tombstone cases     |
| I7  | the counter changes only by +1, after a successful proved Increment for its own identity                    | counter cases, 75 recurring increments per configuration                   |
| I8  | only the stage's payer writes or closes a stage; a stage serves only its identity                           | staging cases                                                              |
| I9  | Activate uses the identity's own sealed key and its own finalized, integrity-checked precomputation         | precomputation coupling cases                                              |

Model checking here means exhaustive enumeration of a finite domain in ordinary Rust
tests and assertions; it is not formal verification. The Rattle compiler could not be
run (see REPORT.md, section 7).
