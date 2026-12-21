# M5.5 key registry: threat model

Experimental, local only. This document states what the registry is designed to resist,
what it relies on, and what it does not address. Nothing here has been audited.

## 1. Assets

- The binding between an owner address and one ML-DSA-65 public key.
- The rule that an ACTIVE key is changed or revoked only with its own ML-DSA signatures.
- The integrity of state authorized by the key: here, the demonstration counter.
- The rent held by registry accounts.

## 2. Trust model of the initial registration

**Trust on first use, anchored in the classical owner key.** The identity PDA is derived
from the owner's address, and Begin, UploadKey, the precomputation steps, Activate and
Cancel require the owner's Ed25519 signature. Whoever controls the owner key when the
enrollment completes decides which ML-DSA key is bound. The proof of possession shows
that the enrolling party holds the private key of the uploaded ML-DSA key, for this
program, network identity, owner, key digest and generation; it does not show who that
party is.

Consequences:

- **Before activation**, compromise of the owner's Ed25519 key (classically, or by a
  quantum adversary able to forge Ed25519) allows the attacker to enroll a key of their
  choice, or to cancel the legitimate enrollment repeatedly. The registry cannot
  distinguish this from the legitimate owner.
- **After activation**, the owner key has no power over the binding: it cannot replace,
  cancel, revoke or reactivate the key (decisions D1, D2; adversarial cases "ACTIVE:").
  Its remaining powers are CloseRevoked after a revocation and paying fees.
- Whether the owner address should be trusted at enrollment time is the integrator's
  decision. Off-chain identity proofing, attestations or a delay before first use are
  out of scope.

## 3. Limitations of Solana's classical transaction signatures

Every Solana transaction is authorized and paid by Ed25519 signatures. The ML-DSA layer
is an application-level authorization verified by the program; it does not replace them.

- A party able to forge Ed25519 signatures can spend the SOL of any fee payer or owner,
  submit, reorder or censor transactions it controls, and close stages it pays for. It
  cannot produce a valid ML-DSA authorization, so it cannot use, replace or revoke an
  ACTIVE key.
- Transaction ordering, inclusion and fee payment are protected only classically.
  A relayer or validator can delay or drop an authorized operation; the expiry slot
  bounds how long an authorization stays usable.
- Program deployment and upgrades are controlled by the classical upgrade authority. An
  upgrade can change every rule of the registry. These programs are never deployed;
  any deployment would have to address upgrade authority (for example, making the
  program immutable) separately.
- Account ownership and rent depend on runtime rules (System Program, owner checks)
  that are not post-quantum.

## 4. Network identity

Solana programs cannot read the genesis hash of the cluster running them. The network
identity is a 32-byte constant fixed when the program is built (`01..01` in LiteSVM, and
`A5..A5` for the alternate build). It provides domain separation between builds with
different constants: a signature for one is rejected by the other (adversarial case
"alternate-network build").

It does **not** independently authenticate the runtime cluster. If the same binary, with
the same program address, ran on two clusters and an identity reached the same
generation and sequence on both, an authorization made on one could be replayed on the
other. This configuration is experimental; a real deployment would need a different
mechanism or explicit operational separation.

## 5. Adversaries and controls

| Adversary / threat                                       | Control                                                                                              | Evidence (adversarial suite unless stated)          |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| Stranger enrolls for another owner                       | identity PDA bound to the owner; owner signature required                                            | "begin: stranger …", "key upload by a stranger"     |
| Holder of the owner key only, after activation           | ACTIVE leaves only through a proved REVOKE; Begin, Cancel, uploads and precomputation refused        | "ACTIVE: …" cases, demo section 3                   |
| Activation without the private key                       | proof of possession verified on-chain before ACTIVE                                                  | 200 malformed proofs, wrong-key and context cases   |
| Replay of an authorization                               | nonce = sequence, consumed on success; stage consumed                                                | replay, second-relayer and consumed-stage cases     |
| Cross-operation / cross-key / cross-owner reuse          | type, program, network id, owner, digest, generation, nonce and expiry bound in the 162-byte message | eleven single-field mutations                       |
| Reuse after cancellation                                 | generation increments; bound in seeds and messages                                                   | "proof from a cancelled generation"                 |
| Reuse after revocation                                   | REVOKED terminal; uploads, stages and operations refused                                             | "REVOKED: …" cases, 25 identities × post-revocation |
| Malicious relayer writes or substitutes another stage    | stage PDA per (identity, payer); payer-only writes; identity checked                                 | "stage write by a non-payer", "stage of another …"  |
| Malicious relayer withholds or abandons an authorization | the owner or another payer submits through its own stage; the withheld stage becomes stale           | "withheld relayer stage …"                          |
| Duplicate, reordered or mixed fragments                  | receiver.rs rules: exact next offset, same nonce and expiry; offset 0 restarts                       | staging fragment cases                              |
| Expired authorization                                    | expiry checked at upload and at verification                                                         | expiry cases, "wrong_expiry" malformed proofs       |
| Substituted key, precomputation or counter account       | stored addresses, PDA checks with stored bumps, key and digest comparison                            | precomputation coupling and counter cases           |
| Corrupted precomputation                                 | M5.4.1 integrity commitment recomputed before every verification                                     | harness-injected corruption case                    |
| Account aliasing                                         | all accounts of an instruction must be distinct                                                      | aliasing cases                                      |
| Prefunding a future PDA to block creation                | Transfer + Allocate + Assign path                                                                    | "begin with prefunded identity and key PDAs"        |
| Reinitialization of an identity                          | identity never closed; `write_identity` refuses non-zero data                                        | tombstone cases, model                              |
| Unsupported rotation or recovery requests                | rejected by tag                                                                                      | "rotate/recover is unsupported"                     |
| Compute exhaustion                                       | every verification ≤ 1,400,000 CU (max 995,368 v1, 796,931 v2); fixed-size inputs                    | REPORT.md                                           |

## 6. Known gaps and residual risks

- **Stolen ML-DSA private key.** The thief can authorize increments and revoke the
  identity (D2, D3). There is no way to replace the key; revocation is the only response
  and it requires the key itself.
- **Lost ML-DSA private key.** The identity stays ACTIVE and unusable forever; the owner
  cannot revoke it or reclaim its rent. Recovery is explicitly unsupported.
- **Availability.** Relayers and validators can censor. Each operation needs one
  authorization per nonce, so authorizations cannot be pre-signed for future nonces in
  parallel; concurrent authorizations for the same nonce resolve to one success.
- **Rent.** Anyone can create stages for a non-revoked identity at their own cost; this
  affects only the creator. The identity record (2,672,640 lamports) is never returned.
- **Classical-only cancellation griefing before activation** by a compromised owner key
  (section 2).
- **Host signer.** `m55-signer` derives synthetic keys from public labels and is not
  constant-time reviewed; it must never handle real keys.
- **Implementation assurance.** The C verifier is mldsa-native v2.1.0 with the M5.4.1
  changes; the registry logic is tested exhaustively on finite domains and by
  adversarial tests, but it is neither audited nor formally verified. The Rattle
  compiler could not be run (REPORT.md, section 7).
- **Runtime fidelity.** All results come from LiteSVM 0.15.2; no real cluster was used.
