# M5.5 key registry: architecture

Experimental, local only. See [README.md](README.md) for scope and
[STATE-MACHINE.md](STATE-MACHINE.md) for the normative lifecycle.

## 1. Overview

The registry binds one ML-DSA-65 public key to one Solana owner address and lets that key
authorize application operations. It is built on the M5.4.1 authenticated
precomputation, unchanged:

```
owner (Ed25519)          ML-DSA-65 key holder            relayer / payer (Ed25519)
      |  Begin, UploadKey, Precompute*, Cancel, CloseRevoked     |  CreateStage, fragments,
      v                                                          v  Increment, Revoke
+------------------+  key_account  +---------------+   +------------------------------+
| identity PDA     |-------------->| key PDA       |   | stage PDA (identity, payer)  |
| state, generation|  precompute   | (generation)  |   | nonce, expiry, 3309-byte sig |
| sequence, digest |-------+       +---------------+   +------------------------------+
+------------------+       |                                        |
        ^                  v                                        |
        |        +--------------------------+     sqk_verify        |
        +--------| precompute PDA (M5.4.1)  |<----------------------+
   policy step   | authority = identity PDA |   message = encode(identity, stage header)
                 +--------------------------+
                           |
                 counter PDA (identity): value, last nonce
```

Every account is a program-derived address created by the registry program through the
System Program. The public key and every signature reach the program only through
bounded upload transactions; no application account is written directly by the harness
for any positive test or measurement.

## 2. Accounts

| Account    | Seeds                                                    | Size (bytes) | Rent-exempt lamports | Closed by                        |
| ---------- | -------------------------------------------------------- | -----------: | -------------------: | -------------------------------- |
| Identity   | `"SolQrypt/ML-DSA-65/identity/v1"`, owner                |          256 |            2,672,640 | never (permanent record)         |
| Key        | `"SolQrypt/ML-DSA-65/key/v1"`, identity, generation (LE) |        2,080 |           15,367,680 | Cancel, CloseRevoked (owner)     |
| Precompute | M5.4.1 seeds; authority = identity PDA                   |       39,136 |          273,277,440 | Cancel, CloseRevoked (owner)     |
| Stage      | `"SolQrypt/ML-DSA-65/stage/v2"`, identity, payer         |        3,427 |           24,742,800 | CloseStage (its payer, any time) |
| Counter    | `"SolQrypt/ML-DSA-65/counter/v1"`, identity              |           64 |            1,336,320 | never (demonstration)            |

Rent values are measured in LiteSVM with the default rent parameters.

**Common header** (identity, key): discriminator (8), format version 1 (u16 LE),
algorithm 1 (ML-DSA), parameter set 65.

**Identity** (`SQIDNT01`): state 12, bump 13, zero 14..16, program 16, owner 48,
generation 80, sequence 88, key account 96, key digest 128, precomputation 160,
activated slot 192, revoked slot 200, reserved (zero) 208..256.

**Key** (`SQKEYA01`): state 12 (1 UPLOADING, 2 SEALED), bump 13, received u16 14,
identity 16, generation 48, digest 56 (zero until sealed), reserved 88..128, public key
128..2080. A SEALED key has exactly 1,952 bytes and a non-zero digest; an UPLOADING key
has fewer and a zero digest. Any other combination is rejected when parsed.

**Stage** (`SQ02`): payer 4, identity 36, nonce 68, expiry 76, used u16 84, bump 86,
reserved 87..118, signature 118..3427.

**Counter** (`SQCNTR01`): identity 8, value 40, last nonce 48 (initialized to 2^64 − 1),
bump 56, reserved 57..64.

**Precomputation**: the M5.4.1 layout, `lifecycle.rs` unchanged (discriminator
`SQKPRE01`, 39,136 bytes, SHA-256 integrity commitment). The identity PDA is its
authority and the owner its recipient. Its seeds bind the identity, the key account (and
so the generation) and the key digest.

**Key digest** = SHA-256(`"SolQrypt/ML-DSA-65/public-key/v1"` ‖ pk), computed on-chain
by the SHA-256 syscall when the second key chunk seals the key. It is the same digest as
M5.4.1, so the precomputation's key checks apply unchanged.

## 3. Signed message (162 bytes, empty ML-DSA context)

`sqk_verify` (M5.4.1) verifies exactly 162 bytes with an empty context. Every
ML-DSA-authorized operation signs this canonical encoding:

| Offset | Size | Field                                                       |
| -----: | ---: | ----------------------------------------------------------- |
|      0 |    8 | domain `"SolQrypt"`                                         |
|      8 |    1 | type: 1 enrollment proof, 2 counter increment, 3 revocation |
|      9 |    1 | protocol version 1                                          |
|     10 |   32 | network identity (build-time constant)                      |
|     42 |   32 | program address                                             |
|     74 |   32 | owner address                                               |
|    106 |   32 | key digest                                                  |
|    138 |    8 | generation (u64 LE)                                         |
|    146 |    8 | nonce (u64 LE) = identity sequence                          |
|    154 |    8 | expiry slot (u64 LE)                                        |

The program never receives the message. It rebuilds it from the identity record (owner,
key digest, generation, sequence), its own address, the build-time network identity, the
operation type implied by the instruction, and the stage header (nonce, expiry). A
signature therefore verifies only for one operation type, one program, one owner, one key,
one generation and one nonce, before its expiry slot.

Three independent implementations exist: Rust (`registry_lifecycle::encode_message`,
used by the program), Python (`registry_client.encode_message`) and JavaScript
(`check_message_vectors.mjs`). `vectors/message-vectors.json` holds eight vectors,
including boundary values, checked by all three. The program's own encoding is checked
end to end: every successful activation, increment and revocation, and the eleven
single-field mutations in the adversarial suite, depend on it.

The domain differs from the M5.x counter intent (`"SolQrypt/counter"`): byte 8 of a
registry message is a type in 1..3, never `/`.

**Network identity.** Solana programs cannot read the genesis hash. The identity is a
32-byte constant chosen at build time (`01..01` here; `A5..A5` in the diagnostic
`network_alt` build). It separates signatures made for differently configured builds; it
does not prove which cluster is executing the program. See THREAT-MODEL.md.

## 4. Instructions

Tags 0x20..0x2f. Data whose first byte is 0 or 1 is a signature fragment (the
`experiments/rattle/receiver.rs` format, unchanged). Other first bytes are rejected
with InvalidInstruction (0x6d).

| Tag  | Instruction    | Accounts                                                     | Classical signer | ML-DSA authorization |
| ---- | -------------- | ------------------------------------------------------------ | ---------------- | -------------------- |
| 0x20 | Begin          | payer s w, owner s, identity w, key w, System                | payer, owner     | –                    |
| 0x21 | UploadKey      | owner s, identity w, key w                                   | owner            | –                    |
| 0x22 | PrecomputeInit | payer s w, owner s, identity w, key, precompute w, System    | payer, owner     | –                    |
| 0x23 | Grow           | owner s, identity, key, precompute w                         | owner            | –                    |
| 0x24 | Derive         | same as Grow; data: start u16, count u16                     | owner            | –                    |
| 0x25 | Finalize       | same as Grow                                                 | owner            | –                    |
| 0x26 | CreateStage    | payer s w, identity, stage w, System                         | payer            | –                    |
| —    | fragment       | payer s, stage w, identity                                   | stage payer      | –                    |
| 0x27 | CloseStage     | payer s w, stage w                                           | stage payer      | –                    |
| 0x28 | Activate       | owner s, identity w, key, precompute, stage w                | owner            | type 1               |
| 0x29 | Cancel         | owner s w, identity w, key w, [precompute w]                 | owner            | –                    |
| 0x2a | CreateCounter  | payer s w, identity, counter w, System                       | payer            | –                    |
| 0x2b | Increment      | submitter s, identity w, key, precompute, stage w, counter w | any submitter    | type 2               |
| 0x2c | Revoke         | submitter s, identity w, key, precompute, stage w            | any submitter    | type 3               |
| 0x2d | CloseRevoked   | owner s w, identity w, key w, precompute w                   | owner            | –                    |
| 0x2e | Rotate         | –                                                            | –                | Unsupported (0x6c)   |
| 0x2f | Recover        | –                                                            | –                | Unsupported (0x6c)   |

Every instruction checks that the accounts it receives are distinct, that each account
is owned by the expected program and that each PDA matches its seeds with the stored
bump (or, at creation, the canonical bump).

**Key upload.** Exactly two chunks of 976 bytes, in order (1,216-byte transactions).
Short, long, duplicate, out-of-order and post-seal chunks are rejected. The second chunk
computes the digest, seals the key and moves the identity to PENDING_PROOF.

**Precomputation.** The M5.4.1 Init/Grow/Derive/Finalize logic with the identity PDA as
authority. Accepted only in PENDING_PROOF, only by the owner, only for the identity's
sealed key. The reference client uses three transactions (T1: Init, Grow ×3, Derive
0–6; T2: Derive 7–21; T3: Derive 22–36, Finalize).

**Staging.** A stage belongs to one (identity, payer) pair and only that payer can write
or close it. Fragments are 943/943/943/480 bytes with the receiver header (last flag,
offset, nonce, expiry). A fragment at offset 0 restarts the stage with the nonce and
expiry of its header, so a sender can always retry from the start; every other fragment
must continue the current nonce and expiry at exactly the next offset. An upload whose
expiry has passed is rejected. A successful operation consumes the stage (used = 0,
signature zeroed); a failed operation leaves it unchanged.

**Operations (Activate, Increment, Revoke).** In order: signer and aliasing checks;
identity record; operation-specific state (PENDING_PROOF for Activate, with the owner's
signature; ACTIVE for Increment and Revoke); the identity's sealed key; for Increment,
the identity's own counter; the stage (complete, nonce = sequence, slot ≤ expiry); the
precomputation (M5.4.1 checks, FINALIZED, integrity commitment recomputed); message
encoding; `sqk_verify` (invalid signature → Custom(65)); the policy transition
(`registry_policy::step`); state, sequence and slot updates; counter increment; stage
consumption.

## 5. Code organization

| File                    | Content                                                                                  | `unsafe`                    |
| ----------------------- | ---------------------------------------------------------------------------------------- | --------------------------- |
| `registry_policy.rs`    | identity state machine (pure function, no allocation); used by program, model and Rattle | none                        |
| `registry_lifecycle.rs` | layouts, parsers, message encoding, decoding, errors, network identity                   | none                        |
| `program.rs`            | Pinocchio entrypoint, loaders, instructions                                              | `ffi` module only (3 calls) |
| reused, unchanged       | `../precompute/lifecycle.rs`, `../precompute/precompute.c`, `../../rattle/receiver.rs`   | –                           |

The `ffi` module contains the same three calls as M5.4.1 (`sqk_derive`, `sqk_verify`,
`sol_sha256`) with the same documented invariants. The registry adds no C code: `build.sh`
compiles `../precompute/precompute.c` unchanged.

## 6. Design choices

- **Per-payer stages.** One stage per (identity, payer) means a malicious relayer can
  only fill or abandon its own stage. The owner, or any other relayer, can always submit
  the same or a newer authorization through a different stage. The stage seed is `v2`
  because the layout binds the identity and payer, unlike the M5.x stage.
- **Nonce = identity sequence.** One monotonic counter covers every ML-DSA-authorized
  operation of an identity, so an authorization is valid for exactly one operation slot
  and every success invalidates all outstanding authorizations for that nonce.
- **Generation.** Bound into every message and into the key PDA seeds. Cancel increments
  it, so nothing signed or uploaded for a cancelled attempt can be used afterwards.
- **No identity closure.** The identity is never closed, so its generation and sequence
  can never restart from zero and the address can never be reinitialized. The cost is a
  permanent 2,672,640-lamport record per owner.
- **REVOKED is terminal.** No rotation, no recovery, no re-enrollment (decision D1).
  The owner reclaims the key and precomputation rent with CloseRevoked.
- **Revocation by ML-DSA only** (D2): neither the owner's classical signature nor a
  relayer can revoke without a valid ML-DSA authorization. **Relayed operations** (D3):
  any fee payer may submit an Increment or Revoke carrying a valid authorization.
- **Prefund safety.** Account creation uses CreateAccount when the address holds no
  lamports, otherwise Transfer (shortfall only) + Allocate + Assign signed by the PDA, so
  sending lamports to a future PDA cannot block enrollment.
