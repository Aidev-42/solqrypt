# M5.4.1 architecture: authenticated on-chain public-key precomputation

Experimental and local only (LiteSVM). Not deployable, not audited, not FIPS validated or
certified, and not formally verified.

## 1. Problem

M5.4.0 measured that 76.6% of ML-DSA-65 verification on SBF depends only on the public
key (candidate configuration):

| Public-key-only work |            CU |
| -------------------- | ------------: |
| ExpandA              |     1,933,664 |
| tr = H(pk)           |       180,512 |
| NTT(t1·2^d)          |       132,252 |
| t1 unpack            |        24,582 |
| **Total**            | **2,271,010** |

Computing these values once per key, on chain, and reusing them is the only lever M5.4.0
found that could bring recurring verification under the standard 1,400,000 CU transaction
budget.

## 2. Architectures compared

| Criterion                                                           | A: one PDA per key (selected)                    | B: meta PDA + 6 row PDAs                                                 | C: Â only (C′: Â + tr)        |
| ------------------------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------ | ----------------------------- |
| Account size(s)                                                     | 39,136 B (measured)                              | ≈ 2,336 B + 6 × 6,272 B                                                  | ≈ 32,928 B (C′ ≈ 32,992 B)    |
| Rent-exempt deposit (simulator)                                     | 273,277,440 lamports (measured)                  | ≈ 284,413,440 (formula)                                                  | ≈ 230 M (formula)             |
| Accounts loaded per verification                                    | 1 precomputation account (+ key, stage, counter) | 7                                                                        | 1                             |
| Address checks per verification                                     | 1 PDA re-derivation                              | 7 (or 1 + 6 stored-address comparisons)                                  | 1                             |
| Recurring verification, max (measured for A; estimated for B and C) | v1 988,280 / v2 789,838                          | ≈ A + 10–15 k                                                            | C ≈ A + 337 k; C′ ≈ A + 157 k |
| Registration transactions (measured for A)                          | 3, max 1,038,691 CU                              | ≈ 3                                                                      | 2–3                           |
| Allocation                                                          | 1 create (10,240 B) + 3 growth instructions      | 7 single creates, no growth                                              | as A                          |
| Finalization                                                        | one atomic flag                                  | needs an aggregate over 7 accounts                                       | one flag                      |
| Substitution surface                                                | one account                                      | seven accounts; rows of different registrations or versions must not mix | one account                   |
| DoS surface                                                         | one account per authority                        | seven accounts per authority, partial states                             | as A                          |
| Versioning                                                          | version in the PDA seed and the header           | 7 accounts to migrate                                                    | as A                          |

The C and C′ figures add back the M5.4.0 segment costs that they do not store: tr 180,512
and 6 × (4,097 + 22,042). They are estimates, not measurements.

**Why A.** The lowest CU was not the deciding factor: A and B are within about 2% of each
other. A was chosen because:

- it has a single lifecycle with an atomic finalization;
- its substitution surface is the smallest: one account, checked by owner, canonical PDA,
  header, exact key bytes and integrity commitment;
- closure is simple.

Its cost is that the account must be grown in three further instructions, because the
runtime allows at most 10,240 bytes of growth per instruction. This was tested (R15) and
works.

## 3. Roles and namespace

| Role                       | Representation                                                                           | Authority over the account                                                                                                                                            |
| -------------------------- | ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Registration authority     | Solana signer; PDA seed 2 and header field                                               | signs Init, Grow, Derive, Finalize and Close; may itself pay the fees of Grow, Derive and Finalize (R46); cannot change finalized values (no such instruction exists) |
| Account payer              | Solana signer and writable account at Init; not stored                                   | funds the rent deposit and the Init transaction fee; must differ from the authority and the recipient (Init rejects aliasing, R44)                                    |
| Rent refund recipient      | address in the header, fixed at Init; must differ from the payer and the authority (R45) | receives every lamport on Close                                                                                                                                       |
| ML-DSA public-key identity | key account address + its exact 1,952 bytes                                              | PDA seeds 3 and 4; byte-for-byte copy in the account                                                                                                                  |
| Verification caller        | signer of the Verify transaction (stage payer, as in `stage.rs`)                         | none over the precomputation account; the authority need not be online                                                                                                |

**PDA seeds.**

| Seed | Content                                            |
| ---- | -------------------------------------------------- |
| 1    | `"SolQrypt/ML-DSA-65/precompute/v1"`               |
| 2    | registration authority                             |
| 3    | key account address                                |
| 4    | `SHA-256("SolQrypt/ML-DSA-65/public-key/v1" ‖ pk)` |

The canonical bump is required at Init and stored in the header.

Because the authority is in the namespace:

- a front-runner can only create accounts under its own authority (R36);
- it cannot initialize, mutate, finalize or close another authority's account
  (R13, R20, R27, R37).

**Tradeoff.** One key may have several finalized accounts, one per authority. Verification
accepts any of them (V11). This is safe because every value is derived by the program from
the same public key. It also means availability of a given account depends on its
authority, which may close it.

**What a Solana signature proves.** A Solana authority signature authorizes account
management only. **It is not proof of ownership of the ML-DSA private key.** Signature
authenticity is established only by ML-DSA verification of each intent.

## 4. Account layout (measured length 39,136 bytes)

All integers are little-endian. Coefficients are `int32` little-endian, exactly as
mldsa-native v2.1.0 produces them.

| Offset |      Bytes | Field                                                                             |
| -----: | ---------: | --------------------------------------------------------------------------------- |
|      0 |          8 | discriminator `SQKPRE01`                                                          |
|      8 |          2 | format version 1                                                                  |
|     10 |          1 | algorithm id 1 (ML-DSA)                                                           |
|     11 |          1 | parameter set 65                                                                  |
|     12 |          1 | state: 1 INITIALIZING, 2 DERIVING, 3 FINALIZED                                    |
|     13 |          1 | canonical bump                                                                    |
|     14 |          2 | next task cursor, 0..=37                                                          |
|     16 |         32 | program id                                                                        |
|     48 |         32 | registration authority                                                            |
|     80 |         32 | key account address                                                               |
|    112 |         32 | key digest (PDA seed 4)                                                           |
|    144 |         32 | rent refund recipient                                                             |
|    176 |          8 | init slot                                                                         |
|    184 |         32 | integrity commitment (zero until Finalize)                                        |
|    216 |         40 | reserved, zero                                                                    |
|    256 |      1,952 | canonical public key copy                                                         |
|  2,208 |         64 | tr = SHAKE256(pk, 64) — task 0                                                    |
|  2,272 |  6 × 1,024 | t̂1′_i = NTT(t1_i · 2^13), library representation, \|c\| < 94,279,689 — tasks 1..6 |
|  8,416 | 30 × 1,024 | Â(i,j) = RejNTTPoly(ρ ‖ j ‖ i), row-major, in [0, q) — task 7 + 5i + j            |

**Alignment.** Account data is 8-byte aligned, while `mld_poly` requires 32-byte
alignment. Every polynomial is therefore copied with `memcpy` into an aligned local and
range-checked before any library call. Account data is never cast to a C polynomial type.

**Compile-time checks.**

- `lifecycle.rs`: offsets, total length, 8-byte alignment of regions, task count.
- `precompute.c`: `_Static_assert`s on the region size, `mld_poly` size and alignment,
  `mld_polyvecl` layout, `int32_t` size and little-endian byte order.

## 5. Integrity commitment

Computed by Finalize, after on-chain derivation and after the state byte is set to
FINALIZED:

`SHA-256("SolQrypt/ML-DSA-65/precompute/integrity/v1" ‖ data[0..184] ‖ data[256..39,136])`

It covers every header field except the commitment itself and the reserved bytes (which
are checked to be zero), plus the key copy, tr, t̂1′ and Â.

Verify recomputes it by default. Measured cost: 19,715 CU (v1) and 19,713 CU (v2).

The commitment is defence in depth against post-finalization change. **It does not prove
correct derivation**: correctness comes from the program computing every value itself,
from the verified key bytes, in the instruction that stores it.

## 6. Verification

`Verify` performs every `stage.rs` check, then on the precomputation account:

- owner and exact length;
- constant fields (discriminator, version, algorithm, parameter set) and reserved bytes;
- state FINALIZED and cursor 37;
- program id field;
- key account address;
- recomputed key digest;
- byte-for-byte key comparison;
- canonical PDA re-derivation;
- integrity commitment;
- distinct accounts.

It then calls `sqk_verify`, a line-by-line copy of mldsa-native's `mld_sign_verify` and
`mld_sign_verify_internal` with an empty context. Only H(pk), ExpandA and the per-row
NTT(t1·2^d) are replaced by loads from the account.

Each `config` keeps its own row arithmetic:

- the reference (`MLD_CONFIG_REDUCE_RAM`) uses the lazy row sequence (pointwise, add,
  reduce);
- the candidate (serial FIPS 202) uses `polyvecl_pointwise_acc_montgomery` on the row.

Signature decoding, the z norm check, μ with the message and empty-context prefix,
SampleInBall, hint decoding with its canonical checks, UseHint, w1 packing, the final hash
and the constant-time comparison are the library's own code.

Replay and expiry protection is unchanged: the counter account and `policy::advance`, as
in `stage.rs`. The precomputation lifecycle never touches the counter, so closing and
recreating the account cannot reset replay protection (R43).
