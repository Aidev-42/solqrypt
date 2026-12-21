# M5.4.1 precomputation account: state-machine specification

The rules below are implemented in `lifecycle.rs`, a pure module without `unsafe` that is
shared by the SBF program and by the host model tests (`model/`). The invariants are
written so that a later Rattle model can state them directly.

**No formal verification has been performed. Rattle is NOT RUN.**

## States

| State         | Stored value                                                                                                                      | Data length                                                         |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| UNINITIALIZED | not stored: the address holds no program-owned account                                                                            | 0 (System Program owner; lamports may be non-zero after prefunding) |
| INITIALIZING  | 1                                                                                                                                 | 10,240, 20,480 or 30,720                                            |
| DERIVING      | 2                                                                                                                                 | 39,136                                                              |
| FINALIZED     | 3                                                                                                                                 | 39,136                                                              |
| CLOSED        | not stored: Close zeroes the data and lamports and returns ownership to the System Program, so the address is UNINITIALIZED again | 0                                                                   |

## Instructions and transitions

`A` is the registration authority stored in the header. "Shared checks" means:

- the account is owned by the program;
- the length is allowed for the state;
- constant fields and reserved bytes are valid;
- the program id field matches;
- the key account is program-owned, read-only and 1,952 bytes;
- the key account address equals the header field;
- the key bytes equal the stored copy;
- the key digest recomputed from those bytes equals the header field;
- the account address is the PDA of the stored seeds and bump;
- the accounts are distinct.

| Instruction          | From                              | To                                    | Requirements                                                                                                                                                                                                                                                               | Writes                                                                      |
| -------------------- | --------------------------------- | ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| Init                 | UNINITIALIZED                     | INITIALIZING                          | payer and authority sign; payer, authority, recipient, key account, target and System Program pairwise distinct (so payer ≠ authority ≠ recipient); key account valid; target is the canonical PDA (seeds above, `find_program_address`); target system-owned with no data | creates or allocates 10,240 B; funds the rent of 39,136 B; header; key copy |
| Grow                 | INITIALIZING                      | INITIALIZING, or DERIVING at 39,136 B | shared checks; `A` signs                                                                                                                                                                                                                                                   | length + 10,240 (capped at 39,136); state                                   |
| Derive{start, count} | DERIVING                          | DERIVING                              | shared checks; `A` signs; `start == cursor`; 1 ≤ count ≤ 16; start + count ≤ 37 (checked)                                                                                                                                                                                  | regions of tasks [start, start + count); cursor                             |
| Finalize             | DERIVING with cursor = 37         | FINALIZED                             | shared checks; `A` signs                                                                                                                                                                                                                                                   | state, then commitment                                                      |
| Close                | INITIALIZING, DERIVING, FINALIZED | UNINITIALIZED                         | owner, header and PDA checks; `A` signs; recipient equals the header field and is writable; recipient and authority ≠ account (authority ≠ recipient already holds from Init)                                                                                              | zero data; all lamports to the recipient; owner System Program; length 0    |
| Verify               | FINALIZED                         | FINALIZED                             | `stage.rs` checks; shared checks; cursor = 37; commitment matches                                                                                                                                                                                                          | none in the precomputation account (counter only, via `policy::advance`)    |

Every other combination is rejected:

- a wrong state gives `InvalidTransition` (0x56);
- a bad start, count or range gives `InvalidTaskRange` (0x57);
- a missing or wrong signer gives `Unauthorized` (0x55);
- Init on an existing account gives `AccountNotEmpty` (0x5a).

## Tasks

| Task  | Value                                          |
| ----- | ---------------------------------------------- |
| 0     | tr = H(pk, 64)                                 |
| 1..6  | t̂1′ of row task − 1                            |
| 7..36 | Â(row, column), with task = 7 + 5·row + column |

Each task is computed in the instruction that stores it, from the key account bytes, which
are verified equal to the stored copy in that same instruction.

## Lifecycle invariants (I)

| Id  | Invariant                                                                                                                                                                              | Evidence                                                                          |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| I1  | The stored state only advances 1 → 2 → 3. Close is the only exit; there is no backward transition.                                                                                     | model `finalize_close_and_verify_rules`, `grow_reaches…`; R16, R29–R31            |
| I2  | INITIALIZING ⇔ length ∈ {10,240, 20,480, 30,720}; DERIVING or FINALIZED ⇔ length = 39,136.                                                                                             | model `parse_accepts_only_consistent_headers`; V04                                |
| I3  | The cursor is monotonic, and task k is written exactly once: k < cursor ⇔ written. Tasks cannot be skipped, duplicated or reordered; a stale or repeated Derive fails without writing. | model `derive_is_strictly_ordered…`, `every_ordered_schedule…`; R17–R25           |
| I4  | FINALIZED ⇒ cursor = 37 ∧ commitment ≠ 0 ∧ commitment = SHA-256(domain ‖ header[0..184] ‖ data[256..]). No instruction other than Close writes a FINALIZED account.                    | R28–R32; V03                                                                      |
| I5  | Every stored value equals f_task(pk) for the stored pk. No instruction accepts precomputed values as input.                                                                            | `reference.py` on 25 keys × 2 configurations; R33, R34                            |
| I6  | Account address = PDA(domain_v1, authority, key account, SHA-256(key domain ‖ pk), canonical bump). A different key, version, domain, authority or program gives a different address.  | R02–R04; V03 (bump, authority), V07                                               |
| I7  | Init succeeds only on an empty, system-owned account at the canonical address. Prefunded lamports neither block Init nor give control to the sender.                                   | R09, R10, R32, R35                                                                |
| I8  | All index arithmetic is checked, regions are computed from constants, and no region overlaps another or the header.                                                                    | model `layout_regions_tile_the_account`, `derive_is_strictly_ordered…` (overflow) |
| I9  | Close transfers every lamport to the recorded recipient, requires the authority signature, and never touches the counter account.                                                      | R37–R42                                                                           |
| I10 | Replay protection lives only in the counter account. Closing and recreating a precomputation account cannot reset it.                                                                  | R43; P01, P03                                                                     |
| I11 | At Init, the payer, registration authority and rent recipient are distinct accounts. Afterwards only the authority signs lifecycle instructions, and any fee payer may submit them.    | R44–R46                                                                           |

## Cryptographic correctness invariants (C)

| Id  | Invariant                                                                                                                                                                                                        |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C1  | Â(i,j) = `mld_polymat_expand_entry(ρ, j, i)` = `mld_poly_uniform(ρ ‖ j ‖ i)`, with ρ = pk[0..32].                                                                                                                |
| C2  | t̂1′_i = `mld_poly_ntt(mld_poly_shiftl(mld_unpack_pk_t1(pk, i)))`, the row sequence of `mld_sign_verify_internal`.                                                                                                |
| C3  | tr = `mld_H(·, 64, pk, 1952)`.                                                                                                                                                                                   |
| C4  | `sqk_verify` is `mld_sign_verify_internal` (externalmu = 0, empty context, 162-byte message) with only C1–C3 replaced by aligned, range-checked loads.                                                           |
| C5  | Unchanged: c̃ copy, z decoding, ‖z‖∞ < γ1 − β, μ = H(tr ‖ pre ‖ M), NTT(z), SampleInBall, NTT(c), hint decoding with every canonical check, UseHint, w1 packing, H(μ ‖ w1) to 48 bytes, constant-time comparison. |
| C6  | No reduced rounds, no other hash, no parameter change, no truncation, no shortcut. The original programs `verify.so` and `candidate.so` stay unchanged and serve as differential references.                     |
| C7  | Loaded Â coefficients are in [0, q) and t̂1′ coefficients are in (−94,279,689, 94,279,689), checked at derivation and at every load. These are the library's preconditions.                                       |
| C8  | Verdict(precomputed) = verdict(original program) = verdict(host fips204 0.5.1) on every tested input.                                                                                                            |
| C9  | An independent stdlib-only Python implementation of FIPS 204 (`reference.py`) reproduces Â exactly, tr exactly, and t̂1′ modulo q for every registered key.                                                       |

## Rattle-oriented statement (not executed)

The lifecycle state is the tuple (state, length, cursor, commitment_set). With
`TASKS = 37` and `STEP = 10,240`, the transition relation is:

| Instruction  | Transition                                                                      |
| ------------ | ------------------------------------------------------------------------------- |
| Init         | (⊥, 0, 0, F) → (1, STEP, 0, F)                                                  |
| Grow         | (1, L, 0, F) → (1, L + STEP, 0, F) if L + STEP < 39,136, else (2, 39,136, 0, F) |
| Derive(s, n) | (2, 39,136, c, F) → (2, 39,136, s + n, F) if s = c ∧ 1 ≤ n ≤ 16 ∧ s + n ≤ TASKS |
| Finalize     | (2, 39,136, TASKS, F) → (3, 39,136, TASKS, T)                                   |
| Close        | (x, L, c, b) → (⊥, 0, 0, F) for x ∈ {1, 2, 3}                                   |

The safety properties to prove are I1–I4 and I7–I8, as reachability invariants over this
relation. The functions `grow`, `derive`, `finalize`, `close`, `verify` and `parse` in
`lifecycle.rs` are written in the subset that `experiments/rattle/*.rs` already uses: pure
functions, no allocation, no unsafe, no traits beyond `Clone`, `Copy`, `PartialEq` and
`Debug`.
