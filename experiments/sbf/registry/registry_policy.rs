// M5.5 identity state machine. Pure integer logic in the subset used by
// experiments/rattle/policy.rs (no allocation, no traits, no unsafe), so the same file
// is compiled into the SBF program, the host tests and the Rattle model.
//
// An identity is (state, generation, sequence). `generation` counts enrollment attempts
// and `sequence` is the next nonce an ML-DSA-authorized operation must use. Both only
// grow, and the identity account is never closed.
//
// A proof is an ML-DSA-65 signature that the program has verified over the 162-byte
// message it built itself. The caller reports whether that signature verified and for
// which generation and nonce the message was built. This module never sees key material.

pub const ABSENT: u8 = 0;
pub const EMPTY: u8 = 1;
pub const ENROLLING: u8 = 2;
pub const PENDING_PROOF: u8 = 3;
pub const ACTIVE: u8 = 4;
pub const REVOKED: u8 = 5;

pub const BEGIN: u8 = 1;
pub const SEAL: u8 = 2;
pub const PRECOMPUTE: u8 = 3;
pub const ACTIVATE: u8 = 4;
pub const CANCEL: u8 = 5;
pub const INCREMENT: u8 = 6;
pub const REVOKE: u8 = 7;
pub const CLOSE_REVOKED: u8 = 8;
pub const ROTATE: u8 = 9;
pub const RECOVER: u8 = 10;

// Returns the next identity (state, generation, sequence), or None if the operation is
// rejected. `proof` is (verified, generation, nonce) of the signature the program checked
// (ignored by operations that need none). `slot` and `expiry` are the current slot and
// the expiry signed in the message (inclusive).
pub fn step(
    identity: (u8, u64, u64),
    op: u8,
    proof: (bool, u64, u64),
    slot: u64,
    expiry: u64,
) -> Option<(u8, u64, u64)> {
    let (state, generation, sequence) = identity;
    let (verified, proof_generation, proof_nonce) = proof;
    let proof = verified
        && proof_generation == generation
        && proof_nonce == sequence
        && slot <= expiry
        && sequence < u64::MAX;
    if op == BEGIN && (state == ABSENT || state == EMPTY) {
        return Some((ENROLLING, generation, sequence));
    }
    if op == SEAL && state == ENROLLING {
        return Some((PENDING_PROOF, generation, sequence));
    }
    if op == PRECOMPUTE && state == PENDING_PROOF {
        return Some((PENDING_PROOF, generation, sequence));
    }
    if op == ACTIVATE && state == PENDING_PROOF && proof {
        return Some((ACTIVE, generation, sequence + 1));
    }
    if op == CANCEL && (state == ENROLLING || state == PENDING_PROOF) && generation < u64::MAX {
        return Some((EMPTY, generation + 1, sequence));
    }
    if op == INCREMENT && state == ACTIVE && proof {
        return Some((ACTIVE, generation, sequence + 1));
    }
    if op == REVOKE && state == ACTIVE && proof {
        return Some((REVOKED, generation, sequence + 1));
    }
    if op == CLOSE_REVOKED && state == REVOKED {
        return Some((REVOKED, generation, sequence));
    }
    // ROTATE, RECOVER and every other combination are rejected.
    None
}
