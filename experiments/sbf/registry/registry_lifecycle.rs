//! M5.5 key registry: account layouts, canonical 162-byte message encoding and checks.
//!
//! Pure, allocation-free and free of `unsafe`. Shared by the SBF program (`program.rs`)
//! and the host tests (`model/`). The identity state machine itself is in
//! `registry_policy.rs`, which is also the input of the Rattle model.
#![allow(dead_code)]

// Both crates that compile this module declare `registry_policy` at their root.
use crate::registry_policy as crate_policy;

/// Experimental network identity, fixed at build time. Solana programs cannot read the
/// genesis hash, so this value does not authenticate the runtime cluster; it separates
/// builds made for different clusters. `01..01` matches the synthetic genesis of the
/// earlier experiments. The `network_alt` diagnostic build uses `A5..A5`.
#[cfg(not(network_alt))]
pub const NETWORK_ID: [u8; 32] = [0x01; 32];
#[cfg(network_alt)]
pub const NETWORK_ID: [u8; 32] = [0xA5; 32];

pub const ALGORITHM_ML_DSA: u8 = 1;
pub const PARAMETER_SET_65: u8 = 65;
pub const FORMAT_VERSION: u16 = 1;
pub const KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;

// ---------------------------------------------------------------------------------------
// Signed messages: canonical 162-byte encoding, empty ML-DSA context
// ---------------------------------------------------------------------------------------
pub const MESSAGE_BYTES: usize = 162;
pub const MESSAGE_DOMAIN: [u8; 8] = *b"SolQrypt";
pub const MESSAGE_VERSION: u8 = 1;
pub const MSG_ENROLLMENT_PROOF: u8 = 1;
pub const MSG_COUNTER_INCREMENT: u8 = 2;
pub const MSG_REVOCATION: u8 = 3;

/// Fields of a signed message, in encoding order after the domain, type and version.
pub struct MessageFields<'a> {
    pub kind: u8,
    pub network: &'a [u8; 32],
    pub program: &'a [u8; 32],
    pub owner: &'a [u8; 32],
    pub key_digest: &'a [u8; 32],
    pub generation: u64,
    pub nonce: u64,
    pub expiry: u64,
}

/// Canonical encoding. Offsets: domain 0, type 8, version 9, network 10, program 42,
/// owner 74, key digest 106, generation 138, nonce 146, expiry 154 (integers LE).
pub fn encode_message(f: &MessageFields) -> [u8; MESSAGE_BYTES] {
    let mut m = [0u8; MESSAGE_BYTES];
    m[0..8].copy_from_slice(&MESSAGE_DOMAIN);
    m[8] = f.kind;
    m[9] = MESSAGE_VERSION;
    m[10..42].copy_from_slice(f.network);
    m[42..74].copy_from_slice(f.program);
    m[74..106].copy_from_slice(f.owner);
    m[106..138].copy_from_slice(f.key_digest);
    m[138..146].copy_from_slice(&f.generation.to_le_bytes());
    m[146..154].copy_from_slice(&f.nonce.to_le_bytes());
    m[154..162].copy_from_slice(&f.expiry.to_le_bytes());
    m
}

const _: () = assert!(154 + 8 == MESSAGE_BYTES);

// ---------------------------------------------------------------------------------------
// PDA seeds (each at most 32 bytes)
// ---------------------------------------------------------------------------------------
pub const IDENTITY_SEED: &[u8] = b"SolQrypt/ML-DSA-65/identity/v1";
pub const KEY_SEED: &[u8] = b"SolQrypt/ML-DSA-65/key/v1";
pub const STAGE_SEED: &[u8] = b"SolQrypt/ML-DSA-65/stage/v2";
pub const COUNTER_SEED: &[u8] = b"SolQrypt/ML-DSA-65/counter/v1";
const _: () = assert!(IDENTITY_SEED.len() <= 32 && KEY_SEED.len() <= 32);
const _: () = assert!(STAGE_SEED.len() <= 32 && COUNTER_SEED.len() <= 32);

// ---------------------------------------------------------------------------------------
// Identity account (256 bytes)
// ---------------------------------------------------------------------------------------
pub const IDENTITY_LEN: usize = 256;
pub const IDENTITY_DISCRIMINATOR: [u8; 8] = *b"SQIDNT01";
pub const ID_STATE: usize = 12;
pub const ID_BUMP: usize = 13;
pub const ID_PROGRAM: usize = 16;
pub const ID_OWNER: usize = 48;
pub const ID_GENERATION: usize = 80;
pub const ID_SEQUENCE: usize = 88;
pub const ID_KEY_ACCOUNT: usize = 96;
pub const ID_KEY_DIGEST: usize = 128;
pub const ID_PRECOMPUTE: usize = 160;
pub const ID_ACTIVATED_SLOT: usize = 192;
pub const ID_REVOKED_SLOT: usize = 200;
pub const ID_RESERVED: usize = 208;

// ---------------------------------------------------------------------------------------
// Key account (128-byte header + 1952-byte public key)
// ---------------------------------------------------------------------------------------
pub const KEY_HEADER_LEN: usize = 128;
pub const KEY_ACCOUNT_LEN: usize = KEY_HEADER_LEN + KEY_BYTES;
pub const KEY_DISCRIMINATOR: [u8; 8] = *b"SQKEYA01";
pub const KEY_STATE_UPLOADING: u8 = 1;
pub const KEY_STATE_SEALED: u8 = 2;
pub const KA_STATE: usize = 12;
pub const KA_BUMP: usize = 13;
pub const KA_RECEIVED: usize = 14;
pub const KA_IDENTITY: usize = 16;
pub const KA_GENERATION: usize = 48;
pub const KA_DIGEST: usize = 56;
pub const KA_RESERVED: usize = 88;
/// Key uploads: exactly two chunks of 976 bytes, in order.
pub const KEY_CHUNK: usize = 976;
const _: () = assert!(2 * KEY_CHUNK == KEY_BYTES);

// ---------------------------------------------------------------------------------------
// Stage account (118-byte header + 3309-byte signature)
// ---------------------------------------------------------------------------------------
pub const STAGE_HEADER_LEN: usize = 118;
pub const STAGE_LEN: usize = STAGE_HEADER_LEN + SIGNATURE_BYTES;
pub const STAGE_MAGIC: [u8; 4] = *b"SQ02";
pub const ST_PAYER: usize = 4;
pub const ST_IDENTITY: usize = 36;
pub const ST_NONCE: usize = 68;
pub const ST_EXPIRY: usize = 76;
pub const ST_USED: usize = 84;
pub const ST_BUMP: usize = 86;
pub const ST_RESERVED: usize = 87;

// ---------------------------------------------------------------------------------------
// Counter account (64 bytes)
// ---------------------------------------------------------------------------------------
pub const COUNTER_LEN: usize = 64;
pub const COUNTER_DISCRIMINATOR: [u8; 8] = *b"SQCNTR01";
pub const CT_IDENTITY: usize = 8;
pub const CT_VALUE: usize = 40;
pub const CT_LAST_NONCE: usize = 48;
pub const CT_BUMP: usize = 56;
pub const CT_RESERVED: usize = 57;

const _: () = assert!(ID_RESERVED + 48 == IDENTITY_LEN);
const _: () = assert!(KA_RESERVED + 40 == KEY_HEADER_LEN);
const _: () = assert!(ST_RESERVED + 31 == STAGE_HEADER_LEN);
const _: () = assert!(CT_RESERVED + 7 == COUNTER_LEN);

/// Registry errors (`ProgramError::Custom(code)`). The precomputation account keeps the
/// M5.4.1 codes 0x50..0x5c, and an invalid signature keeps code 65.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidIdentity,
    InvalidKeyAccount,
    InvalidStage,
    InvalidCounter,
    Unauthorized,
    InvalidState,
    InvalidUpload,
    NonceMismatch,
    Expired,
    StageIncomplete,
    AddressMismatch,
    AccountAliasing,
    Unsupported,
    InvalidInstruction,
    PrecomputeMismatch,
}

impl Error {
    pub const fn code(self) -> u32 {
        match self {
            Error::InvalidIdentity => 0x60,
            Error::InvalidKeyAccount => 0x61,
            Error::InvalidStage => 0x62,
            Error::InvalidCounter => 0x63,
            Error::Unauthorized => 0x64,
            Error::InvalidState => 0x65,
            Error::InvalidUpload => 0x66,
            Error::NonceMismatch => 0x67,
            Error::Expired => 0x68,
            Error::StageIncomplete => 0x69,
            Error::AddressMismatch => 0x6a,
            Error::AccountAliasing => 0x6b,
            Error::Unsupported => 0x6c,
            Error::InvalidInstruction => 0x6d,
            Error::PrecomputeMismatch => 0x6e,
        }
    }
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(b)
}

fn array32(data: &[u8], offset: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[offset..offset + 32]);
    out
}

fn header_ok(data: &[u8], len: usize, discriminator: &[u8; 8]) -> bool {
    data.len() == len
        && data[0..8] == *discriminator
        && u16::from_le_bytes([data[8], data[9]]) == FORMAT_VERSION
        && data[10] == ALGORITHM_ML_DSA
        && data[11] == PARAMETER_SET_65
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub state: u8,
    pub bump: u8,
    pub program: [u8; 32],
    pub owner: [u8; 32],
    pub generation: u64,
    pub sequence: u64,
    pub key_account: [u8; 32],
    pub key_digest: [u8; 32],
    pub precompute: [u8; 32],
}

pub fn parse_identity(data: &[u8]) -> Result<Identity, Error> {
    if !header_ok(data, IDENTITY_LEN, &IDENTITY_DISCRIMINATOR)
        || !(crate_policy::EMPTY..=crate_policy::REVOKED).contains(&data[ID_STATE])
        || data[14] != 0
        || data[15] != 0
        || data[ID_RESERVED..].iter().any(|b| *b != 0)
    {
        return Err(Error::InvalidIdentity);
    }
    Ok(Identity {
        state: data[ID_STATE],
        bump: data[ID_BUMP],
        program: array32(data, ID_PROGRAM),
        owner: array32(data, ID_OWNER),
        generation: u64_at(data, ID_GENERATION),
        sequence: u64_at(data, ID_SEQUENCE),
        key_account: array32(data, ID_KEY_ACCOUNT),
        key_digest: array32(data, ID_KEY_DIGEST),
        precompute: array32(data, ID_PRECOMPUTE),
    })
}

/// Initial identity record: EMPTY, generation 0, sequence 0.
pub fn write_identity(
    data: &mut [u8],
    bump: u8,
    program: &[u8; 32],
    owner: &[u8; 32],
) -> Result<(), Error> {
    if data.len() != IDENTITY_LEN || data.iter().any(|b| *b != 0) {
        return Err(Error::InvalidIdentity);
    }
    data[0..8].copy_from_slice(&IDENTITY_DISCRIMINATOR);
    data[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    data[10] = ALGORITHM_ML_DSA;
    data[11] = PARAMETER_SET_65;
    data[ID_STATE] = crate_policy::EMPTY;
    data[ID_BUMP] = bump;
    data[ID_PROGRAM..ID_PROGRAM + 32].copy_from_slice(program);
    data[ID_OWNER..ID_OWNER + 32].copy_from_slice(owner);
    Ok(())
}

/// Store state, generation and sequence (the only fields `registry_policy::step` changes).
pub fn store_progress(data: &mut [u8], state: u8, generation: u64, sequence: u64) {
    data[ID_STATE] = state;
    data[ID_GENERATION..ID_GENERATION + 8].copy_from_slice(&generation.to_le_bytes());
    data[ID_SEQUENCE..ID_SEQUENCE + 8].copy_from_slice(&sequence.to_le_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyAccount {
    pub state: u8,
    pub bump: u8,
    pub received: u16,
    pub identity: [u8; 32],
    pub generation: u64,
    pub digest: [u8; 32],
}

pub fn parse_key(data: &[u8]) -> Result<KeyAccount, Error> {
    if !header_ok(data, KEY_ACCOUNT_LEN, &KEY_DISCRIMINATOR)
        || data[KA_RESERVED..KEY_HEADER_LEN].iter().any(|b| *b != 0)
    {
        return Err(Error::InvalidKeyAccount);
    }
    let key = KeyAccount {
        state: data[KA_STATE],
        bump: data[KA_BUMP],
        received: u16::from_le_bytes([data[KA_RECEIVED], data[KA_RECEIVED + 1]]),
        identity: array32(data, KA_IDENTITY),
        generation: u64_at(data, KA_GENERATION),
        digest: array32(data, KA_DIGEST),
    };
    let consistent = match key.state {
        KEY_STATE_UPLOADING => (key.received as usize) < KEY_BYTES && key.digest == [0u8; 32],
        KEY_STATE_SEALED => key.received as usize == KEY_BYTES && key.digest != [0u8; 32],
        _ => false,
    };
    if !consistent {
        return Err(Error::InvalidKeyAccount);
    }
    Ok(key)
}

pub fn write_key_header(
    data: &mut [u8],
    bump: u8,
    identity: &[u8; 32],
    generation: u64,
) -> Result<(), Error> {
    if data.len() != KEY_ACCOUNT_LEN || data.iter().any(|b| *b != 0) {
        return Err(Error::InvalidKeyAccount);
    }
    data[0..8].copy_from_slice(&KEY_DISCRIMINATOR);
    data[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    data[10] = ALGORITHM_ML_DSA;
    data[11] = PARAMETER_SET_65;
    data[KA_STATE] = KEY_STATE_UPLOADING;
    data[KA_BUMP] = bump;
    data[KA_IDENTITY..KA_IDENTITY + 32].copy_from_slice(identity);
    data[KA_GENERATION..KA_GENERATION + 8].copy_from_slice(&generation.to_le_bytes());
    Ok(())
}

/// Key upload rule: the chunk at `offset` must be exactly the next one (976 bytes) while
/// the key is UPLOADING. Returns the new received length.
pub fn key_upload(key: &KeyAccount, offset: usize, len: usize) -> Result<usize, Error> {
    let received = key.received as usize;
    if key.state != KEY_STATE_UPLOADING
        || offset != received
        || len != KEY_CHUNK
        || received + len > KEY_BYTES
    {
        return Err(Error::InvalidUpload);
    }
    Ok(received + len)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage {
    pub payer: [u8; 32],
    pub identity: [u8; 32],
    pub nonce: u64,
    pub expiry: u64,
    pub used: usize,
    pub bump: u8,
}

pub fn parse_stage(data: &[u8]) -> Result<Stage, Error> {
    if data.len() != STAGE_LEN
        || data[0..4] != STAGE_MAGIC
        || data[ST_RESERVED..STAGE_HEADER_LEN].iter().any(|b| *b != 0)
    {
        return Err(Error::InvalidStage);
    }
    let used = u16::from_le_bytes([data[ST_USED], data[ST_USED + 1]]) as usize;
    if used > SIGNATURE_BYTES {
        return Err(Error::InvalidStage);
    }
    Ok(Stage {
        payer: array32(data, ST_PAYER),
        identity: array32(data, ST_IDENTITY),
        nonce: u64_at(data, ST_NONCE),
        expiry: u64_at(data, ST_EXPIRY),
        used,
        bump: data[ST_BUMP],
    })
}

pub fn write_stage_header(
    data: &mut [u8],
    bump: u8,
    payer: &[u8; 32],
    identity: &[u8; 32],
) -> Result<(), Error> {
    if data.len() != STAGE_LEN || data.iter().any(|b| *b != 0) {
        return Err(Error::InvalidStage);
    }
    data[0..4].copy_from_slice(&STAGE_MAGIC);
    data[ST_PAYER..ST_PAYER + 32].copy_from_slice(payer);
    data[ST_IDENTITY..ST_IDENTITY + 32].copy_from_slice(identity);
    data[ST_BUMP] = bump;
    Ok(())
}

/// Consume a verified stage: back to empty (signature bytes zeroed, nonce and expiry kept
/// for audit until the next first fragment overwrites them).
pub fn consume_stage(data: &mut [u8]) {
    data[ST_USED..ST_USED + 2].copy_from_slice(&0u16.to_le_bytes());
    data[STAGE_HEADER_LEN..].fill(0);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    pub identity: [u8; 32],
    pub value: u64,
    pub last_nonce: u64,
    pub bump: u8,
}

pub fn parse_counter(data: &[u8]) -> Result<Counter, Error> {
    if data.len() != COUNTER_LEN
        || data[0..8] != COUNTER_DISCRIMINATOR
        || data[CT_RESERVED..].iter().any(|b| *b != 0)
    {
        return Err(Error::InvalidCounter);
    }
    Ok(Counter {
        identity: array32(data, CT_IDENTITY),
        value: u64_at(data, CT_VALUE),
        last_nonce: u64_at(data, CT_LAST_NONCE),
        bump: data[CT_BUMP],
    })
}

pub fn write_counter(data: &mut [u8], bump: u8, identity: &[u8; 32]) -> Result<(), Error> {
    if data.len() != COUNTER_LEN || data.iter().any(|b| *b != 0) {
        return Err(Error::InvalidCounter);
    }
    data[0..8].copy_from_slice(&COUNTER_DISCRIMINATOR);
    data[CT_IDENTITY..CT_IDENTITY + 32].copy_from_slice(identity);
    data[CT_LAST_NONCE..CT_LAST_NONCE + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    data[CT_BUMP] = bump;
    Ok(())
}

/// Counter increment, exactly once per verified authorization. Returns the new value.
pub fn counter_increment(data: &mut [u8], nonce: u64) -> Result<u64, Error> {
    let counter = parse_counter(data)?;
    let value = counter.value.checked_add(1).ok_or(Error::InvalidCounter)?;
    data[CT_VALUE..CT_VALUE + 8].copy_from_slice(&value.to_le_bytes());
    data[CT_LAST_NONCE..CT_LAST_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
    Ok(value)
}

// ---------------------------------------------------------------------------------------
// Instructions
// ---------------------------------------------------------------------------------------
pub const TAG_BEGIN: u8 = 0x20;
pub const TAG_UPLOAD_KEY: u8 = 0x21;
pub const TAG_PRECOMPUTE_INIT: u8 = 0x22;
pub const TAG_PRECOMPUTE_GROW: u8 = 0x23;
pub const TAG_PRECOMPUTE_DERIVE: u8 = 0x24;
pub const TAG_PRECOMPUTE_FINALIZE: u8 = 0x25;
pub const TAG_CREATE_STAGE: u8 = 0x26;
pub const TAG_CLOSE_STAGE: u8 = 0x27;
pub const TAG_ACTIVATE: u8 = 0x28;
pub const TAG_CANCEL: u8 = 0x29;
pub const TAG_CREATE_COUNTER: u8 = 0x2a;
pub const TAG_INCREMENT: u8 = 0x2b;
pub const TAG_REVOKE: u8 = 0x2c;
pub const TAG_CLOSE_REVOKED: u8 = 0x2d;
pub const TAG_ROTATE: u8 = 0x2e;
pub const TAG_RECOVER: u8 = 0x2f;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction<'a> {
    Begin,
    UploadKey {
        offset: usize,
        chunk: &'a [u8],
    },
    PrecomputeInit,
    PrecomputeGrow,
    PrecomputeDerive {
        start: u16,
        count: u16,
    },
    PrecomputeFinalize,
    CreateStage,
    CloseStage,
    Activate,
    Cancel,
    CreateCounter,
    Increment,
    Revoke,
    CloseRevoked,
    /// Explicitly unsupported: key rotation and key recovery.
    Unsupported,
}

/// `None`: a staging fragment (receiver.rs format, first byte 0 or 1).
pub fn decode(data: &[u8]) -> Option<Result<Instruction<'_>, Error>> {
    let (tag, rest) = data.split_first()?;
    let decoded = match (*tag, rest.len()) {
        (TAG_BEGIN, 0) => Instruction::Begin,
        (TAG_UPLOAD_KEY, n) if n >= 2 => Instruction::UploadKey {
            offset: u16::from_le_bytes([rest[0], rest[1]]) as usize,
            chunk: &rest[2..],
        },
        (TAG_PRECOMPUTE_INIT, 0) => Instruction::PrecomputeInit,
        (TAG_PRECOMPUTE_GROW, 0) => Instruction::PrecomputeGrow,
        (TAG_PRECOMPUTE_DERIVE, 4) => Instruction::PrecomputeDerive {
            start: u16::from_le_bytes([rest[0], rest[1]]),
            count: u16::from_le_bytes([rest[2], rest[3]]),
        },
        (TAG_PRECOMPUTE_FINALIZE, 0) => Instruction::PrecomputeFinalize,
        (TAG_CREATE_STAGE, 0) => Instruction::CreateStage,
        (TAG_CLOSE_STAGE, 0) => Instruction::CloseStage,
        (TAG_ACTIVATE, 0) => Instruction::Activate,
        (TAG_CANCEL, 0) => Instruction::Cancel,
        (TAG_CREATE_COUNTER, 0) => Instruction::CreateCounter,
        (TAG_INCREMENT, 0) => Instruction::Increment,
        (TAG_REVOKE, 0) => Instruction::Revoke,
        (TAG_CLOSE_REVOKED, 0) => Instruction::CloseRevoked,
        (TAG_ROTATE | TAG_RECOVER, _) => Instruction::Unsupported,
        (TAG_BEGIN..=TAG_RECOVER, _) => return Some(Err(Error::InvalidInstruction)),
        (0 | 1, _) => return None,
        _ => return Some(Err(Error::InvalidInstruction)),
    };
    Some(Ok(decoded))
}
