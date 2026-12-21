//! M5.4.1 precomputation account: layout, task map and lifecycle rules.
//!
//! Pure, allocation-free and free of `unsafe`. It is shared by the SBF program
//! (`program.rs`) and the host model tests (`model/`), so the rules tested on the host are
//! the rules the program executes. See STATE-MACHINE.md for the specification.
#![allow(dead_code)]

/// Exact final account length (header, key copy, tr, t1 hat rows, A hat entries).
pub const ACCOUNT_LEN: usize = 39_136;
/// Maximum data growth of one account in one instruction (Solana runtime limit).
pub const ALLOC_STEP: usize = 10_240;

pub const DISCRIMINATOR: [u8; 8] = *b"SQKPRE01";
pub const FORMAT_VERSION: u16 = 1;
pub const ALGORITHM_ML_DSA: u8 = 1;
pub const PARAMETER_SET_65: u8 = 65;

pub const STATE_INITIALIZING: u8 = 1;
pub const STATE_DERIVING: u8 = 2;
pub const STATE_FINALIZED: u8 = 3;

pub const KEY_BYTES: usize = 1952;
pub const TR_BYTES: usize = 64;
pub const POLY_BYTES: usize = 256 * 4;
pub const ROWS: usize = 6;
pub const COLUMNS: usize = 5;

// Header field offsets.
pub const OFF_DISCRIMINATOR: usize = 0;
pub const OFF_VERSION: usize = 8;
pub const OFF_ALGORITHM: usize = 10;
pub const OFF_PARAMETER_SET: usize = 11;
pub const OFF_STATE: usize = 12;
pub const OFF_BUMP: usize = 13;
pub const OFF_CURSOR: usize = 14;
pub const OFF_PROGRAM: usize = 16;
pub const OFF_AUTHORITY: usize = 48;
pub const OFF_KEY_ACCOUNT: usize = 80;
pub const OFF_KEY_DIGEST: usize = 112;
pub const OFF_RECIPIENT: usize = 144;
pub const OFF_INIT_SLOT: usize = 176;
pub const OFF_COMMITMENT: usize = 184;
pub const OFF_RESERVED: usize = 216;
pub const HEADER_LEN: usize = 256;

// Data regions.
pub const OFF_KEY: usize = HEADER_LEN;
pub const OFF_TR: usize = OFF_KEY + KEY_BYTES;
pub const OFF_T1HAT: usize = OFF_TR + TR_BYTES;
pub const OFF_AHAT: usize = OFF_T1HAT + ROWS * POLY_BYTES;
/// The precomputed values passed to the verifier: tr, t1 hat rows, A hat entries.
pub const OFF_DERIVED: usize = OFF_TR;
pub const DERIVED_LEN: usize = ACCOUNT_LEN - OFF_DERIVED;

/// Tasks: 0 = tr, 1..=6 = t1 hat row (task - 1), 7..=36 = A hat entry (row, column)
/// with task = 7 + 5 * row + column.
pub const TASKS: u16 = 1 + ROWS as u16 + (ROWS * COLUMNS) as u16;
pub const MAX_TASKS_PER_INSTRUCTION: u16 = 16;

/// PDA seed 1: algorithm, parameter set, purpose and format version (exactly 32 bytes).
pub const PDA_DOMAIN: &[u8; 32] = b"SolQrypt/ML-DSA-65/precompute/v1";
/// Domain of the key digest used as PDA seed 4.
pub const KEY_DIGEST_DOMAIN: &[u8] = b"SolQrypt/ML-DSA-65/public-key/v1";
/// Domain of the integrity commitment written by Finalize.
pub const INTEGRITY_DOMAIN: &[u8] = b"SolQrypt/ML-DSA-65/precompute/integrity/v1";
/// Header bytes covered by the commitment (everything before the commitment field).
pub const COMMITTED_HEADER_END: usize = OFF_COMMITMENT;

// Compile-time layout checks.
const _: () = assert!(OFF_TR == 2_208);
const _: () = assert!(OFF_T1HAT == 2_272);
const _: () = assert!(OFF_AHAT == 8_416);
const _: () = assert!(OFF_AHAT + ROWS * COLUMNS * POLY_BYTES == ACCOUNT_LEN);
const _: () = assert!(DERIVED_LEN == 36_928);
const _: () = assert!(OFF_RESERVED + 40 == HEADER_LEN);
const _: () = assert!(OFF_COMMITMENT + 32 == OFF_RESERVED);
const _: () = assert!(
    OFF_KEY.is_multiple_of(8)
        && OFF_TR.is_multiple_of(8)
        && OFF_T1HAT.is_multiple_of(8)
        && OFF_AHAT.is_multiple_of(8)
);
const _: () = assert!(HEADER_LEN + KEY_BYTES <= ALLOC_STEP);
const _: () = assert!(TASKS == 37);
const _: () = assert!(PDA_DOMAIN.len() == 32);

/// Lifecycle errors. The program maps them to `ProgramError::Custom(code())`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Owner, length, discriminator, version, algorithm, parameter set, state value,
    /// reserved bytes or cursor inconsistent with the state.
    InvalidAccount,
    /// Key account address or bytes differ from the header and key copy.
    KeyMismatch,
    /// The account address is not the canonical PDA of its seeds.
    AddressMismatch,
    /// Integrity commitment mismatch.
    IntegrityMismatch,
    /// A loaded coefficient is outside the range produced by the library.
    CoefficientRange,
    /// Missing or wrong authority signature.
    Unauthorized,
    /// Operation not allowed in the current state.
    InvalidTransition,
    /// Derive start, count or range invalid.
    InvalidTaskRange,
    /// The same account was passed in two roles.
    AccountAliasing,
    /// Close recipient differs from the header.
    RecipientMismatch,
    /// Init target is not an empty, system-owned account.
    AccountNotEmpty,
    /// Key account is not program-owned, read-only and 1952 bytes long.
    InvalidKeyAccount,
    /// Malformed instruction data.
    InvalidInstruction,
}

impl Error {
    pub const fn code(self) -> u32 {
        match self {
            Error::InvalidAccount => 0x50,
            Error::KeyMismatch => 0x51,
            Error::AddressMismatch => 0x52,
            Error::IntegrityMismatch => 0x53,
            Error::CoefficientRange => 0x54,
            Error::Unauthorized => 0x55,
            Error::InvalidTransition => 0x56,
            Error::InvalidTaskRange => 0x57,
            Error::AccountAliasing => 0x58,
            Error::RecipientMismatch => 0x59,
            Error::AccountNotEmpty => 0x5a,
            Error::InvalidKeyAccount => 0x5b,
            Error::InvalidInstruction => 0x5c,
        }
    }
}

/// Byte range `(offset, length)` of the value produced by `task`.
pub const fn task_region(task: u16) -> Option<(usize, usize)> {
    let t = task as usize;
    if task >= TASKS {
        None
    } else if t == 0 {
        Some((OFF_TR, TR_BYTES))
    } else if t <= ROWS {
        Some((OFF_T1HAT + (t - 1) * POLY_BYTES, POLY_BYTES))
    } else {
        Some((OFF_AHAT + (t - 1 - ROWS) * POLY_BYTES, POLY_BYTES))
    }
}

/// Lengths an account may have in a given state.
pub const fn length_allowed(state: u8, len: usize) -> bool {
    match state {
        STATE_INITIALIZING => len == ALLOC_STEP || len == 2 * ALLOC_STEP || len == 3 * ALLOC_STEP,
        STATE_DERIVING | STATE_FINALIZED => len == ACCOUNT_LEN,
        _ => false,
    }
}

/// Parsed header. Fields that are compared against accounts are kept as byte arrays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub state: u8,
    pub bump: u8,
    pub cursor: u16,
    pub program: [u8; 32],
    pub authority: [u8; 32],
    pub key_account: [u8; 32],
    pub key_digest: [u8; 32],
    pub recipient: [u8; 32],
    pub init_slot: u64,
    pub commitment: [u8; 32],
}

fn array32(data: &[u8], offset: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[offset..offset + 32]);
    out
}

/// Parse and validate the header of a whole account. Checks length against state,
/// constant fields, reserved bytes and the cursor/state relation (invariants I2, I3, I4).
pub fn parse(data: &[u8]) -> Result<Header, Error> {
    if data.len() < HEADER_LEN + KEY_BYTES {
        return Err(Error::InvalidAccount);
    }
    let state = data[OFF_STATE];
    let cursor = u16::from_le_bytes([data[OFF_CURSOR], data[OFF_CURSOR + 1]]);
    let cursor_ok = match state {
        STATE_INITIALIZING => cursor == 0,
        STATE_DERIVING => cursor <= TASKS,
        STATE_FINALIZED => cursor == TASKS,
        _ => false,
    };
    if data[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8] != DISCRIMINATOR
        || u16::from_le_bytes([data[OFF_VERSION], data[OFF_VERSION + 1]]) != FORMAT_VERSION
        || data[OFF_ALGORITHM] != ALGORITHM_ML_DSA
        || data[OFF_PARAMETER_SET] != PARAMETER_SET_65
        || !length_allowed(state, data.len())
        || !cursor_ok
        || data[OFF_RESERVED..HEADER_LEN].iter().any(|b| *b != 0)
    {
        return Err(Error::InvalidAccount);
    }
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&data[OFF_INIT_SLOT..OFF_INIT_SLOT + 8]);
    let header = Header {
        state,
        bump: data[OFF_BUMP],
        cursor,
        program: array32(data, OFF_PROGRAM),
        authority: array32(data, OFF_AUTHORITY),
        key_account: array32(data, OFF_KEY_ACCOUNT),
        key_digest: array32(data, OFF_KEY_DIGEST),
        recipient: array32(data, OFF_RECIPIENT),
        init_slot: u64::from_le_bytes(slot),
        commitment: array32(data, OFF_COMMITMENT),
    };
    // The commitment is zero until Finalize and must be set afterwards.
    let zero_commitment = header.commitment == [0u8; 32];
    if (state == STATE_FINALIZED) == zero_commitment {
        return Err(Error::InvalidAccount);
    }
    Ok(header)
}

/// Fields written by Init.
pub struct InitFields<'a> {
    pub bump: u8,
    pub program: &'a [u8; 32],
    pub authority: &'a [u8; 32],
    pub key_account: &'a [u8; 32],
    pub key_digest: &'a [u8; 32],
    pub recipient: &'a [u8; 32],
    pub init_slot: u64,
    pub key: &'a [u8],
}

/// Write the initial header and key copy into a freshly allocated, zeroed account of
/// `ALLOC_STEP` bytes. State INITIALIZING, cursor 0, commitment zero.
pub fn write_initial(data: &mut [u8], fields: &InitFields) -> Result<(), Error> {
    if data.len() != ALLOC_STEP || fields.key.len() != KEY_BYTES || data.iter().any(|b| *b != 0) {
        return Err(Error::InvalidAccount);
    }
    data[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8].copy_from_slice(&DISCRIMINATOR);
    data[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    data[OFF_ALGORITHM] = ALGORITHM_ML_DSA;
    data[OFF_PARAMETER_SET] = PARAMETER_SET_65;
    data[OFF_STATE] = STATE_INITIALIZING;
    data[OFF_BUMP] = fields.bump;
    data[OFF_PROGRAM..OFF_PROGRAM + 32].copy_from_slice(fields.program);
    data[OFF_AUTHORITY..OFF_AUTHORITY + 32].copy_from_slice(fields.authority);
    data[OFF_KEY_ACCOUNT..OFF_KEY_ACCOUNT + 32].copy_from_slice(fields.key_account);
    data[OFF_KEY_DIGEST..OFF_KEY_DIGEST + 32].copy_from_slice(fields.key_digest);
    data[OFF_RECIPIENT..OFF_RECIPIENT + 32].copy_from_slice(fields.recipient);
    data[OFF_INIT_SLOT..OFF_INIT_SLOT + 8].copy_from_slice(&fields.init_slot.to_le_bytes());
    data[OFF_KEY..OFF_KEY + KEY_BYTES].copy_from_slice(fields.key);
    Ok(())
}

/// Grow: allowed only while INITIALIZING. Returns the new length and the new state.
pub fn grow(state: u8, len: usize) -> Result<(usize, u8), Error> {
    if state != STATE_INITIALIZING || !length_allowed(state, len) {
        return Err(Error::InvalidTransition);
    }
    let target = len + ALLOC_STEP;
    if target >= ACCOUNT_LEN {
        Ok((ACCOUNT_LEN, STATE_DERIVING))
    } else {
        Ok((target, STATE_INITIALIZING))
    }
}

/// Derive: allowed only while DERIVING, strictly at the cursor. Returns the new cursor.
pub fn derive(state: u8, cursor: u16, start: u16, count: u16) -> Result<u16, Error> {
    if state != STATE_DERIVING {
        return Err(Error::InvalidTransition);
    }
    if start != cursor || count == 0 || count > MAX_TASKS_PER_INSTRUCTION {
        return Err(Error::InvalidTaskRange);
    }
    match start.checked_add(count) {
        Some(end) if end <= TASKS => Ok(end),
        _ => Err(Error::InvalidTaskRange),
    }
}

/// Finalize: allowed only while DERIVING with every task done.
pub fn finalize(state: u8, cursor: u16) -> Result<(), Error> {
    if state != STATE_DERIVING || cursor != TASKS {
        return Err(Error::InvalidTransition);
    }
    Ok(())
}

/// Close: allowed in every stored state (parse already rejected any other value).
pub fn close(state: u8) -> Result<(), Error> {
    match state {
        STATE_INITIALIZING | STATE_DERIVING | STATE_FINALIZED => Ok(()),
        _ => Err(Error::InvalidTransition),
    }
}

/// Verify: allowed only on a FINALIZED account.
pub fn verify(state: u8, cursor: u16) -> Result<(), Error> {
    if state != STATE_FINALIZED || cursor != TASKS {
        return Err(Error::InvalidTransition);
    }
    Ok(())
}

/// Instruction tags of the precomputation program. Staging uploads keep the
/// `receiver.rs` format, whose first byte is 0 or 1.
pub const TAG_INIT: u8 = 0x10;
pub const TAG_GROW: u8 = 0x11;
pub const TAG_DERIVE: u8 = 0x12;
pub const TAG_FINALIZE: u8 = 0x13;
pub const TAG_CLOSE: u8 = 0x14;
pub const TAG_VERIFY: u8 = 0x15;

/// Decoded lifecycle instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    Init,
    Grow,
    Derive { start: u16, count: u16 },
    Finalize,
    Close,
    Verify,
}

/// Decode instruction data. `None` means "not a lifecycle instruction" (a staging
/// upload); `Some(Err)` means a lifecycle tag with malformed data.
pub fn decode(data: &[u8]) -> Option<Result<Instruction, Error>> {
    let (tag, rest) = data.split_first()?;
    let decoded = match (*tag, rest.len()) {
        (TAG_INIT, 0) => Instruction::Init,
        (TAG_GROW, 0) => Instruction::Grow,
        (TAG_DERIVE, 4) => Instruction::Derive {
            start: u16::from_le_bytes([rest[0], rest[1]]),
            count: u16::from_le_bytes([rest[2], rest[3]]),
        },
        (TAG_FINALIZE, 0) => Instruction::Finalize,
        (TAG_CLOSE, 0) => Instruction::Close,
        (TAG_VERIFY, 0) => Instruction::Verify,
        (TAG_INIT..=TAG_VERIFY, _) => return Some(Err(Error::InvalidInstruction)),
        _ => return None,
    };
    Some(Ok(decoded))
}
