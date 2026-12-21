#![no_std]
//! M5.4.1 experimental program: authenticated on-chain public-key precomputation for
//! ML-DSA-65 verification. Local LiteSVM use only; never deploy. Not part of the
//! workspace, the SDK or any distribution artifact; built only by build.sh here.
//!
//! Instructions (see STATE-MACHINE.md):
//!   staging upload  [payer s, stage w, counter, key]            receiver.rs format, as stage.rs
//!   0x10 Init       [payer s w, authority s, recipient, key, precompute w, system program]
//!   0x11 Grow       [authority s, key, precompute w]
//!   0x12 Derive     [authority s, key, precompute w]             start u16, count u16
//!   0x13 Finalize   [authority s, key, precompute w]
//!   0x14 Close      [authority s, recipient w, precompute w]
//!   0x15 Verify     [payer s, stage w, counter w, key, precompute]
//!
//! Unsafe code (approved for this experiment only) is confined to the `ffi` module: the
//! two calls into precompute.c and the SHA-256 syscall. Its invariants are stated there.
//!
//! Diagnostic builds (never eligible for acceptance): `--cfg integrity_off` skips the
//! integrity re-check in Verify; `--cfg checks_only` performs every Verify check and then
//! returns without the ML-DSA computation and without touching the counter.

#[path = "lifecycle.rs"]
mod lifecycle;
#[cfg_attr(checks_only, allow(dead_code))]
#[path = "../../rattle/policy.rs"]
mod policy;
#[allow(dead_code)]
#[path = "../../rattle/receiver.rs"]
mod receiver;

use lifecycle as lc;
use lifecycle::{Error, Header, Instruction as Ix};
use pinocchio::{
    ProgramResult,
    account_info::AccountInfo,
    cpi::invoke_signed,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::{Pubkey, create_program_address, try_find_program_address},
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};

pinocchio::program_entrypoint!(process, 6);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

const SYSTEM_PROGRAM: Pubkey = [0; 32];
const SIGNATURE_BYTES: usize = 3309;
const MESSAGE_BYTES: usize = 162;
const STAGE_BYTES: usize = 3427;
const COUNTER_BYTES: usize = 8;
/// Result codes of precompute.c.
const SQK_OK: i32 = 0;
#[cfg_attr(checks_only, allow(dead_code))]
const SQK_INVALID_SIGNATURE: i32 = -6;
const SQK_RANGE: i32 = -2;

const _: () = assert!(STAGE_BYTES == 118 + SIGNATURE_BYTES);

mod ffi {
    //! The only `unsafe` code of the program.
    #![cfg_attr(checks_only, allow(dead_code))]
    use super::lc::{DERIVED_LEN, KEY_BYTES};
    use super::{MESSAGE_BYTES, SIGNATURE_BYTES};

    extern "C" {
        fn sqk_derive(task: u32, pk: *const u8, out: *mut u8, out_len: u32) -> i32;
        fn sqk_verify(region: *const u8, m: *const u8, sig: *const u8) -> i32;
    }

    /// One registration task (see `lifecycle::task_region`).
    pub fn derive(task: u16, pk: &[u8; KEY_BYTES], out: &mut [u8]) -> i32 {
        let Ok(out_len) = u32::try_from(out.len()) else {
            return -3;
        };
        // SAFETY:
        // - `pk` is a live shared borrow of exactly 1952 bytes; sqk_derive reads at most
        //   1952 bytes through it and never writes it.
        // - `out` is a live exclusive borrow of `out_len` bytes; sqk_derive checks
        //   `out_len` against the task (64 or 1024) before writing and writes at most
        //   `out_len` bytes. `pk` and `out` belong to different accounts (the caller
        //   checked the account addresses are distinct), so they cannot overlap.
        // - Alignment: both are byte buffers; C copies through memcpy into 32-byte
        //   aligned locals and never casts them to mld_poly.
        // - Lifetime: C keeps no pointer after returning; no heap, no callbacks.
        unsafe { sqk_derive(u32::from(task), pk.as_ptr(), out.as_mut_ptr(), out_len) }
    }

    /// ML-DSA-65 verification with the precomputed region of a FINALIZED account.
    pub fn verify(
        region: &[u8; DERIVED_LEN],
        m: &[u8; MESSAGE_BYTES],
        sig: &[u8; SIGNATURE_BYTES],
    ) -> i32 {
        // SAFETY:
        // - `region`, `m` and `sig` are live shared borrows of exactly 36,928, 162 and
        //   3309 bytes (array types); sqk_verify reads at most these lengths and writes
        //   none of them.
        // - Alignment: byte buffers; every polynomial is memcpy'd into a 32-byte aligned
        //   local and range-checked before any library call.
        // - Lifetime: C keeps no pointer after returning; no heap, no callbacks.
        unsafe { sqk_verify(region.as_ptr(), m.as_ptr(), sig.as_ptr()) }
    }

    /// SHA-256 of the concatenation of `parts` (Solana sol_sha256 syscall).
    pub fn sha256(parts: &[&[u8]]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        // SAFETY:
        // - The syscall reads `parts.len()` (pointer, length) pairs from `parts`: a `&[u8]`
        //   is laid out as (data pointer, length) on SBF, the layout the runtime's
        //   SolBytes expects (Pinocchio's own PDA functions pass `&[&[u8]]` the same way).
        //   Each part is a live shared borrow for the duration of the call.
        // - `out` is a live, exclusively borrowed 32-byte buffer, the size of the result.
        // - The syscall keeps no pointer. Its return value is nonzero only for invalid
        //   memory, which these borrows exclude; it is still checked.
        let status = unsafe {
            pinocchio::syscalls::sol_sha256(
                parts.as_ptr() as *const u8,
                parts.len() as u64,
                out.as_mut_ptr(),
            )
        };
        (status == 0).then_some(out)
    }
}

fn fail(error: Error) -> ProgramError {
    ProgramError::Custom(error.code())
}

/// True when no two accounts share an address.
fn distinct(accounts: &[&AccountInfo]) -> bool {
    for (i, a) in accounts.iter().enumerate() {
        for b in &accounts[i + 1..] {
            if a.key() == b.key() {
                return false;
            }
        }
    }
    true
}

fn process(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match lc::decode(data) {
        None => stage(program, accounts, data, false),
        Some(Err(error)) => Err(fail(error)),
        Some(Ok(Ix::Verify)) => stage(program, accounts, data, true),
        Some(Ok(Ix::Init)) => init(program, accounts),
        Some(Ok(Ix::Grow)) => grow(program, accounts),
        Some(Ok(Ix::Derive { start, count })) => derive(program, accounts, start, count),
        Some(Ok(Ix::Finalize)) => finalize(program, accounts),
        Some(Ok(Ix::Close)) => close(program, accounts),
    }
}

/// Key account rules: program-owned, read-only, exactly 1952 bytes.
fn check_key_account(program: &Pubkey, key: &AccountInfo) -> Result<(), ProgramError> {
    if !key.is_owned_by(program) || key.is_writable() || key.data_len() != lc::KEY_BYTES {
        return Err(fail(Error::InvalidKeyAccount));
    }
    Ok(())
}

fn key_digest(public: &[u8]) -> Result<[u8; 32], ProgramError> {
    ffi::sha256(&[lc::KEY_DIGEST_DOMAIN, public]).ok_or(ProgramError::InvalidArgument)
}

/// The account address must be the PDA of the stored seeds and stored (canonical) bump.
fn check_address(
    program: &Pubkey,
    account: &AccountInfo,
    header: &Header,
) -> Result<(), ProgramError> {
    let bump = [header.bump];
    let seeds: [&[u8]; 5] = [
        lc::PDA_DOMAIN,
        &header.authority,
        &header.key_account,
        &header.key_digest,
        &bump,
    ];
    match create_program_address(&seeds, program) {
        Ok(address) if &address == account.key() => Ok(()),
        _ => Err(fail(Error::AddressMismatch)),
    }
}

/// Checks shared by Grow, Derive, Finalize and Verify (STATE-MACHINE.md, "shared checks").
fn check_precompute(
    program: &Pubkey,
    key: &AccountInfo,
    public: &[u8],
    precompute: &AccountInfo,
    data: &[u8],
) -> Result<Header, ProgramError> {
    if !precompute.is_owned_by(program) {
        return Err(fail(Error::InvalidAccount));
    }
    let header = lc::parse(data).map_err(fail)?;
    if &header.program != program {
        return Err(fail(Error::InvalidAccount));
    }
    if &header.key_account != key.key()
        || data[lc::OFF_KEY..lc::OFF_KEY + lc::KEY_BYTES] != *public
        || key_digest(public)? != header.key_digest
    {
        return Err(fail(Error::KeyMismatch));
    }
    check_address(program, precompute, &header)?;
    Ok(header)
}

fn commitment(data: &[u8]) -> Result<[u8; 32], ProgramError> {
    ffi::sha256(&[
        lc::INTEGRITY_DOMAIN,
        &data[..lc::COMMITTED_HEADER_END],
        &data[lc::HEADER_LEN..],
    ])
    .ok_or(ProgramError::InvalidArgument)
}

fn check_authority(authority: &AccountInfo, header: &Header) -> Result<(), ProgramError> {
    if !authority.is_signer() || authority.key() != &header.authority {
        return Err(fail(Error::Unauthorized));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------
// System Program CPIs, encoded by hand (bincode: u32 LE discriminant, then fields).
// ------------------------------------------------------------------------------------
fn system_create(
    payer: &AccountInfo,
    target: &AccountInfo,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
    signer: &[Signer],
) -> ProgramResult {
    let mut data = [0u8; 52];
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    data[12..20].copy_from_slice(&space.to_le_bytes());
    data[20..52].copy_from_slice(owner);
    let metas = [
        AccountMeta::writable_signer(payer.key()),
        AccountMeta::writable_signer(target.key()),
    ];
    let ix = Instruction {
        program_id: &SYSTEM_PROGRAM,
        data: &data,
        accounts: &metas,
    };
    invoke_signed(&ix, &[payer, target], signer)
}

fn system_transfer(from: &AccountInfo, to: &AccountInfo, lamports: u64) -> ProgramResult {
    let mut data = [0u8; 12];
    data[..4].copy_from_slice(&2u32.to_le_bytes());
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    let metas = [
        AccountMeta::writable_signer(from.key()),
        AccountMeta::writable(to.key()),
    ];
    let ix = Instruction {
        program_id: &SYSTEM_PROGRAM,
        data: &data,
        accounts: &metas,
    };
    invoke_signed(&ix, &[from, to], &[])
}

fn system_allocate(target: &AccountInfo, space: u64, signer: &[Signer]) -> ProgramResult {
    let mut data = [0u8; 12];
    data[..4].copy_from_slice(&8u32.to_le_bytes());
    data[4..12].copy_from_slice(&space.to_le_bytes());
    let metas = [AccountMeta::writable_signer(target.key())];
    let ix = Instruction {
        program_id: &SYSTEM_PROGRAM,
        data: &data,
        accounts: &metas,
    };
    invoke_signed(&ix, &[target], signer)
}

fn system_assign(target: &AccountInfo, owner: &Pubkey, signer: &[Signer]) -> ProgramResult {
    let mut data = [0u8; 36];
    data[..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(owner);
    let metas = [AccountMeta::writable_signer(target.key())];
    let ix = Instruction {
        program_id: &SYSTEM_PROGRAM,
        data: &data,
        accounts: &metas,
    };
    invoke_signed(&ix, &[target], signer)
}

// ------------------------------------------------------------------------------------
// Lifecycle instructions
// ------------------------------------------------------------------------------------
fn init(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, authority, recipient, key, precompute, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !payer.is_writable() || !authority.is_signer() {
        return Err(fail(Error::Unauthorized));
    }
    if system.key() != &SYSTEM_PROGRAM
        || !distinct(&[precompute, payer, authority, recipient, key, system])
        || !distinct(&[recipient, key, system])
    {
        return Err(fail(Error::AccountAliasing));
    }
    check_key_account(program, key)?;
    if !precompute.is_writable()
        || !precompute.is_owned_by(&SYSTEM_PROGRAM)
        || precompute.data_len() != 0
    {
        return Err(fail(Error::AccountNotEmpty));
    }
    let public = key.try_borrow_data()?;
    let digest = key_digest(&public)?;
    let seeds: [&[u8]; 4] = [lc::PDA_DOMAIN, authority.key(), key.key(), &digest];
    let Some((address, bump)) = try_find_program_address(&seeds, program) else {
        return Err(fail(Error::AddressMismatch));
    };
    if &address != precompute.key() {
        return Err(fail(Error::AddressMismatch));
    }

    let rent = Rent::get()?.minimum_balance(lc::ACCOUNT_LEN);
    let bump_seed = [bump];
    let signer_seeds = [
        Seed::from(lc::PDA_DOMAIN),
        Seed::from(authority.key()),
        Seed::from(key.key()),
        Seed::from(&digest),
        Seed::from(&bump_seed),
    ];
    let signer = [Signer::from(&signer_seeds)];
    let space = lc::ALLOC_STEP as u64;
    let present = precompute.lamports();
    if present == 0 {
        system_create(payer, precompute, rent, space, program, &signer)?;
    } else {
        // Prefunded address (anyone may transfer lamports to it): top up, then allocate
        // and assign with the PDA signature, which only this program can produce.
        let shortfall = rent.saturating_sub(present);
        if shortfall > 0 {
            system_transfer(payer, precompute, shortfall)?;
        }
        system_allocate(precompute, space, &signer)?;
        system_assign(precompute, program, &signer)?;
    }
    if !precompute.is_owned_by(program) || precompute.data_len() != lc::ALLOC_STEP {
        return Err(fail(Error::InvalidAccount));
    }
    let slot = Clock::get()?.slot;
    let mut data = precompute.try_borrow_mut_data()?;
    let fields = lc::InitFields {
        bump,
        program,
        authority: authority.key(),
        key_account: key.key(),
        key_digest: &digest,
        recipient: recipient.key(),
        init_slot: slot,
        key: &public,
    };
    lc::write_initial(&mut data, &fields).map_err(fail)
}

/// Accounts and checks common to Grow, Derive and Finalize.
fn managed<'a>(
    program: &Pubkey,
    accounts: &'a [AccountInfo],
) -> Result<(&'a AccountInfo, &'a AccountInfo, &'a AccountInfo), ProgramError> {
    let [authority, key, precompute] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !distinct(&[authority, key, precompute]) {
        return Err(fail(Error::AccountAliasing));
    }
    check_key_account(program, key)?;
    if !precompute.is_writable() {
        return Err(fail(Error::InvalidAccount));
    }
    Ok((authority, key, precompute))
}

fn grow(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let (authority, key, precompute) = managed(program, accounts)?;
    let (new_len, new_state) = {
        let public = key.try_borrow_data()?;
        let data = precompute.try_borrow_data()?;
        let header = check_precompute(program, key, &public, precompute, &data)?;
        check_authority(authority, &header)?;
        lc::grow(header.state, data.len()).map_err(fail)?
    };
    precompute.realloc(new_len, true)?;
    let mut data = precompute.try_borrow_mut_data()?;
    data[lc::OFF_STATE] = new_state;
    Ok(())
}

fn derive(program: &Pubkey, accounts: &[AccountInfo], start: u16, count: u16) -> ProgramResult {
    let (authority, key, precompute) = managed(program, accounts)?;
    let public = key.try_borrow_data()?;
    let mut data = precompute.try_borrow_mut_data()?;
    let header = check_precompute(program, key, &public, precompute, &data)?;
    check_authority(authority, &header)?;
    let end = lc::derive(header.state, header.cursor, start, count).map_err(fail)?;
    let pk: &[u8; lc::KEY_BYTES] = public[..]
        .try_into()
        .map_err(|_| fail(Error::InvalidKeyAccount))?;
    for task in start..end {
        let (offset, len) = lc::task_region(task).ok_or(fail(Error::InvalidTaskRange))?;
        match ffi::derive(task, pk, &mut data[offset..offset + len]) {
            SQK_OK => {}
            SQK_RANGE => return Err(fail(Error::CoefficientRange)),
            _ => return Err(fail(Error::InvalidTaskRange)),
        }
    }
    data[lc::OFF_CURSOR..lc::OFF_CURSOR + 2].copy_from_slice(&end.to_le_bytes());
    Ok(())
}

fn finalize(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let (authority, key, precompute) = managed(program, accounts)?;
    let public = key.try_borrow_data()?;
    let mut data = precompute.try_borrow_mut_data()?;
    let header = check_precompute(program, key, &public, precompute, &data)?;
    check_authority(authority, &header)?;
    lc::finalize(header.state, header.cursor).map_err(fail)?;
    data[lc::OFF_STATE] = lc::STATE_FINALIZED;
    let digest = commitment(&data)?;
    data[lc::OFF_COMMITMENT..lc::OFF_COMMITMENT + 32].copy_from_slice(&digest);
    Ok(())
}

fn close(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [authority, recipient, precompute] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    // Init stored a recipient distinct from the authority; neither may be the closed account.
    if recipient.key() == precompute.key() || authority.key() == precompute.key() {
        return Err(fail(Error::AccountAliasing));
    }
    if !precompute.is_owned_by(program) || !precompute.is_writable() {
        return Err(fail(Error::InvalidAccount));
    }
    {
        let data = precompute.try_borrow_data()?;
        let header = lc::parse(&data).map_err(fail)?;
        if &header.program != program {
            return Err(fail(Error::InvalidAccount));
        }
        check_address(program, precompute, &header)?;
        check_authority(authority, &header)?;
        if recipient.key() != &header.recipient || !recipient.is_writable() {
            return Err(fail(Error::RecipientMismatch));
        }
        lc::close(header.state).map_err(fail)?;
    }
    precompute.try_borrow_mut_data()?.fill(0);
    let amount = precompute.lamports();
    {
        let mut to = recipient.try_borrow_mut_lamports()?;
        *to = to
            .checked_add(amount)
            .ok_or(ProgramError::ArithmeticOverflow)?;
    }
    *precompute.try_borrow_mut_lamports()? = 0;
    precompute.close()
}

// ------------------------------------------------------------------------------------
// Staging uploads and verification: the stage.rs rules, plus the precompute account.
// ------------------------------------------------------------------------------------
fn stage(program: &Pubkey, accounts: &[AccountInfo], data: &[u8], verify: bool) -> ProgramResult {
    let (payer, stage, counter, key, precompute) = match (verify, accounts) {
        (false, [payer, stage, counter, key]) => (payer, stage, counter, key, None),
        (true, [payer, stage, counter, key, precompute]) => {
            (payer, stage, counter, key, Some(precompute))
        }
        _ => return Err(ProgramError::InvalidArgument),
    };
    // Same account rules as stage.rs.
    if !payer.is_signer()
        || !stage.is_writable()
        || key.is_writable()
        || !stage.is_owned_by(program)
        || !key.is_owned_by(program)
        || !counter.is_owned_by(program)
        || key.data_len() != lc::KEY_BYTES
        || counter.data_len() != COUNTER_BYTES
        || stage.data_len() != STAGE_BYTES
    {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut buf = stage.try_borrow_mut_data()?;
    if &buf[..4] != b"SQ01"
        || &buf[4..36] != payer.key()
        || &buf[36..68] != counter.key()
        || &buf[68..100] != key.key()
        || buf[100..108] != counter.try_borrow_data()?[..]
    {
        return Err(ProgramError::InvalidAccountData);
    }
    let number = |bytes: &[u8]| {
        let mut value = [0; 8];
        value.copy_from_slice(bytes);
        u64::from_le_bytes(value)
    };
    let nonce = number(&buf[100..108]);
    let expiry = number(&buf[108..116]);
    if Clock::get()?.slot > expiry || nonce == u64::MAX {
        return Err(ProgramError::InvalidArgument);
    }
    let used = u16::from_le_bytes([buf[116], buf[117]]) as usize;
    if let Some(precompute) = precompute {
        if used != SIGNATURE_BYTES || !counter.is_writable() {
            return Err(ProgramError::InvalidAccountData);
        }
        if !distinct(&[payer, stage, counter, key, precompute]) {
            return Err(fail(Error::AccountAliasing));
        }
        let public = key.try_borrow_data()?;
        let pdata = precompute.try_borrow_data()?;
        let header = check_precompute(program, key, &public, precompute, &pdata)?;
        lc::verify(header.state, header.cursor).map_err(fail)?;
        #[cfg(not(integrity_off))]
        if commitment(&pdata)? != header.commitment {
            return Err(fail(Error::IntegrityMismatch));
        }
        // The 162-byte intent, built exactly as stage.rs builds it.
        let mut message = [0; MESSAGE_BYTES];
        message[..16].copy_from_slice(b"SolQrypt/counter");
        message[16] = 1;
        message[17..49].fill(1); // Synthetic fixture genesis only.
        message[49..81].copy_from_slice(program);
        message[81..113].copy_from_slice(key.key());
        message[113..145].copy_from_slice(counter.key());
        message[145] = 1;
        message[146..].copy_from_slice(&buf[100..116]);
        let region: &[u8; lc::DERIVED_LEN] = pdata[lc::OFF_DERIVED..]
            .try_into()
            .map_err(|_| fail(Error::InvalidAccount))?;
        let sig: &[u8; SIGNATURE_BYTES] = buf[118..]
            .try_into()
            .map_err(|_| ProgramError::InvalidAccountData)?;
        #[cfg(checks_only)]
        {
            let _ = (region, sig, message);
            return Ok(());
        }
        #[cfg(not(checks_only))]
        {
            let verified = match ffi::verify(region, &message, sig) {
                SQK_OK => true,
                SQK_INVALID_SIGNATURE => false,
                SQK_RANGE => return Err(fail(Error::CoefficientRange)),
                _ => return Err(ProgramError::InvalidAccountData),
            };
            let mut state = counter.try_borrow_mut_data()?;
            let next = policy::advance(verified, number(&state), nonce, Clock::get()?.slot, expiry)
                .ok_or(ProgramError::Custom(65))?;
            state.copy_from_slice(&next.to_le_bytes());
            return Ok(());
        }
    }
    if !matches!(used, 0 | 943 | 1886 | 2829) {
        return Err(ProgramError::InvalidAccountData);
    }
    let size = receiver::fragment_size(used, nonce, expiry, data);
    if size == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let end = used + size;
    buf[118 + used..118 + end].copy_from_slice(&data[19..]);
    buf[116..118].copy_from_slice(&(end as u16).to_le_bytes());
    Ok(())
}
