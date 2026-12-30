#![no_std]
//! M5.6 sBPF v3 port of the M5.5 experimental ML-DSA-65 key registry
//! (experiments/sbf/registry/program.rs). Experimental: LiteSVM and, after explicit approval,
//! Devnet only; never Mainnet. Built only by build.sh in this directory.
//!
//! Behaviour, instructions, accounts, messages, layouts and error codes are those of M5.5.
//! Differences, all required by sBPF v3 (see PORT.md):
//! - Pinocchio 0.10.2 (statically linked syscalls); a small `compat` module keeps the M5.5
//!   call sites (byte-array addresses) unchanged;
//! - `../registry-v3/precompute_v3.c` replaces `../precompute/precompute.c`: sqk_verify keeps
//!   its polynomial locals in a scratch area reserved at the start of the program heap,
//!   because sBPF v3 limits every stack frame to 4,096 bytes;
//! - the network identity is chosen per build: `localnet` (01..01, as M5.5) or `devnet`
//!   (`--cfg sq_network_devnet`: the 32-byte Devnet genesis hash). There is no Mainnet build.
//!
//! Reused unchanged: ../registry/registry_lifecycle.rs, ../registry/registry_policy.rs,
//! ../precompute/lifecycle.rs (M5.4.1), ../../rattle/receiver.rs.
//!
//! Unsafe code (approved for this experiment only) is confined to the `ffi` module.

#[path = "../precompute/lifecycle.rs"]
mod lifecycle;
#[path = "../../rattle/receiver.rs"]
#[allow(dead_code)]
mod receiver;
#[path = "../registry/registry_lifecycle.rs"]
mod registry_lifecycle;
// ROTATE and RECOVER exist for the model and tests; the program rejects them by tag.
#[allow(dead_code)]
#[path = "../registry/registry_policy.rs"]
mod registry_policy;

use compat::{
    AccountInfo, AccountMeta, Instruction, Pubkey, create_program_address, invoke_signed,
    try_find_program_address,
};
use lifecycle as lc;
use pinocchio::{
    ProgramResult,
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};
use registry_lifecycle as rl;
use registry_lifecycle::{Error, Instruction as Ix};
use registry_policy as policy;

pinocchio::program_entrypoint!(entry, 6);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

const SYSTEM_PROGRAM: Pubkey = [0; 32];

/// Network identity bound into every signed message (see the module documentation).
#[cfg(not(sq_network_devnet))]
const NETWORK_ID: [u8; 32] = rl::NETWORK_ID;
/// Devnet genesis hash EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG, decoded. The Devnet
/// preflight must confirm it (`solana genesis-hash -u devnet`) before any deployment.
#[cfg(sq_network_devnet)]
const NETWORK_ID: [u8; 32] = [
    0xce, 0x59, 0xdb, 0x50, 0x80, 0xfc, 0x2c, 0x6d, 0x3b, 0xcf, 0x7c, 0xa9, 0x07, 0x12, 0xd3, 0xc2,
    0xe5, 0xe6, 0xc2, 0x8f, 0x27, 0xf0, 0xdf, 0xbb, 0x99, 0x53, 0xbd, 0xb0, 0x89, 0x4c, 0x03, 0xab,
];
#[cfg(all(sq_network_devnet, network_alt))]
compile_error!("choose one network identity");

/// Verification scratch: the first SCRATCH_LEN bytes of the program heap.
///
/// - The runtime maps the heap at HEAP_START (MM_HEAP_START = 0x3_0000_0000) for every
///   program invocation, writable, with the default size of 32 KiB unless the transaction
///   requests a larger frame (it can never be smaller: MIN_HEAP_FRAME_BYTES).
/// - `no_allocator!()` installs a global allocator that refuses every allocation, and this
///   program has no other heap user, so nothing else can touch the region.
/// - sqk_verify checks the length and the 32-byte alignment before using it, needs no
///   initial content, and zeroizes it before returning.
const HEAP_START: u64 = pinocchio::entrypoint::HEAP_START_ADDRESS;
const DEFAULT_HEAP_BYTES: usize = 32 * 1024;
const SCRATCH_OFFSET: usize = 0;
const SCRATCH_LEN: usize = 16 * 1024; // precompute_v3.c: SQK_VERIFY_SCRATCH_CAPACITY
const _: () = assert!(SCRATCH_OFFSET + SCRATCH_LEN <= DEFAULT_HEAP_BYTES);
const _: () = assert!((HEAP_START as usize + SCRATCH_OFFSET).is_multiple_of(32));
/// Length passed to sqk_verify: the reservation, or the whole default heap in the
/// diagnostic builds (guard pattern beyond the scratch, or a read one byte past the heap).
#[cfg(not(any(sq_scratch_guard, sq_heap_bound_probe)))]
const SCRATCH_PASSED_LEN: usize = SCRATCH_LEN;
#[cfg(any(sq_scratch_guard, sq_heap_bound_probe))]
const SCRATCH_PASSED_LEN: usize = DEFAULT_HEAP_BYTES;

/// Compatibility layer: the M5.5 code addresses accounts and programs as `[u8; 32]`;
/// Pinocchio 0.10 uses `Address` and `AccountView`. Safe code only.
mod compat {
    use pinocchio::{AccountView, Address, ProgramResult, error::ProgramError};

    pub type AccountInfo = AccountView;
    pub type Pubkey = [u8; 32];
    pub use pinocchio::instruction::{
        InstructionAccount as AccountMeta, InstructionView as Instruction,
    };

    pub trait AccountCompat {
        fn key(&self) -> &Pubkey;
        fn is_owned_by(&self, program: &Pubkey) -> bool;
        fn try_borrow_data(&self) -> Result<pinocchio::account::Ref<'_, [u8]>, ProgramError>;
        fn try_borrow_mut_data(&self)
        -> Result<pinocchio::account::RefMut<'_, [u8]>, ProgramError>;
        fn realloc(&self, new_len: usize) -> ProgramResult;
    }

    impl AccountCompat for AccountView {
        fn key(&self) -> &Pubkey {
            self.address().as_array()
        }
        fn is_owned_by(&self, program: &Pubkey) -> bool {
            self.owned_by(&Address::new_from_array(*program))
        }
        fn try_borrow_data(&self) -> Result<pinocchio::account::Ref<'_, [u8]>, ProgramError> {
            self.try_borrow()
        }
        fn try_borrow_mut_data(
            &self,
        ) -> Result<pinocchio::account::RefMut<'_, [u8]>, ProgramError> {
            self.try_borrow_mut()
        }
        /// Zero-extending resize (Pinocchio 0.10 `resize` zero-fills new bytes).
        fn realloc(&self, new_len: usize) -> ProgramResult {
            self.resize(new_len)
        }
    }

    pub fn create_program_address(seeds: &[&[u8]], program: &Pubkey) -> Result<Pubkey, ()> {
        Address::create_program_address(seeds, &Address::new_from_array(*program))
            .map(|a| *a.as_array())
            .map_err(|_| ())
    }

    pub fn try_find_program_address(seeds: &[&[u8]], program: &Pubkey) -> Option<(Pubkey, u8)> {
        Address::try_find_program_address(seeds, &Address::new_from_array(*program))
            .map(|(a, bump)| (*a.as_array(), bump))
    }

    pub fn invoke_signed<const N: usize>(
        instruction: &Instruction,
        accounts: &[&AccountView; N],
        signers: &[pinocchio::cpi::Signer],
    ) -> ProgramResult {
        pinocchio::cpi::invoke_signed(instruction, accounts, signers)
    }
}
use compat::AccountCompat;
const SQK_OK: i32 = 0;
const SQK_INVALID_SIGNATURE: i32 = -6;
const SQK_RANGE: i32 = -2;
/// Invalid ML-DSA signature (same code as experiments/sbf/stage.rs).
const INVALID_SIGNATURE: u32 = 65;

mod ffi {
    //! The only `unsafe` code of the program (same calls and invariants as M5.4.1).
    use super::lc::{DERIVED_LEN, KEY_BYTES};
    use super::rl::{MESSAGE_BYTES, SIGNATURE_BYTES};
    use super::{HEAP_START, SCRATCH_OFFSET, SCRATCH_PASSED_LEN};

    extern "C" {
        fn sqk_derive(task: u32, pk: *const u8, out: *mut u8, out_len: u32) -> i32;
        fn sqk_verify(
            region: *const u8,
            m: *const u8,
            sig: *const u8,
            scratch: *mut u8,
            scratch_len: u32,
        ) -> i32;
    }

    /// One precomputation task (see `lifecycle::task_region`).
    pub fn derive(task: u16, pk: &[u8; KEY_BYTES], out: &mut [u8]) -> i32 {
        let Ok(out_len) = u32::try_from(out.len()) else {
            return -3;
        };
        // SAFETY:
        // - `pk` is a live shared borrow of exactly 1952 bytes, read at most 1952 bytes and
        //   never written. `out` is a live exclusive borrow of `out_len` bytes; sqk_derive
        //   checks `out_len` against the task before writing at most that many bytes.
        // - `pk` (key account) and `out` (precomputation account) belong to accounts whose
        //   addresses the caller checked are distinct, so they cannot overlap.
        // - Byte buffers only: C copies through memcpy into 32-byte aligned locals.
        // - C keeps no pointer after returning; no heap use, no callbacks.
        unsafe { sqk_derive(u32::from(task), pk.as_ptr(), out.as_mut_ptr(), out_len) }
    }

    /// ML-DSA-65 verification with the derived region of a FINALIZED precomputation.
    pub fn verify(
        region: &[u8; DERIVED_LEN],
        m: &[u8; MESSAGE_BYTES],
        sig: &[u8; SIGNATURE_BYTES],
    ) -> i32 {
        // Scratch: offset SCRATCH_OFFSET of the program heap (see SCRATCH_LEN).
        let scratch = (HEAP_START as usize + SCRATCH_OFFSET) as *mut u8;
        // SAFETY:
        // - `region`, `m` and `sig` are live shared borrows of exactly 36,928, 162 and 3309
        //   bytes (array types); sqk_verify reads at most these lengths and writes none.
        // - `scratch` points to SCRATCH_PASSED_LEN bytes of the runtime heap region, which
        //   is mapped writable for this invocation and has at least 32 KiB (the runtime
        //   minimum; SCRATCH_OFFSET + SCRATCH_LEN <= 32 KiB is checked at compile time).
        //   No Rust reference to that memory exists: the global allocator refuses every
        //   allocation and nothing else in this program uses the heap. It cannot overlap
        //   `region`, `m` or `sig` (account data, stack). sqk_verify writes at most
        //   sizeof(struct sqk_verify_scratch) <= SCRATCH_LEN bytes after checking the
        //   length and the 32-byte alignment, and zeroizes them before returning.
        // - Byte buffers only; every polynomial is memcpy'd into a 32-byte aligned
        //   location and range-checked before any library call.
        // - C keeps no pointer after returning; no callbacks.
        unsafe {
            sqk_verify(
                region.as_ptr(),
                m.as_ptr(),
                sig.as_ptr(),
                scratch,
                SCRATCH_PASSED_LEN as u32,
            )
        }
    }

    /// SHA-256 of the concatenation of `parts` (Solana sol_sha256 syscall).
    pub fn sha256(parts: &[&[u8]]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        // SAFETY:
        // - The syscall reads `parts.len()` (pointer, length) pairs: a `&[u8]` is laid out
        //   as (data pointer, length) on SBF, the SolBytes layout (Pinocchio's own PDA
        //   functions pass `&[&[u8]]` the same way). Each part is a live shared borrow.
        // - `out` is a live, exclusively borrowed 32-byte buffer. No pointer is kept.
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

fn fail_lc(error: lc::Error) -> ProgramError {
    ProgramError::Custom(error.code())
}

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

fn is_absent(account: &AccountInfo) -> bool {
    account.is_owned_by(&SYSTEM_PROGRAM) && account.data_len() == 0
}

fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], ProgramError> {
    ffi::sha256(parts).ok_or(ProgramError::InvalidArgument)
}

/// Address check with a stored bump.
fn check_pda(
    program: &Pubkey,
    account: &AccountInfo,
    seeds: &[&[u8]],
    bump: u8,
) -> Result<(), ProgramError> {
    let bump_seed = [bump];
    let mut all: [&[u8]; 6] = [&[]; 6];
    if seeds.len() + 1 > all.len() {
        return Err(fail(Error::AddressMismatch));
    }
    all[..seeds.len()].copy_from_slice(seeds);
    all[seeds.len()] = &bump_seed;
    match create_program_address(&all[..seeds.len() + 1], program) {
        Ok(address) if &address == account.key() => Ok(()),
        _ => Err(fail(Error::AddressMismatch)),
    }
}

/// Canonical PDA for creation: returns the bump if `account` is that address.
fn canonical(program: &Pubkey, account: &AccountInfo, seeds: &[&[u8]]) -> Result<u8, ProgramError> {
    match try_find_program_address(seeds, program) {
        Some((address, bump)) if &address == account.key() => Ok(bump),
        _ => Err(fail(Error::AddressMismatch)),
    }
}

// ------------------------------------------------------------------------------------
// System Program CPIs (hand-encoded bincode), prefund-safe account creation.
// ------------------------------------------------------------------------------------
fn system_ix(
    data: &[u8],
    metas: &[AccountMeta],
    accounts: &[&AccountInfo],
    signer: &[Signer],
) -> ProgramResult {
    let program_id = pinocchio::Address::new_from_array(SYSTEM_PROGRAM);
    let ix = Instruction {
        program_id: &program_id,
        data,
        accounts: metas,
    };
    match accounts {
        [a] => invoke_signed(&ix, &[*a], signer),
        [a, b] => invoke_signed(&ix, &[*a, *b], signer),
        _ => Err(ProgramError::InvalidArgument),
    }
}

/// Create a program-owned PDA of `space` bytes, funded for `funded_len` bytes. Works for
/// a prefunded address (anyone may send lamports to it) through Transfer + Allocate +
/// Assign, which only the PDA signature (this program) can complete.
fn create_pda(
    payer: &AccountInfo,
    target: &AccountInfo,
    space: usize,
    funded_len: usize,
    owner: &Pubkey,
    seeds: &[Seed],
) -> ProgramResult {
    if !is_absent(target) || !target.is_writable() {
        return Err(fail(Error::AddressMismatch));
    }
    let signer = [Signer::from(seeds)];
    let rent = Rent::get()?.try_minimum_balance(funded_len)?;
    let present = target.lamports();
    if present == 0 {
        let mut data = [0u8; 52];
        data[4..12].copy_from_slice(&rent.to_le_bytes());
        data[12..20].copy_from_slice(&(space as u64).to_le_bytes());
        data[20..52].copy_from_slice(owner);
        let metas = [
            AccountMeta::writable_signer(payer.address()),
            AccountMeta::writable_signer(target.address()),
        ];
        system_ix(&data, &metas, &[payer, target], &signer)?;
    } else {
        let shortfall = rent.saturating_sub(present);
        if shortfall > 0 {
            let mut data = [0u8; 12];
            data[..4].copy_from_slice(&2u32.to_le_bytes());
            data[4..12].copy_from_slice(&shortfall.to_le_bytes());
            let metas = [
                AccountMeta::writable_signer(payer.address()),
                AccountMeta::writable(target.address()),
            ];
            system_ix(&data, &metas, &[payer, target], &[])?;
        }
        let mut data = [0u8; 12];
        data[..4].copy_from_slice(&8u32.to_le_bytes());
        data[4..12].copy_from_slice(&(space as u64).to_le_bytes());
        system_ix(
            &data,
            &[AccountMeta::writable_signer(target.address())],
            &[target],
            &signer,
        )?;
        let mut data = [0u8; 36];
        data[..4].copy_from_slice(&1u32.to_le_bytes());
        data[4..36].copy_from_slice(owner);
        system_ix(
            &data,
            &[AccountMeta::writable_signer(target.address())],
            &[target],
            &signer,
        )?;
    }
    if !target.is_owned_by(owner) || target.data_len() != space {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

/// Close a program-owned account: zero data, all lamports to `recipient`.
fn close_account(account: &AccountInfo, recipient: &AccountInfo) -> ProgramResult {
    if !account.is_writable() || !recipient.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    account.try_borrow_mut_data()?.fill(0);
    let amount = account.lamports();
    let total = recipient
        .lamports()
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    recipient.set_lamports(total);
    account.set_lamports(0);
    account.close()
}

// ------------------------------------------------------------------------------------
// Account loaders
// ------------------------------------------------------------------------------------
/// Identity account: owned, canonical PDA of its owner field, matching program.
fn load_identity(program: &Pubkey, identity: &AccountInfo) -> Result<rl::Identity, ProgramError> {
    if !identity.is_owned_by(program) {
        return Err(fail(Error::InvalidIdentity));
    }
    let record = rl::parse_identity(&identity.try_borrow_data()?).map_err(fail)?;
    if &record.program != program {
        return Err(fail(Error::InvalidIdentity));
    }
    check_pda(
        program,
        identity,
        &[rl::IDENTITY_SEED, &record.owner],
        record.bump,
    )?;
    Ok(record)
}

fn require_owner(owner: &AccountInfo, record: &rl::Identity) -> Result<(), ProgramError> {
    if !owner.is_signer() || owner.key() != &record.owner {
        return Err(fail(Error::Unauthorized));
    }
    Ok(())
}

/// The identity's current key account; returns the key header.
fn load_key(
    program: &Pubkey,
    identity: &AccountInfo,
    record: &rl::Identity,
    key: &AccountInfo,
) -> Result<rl::KeyAccount, ProgramError> {
    if key.key() != &record.key_account || !key.is_owned_by(program) {
        return Err(fail(Error::InvalidKeyAccount));
    }
    let header = rl::parse_key(&key.try_borrow_data()?).map_err(fail)?;
    if &header.identity != identity.key() || header.generation != record.generation {
        return Err(fail(Error::InvalidKeyAccount));
    }
    let generation = record.generation.to_le_bytes();
    check_pda(
        program,
        key,
        &[rl::KEY_SEED, identity.key(), &generation],
        header.bump,
    )?;
    Ok(header)
}

/// A sealed key account whose digest is the identity's key digest.
fn load_sealed_key(
    program: &Pubkey,
    identity: &AccountInfo,
    record: &rl::Identity,
    key: &AccountInfo,
) -> Result<(), ProgramError> {
    let header = load_key(program, identity, record, key)?;
    if header.state != rl::KEY_STATE_SEALED || header.digest != record.key_digest {
        return Err(fail(Error::InvalidKeyAccount));
    }
    Ok(())
}

/// M5.4.1 precomputation checks, with the identity PDA as the authority.
fn load_precompute(
    program: &Pubkey,
    identity: &AccountInfo,
    record: &rl::Identity,
    key: &AccountInfo,
    precompute: &AccountInfo,
    pdata: &[u8],
) -> Result<lc::Header, ProgramError> {
    if !precompute.is_owned_by(program) {
        return Err(fail_lc(lc::Error::InvalidAccount));
    }
    if precompute.key() != &record.precompute {
        return Err(fail(Error::PrecomputeMismatch));
    }
    let header = lc::parse(pdata).map_err(fail_lc)?;
    let kdata = key.try_borrow_data()?;
    let public = &kdata[rl::KEY_HEADER_LEN..];
    if &header.program != program || &header.authority != identity.key() {
        return Err(fail_lc(lc::Error::InvalidAccount));
    }
    if &header.key_account != key.key()
        || pdata[lc::OFF_KEY..lc::OFF_KEY + lc::KEY_BYTES] != *public
        || header.key_digest != record.key_digest
        || sha256(&[lc::KEY_DIGEST_DOMAIN, public])? != header.key_digest
    {
        return Err(fail_lc(lc::Error::KeyMismatch));
    }
    let bump = [header.bump];
    let seeds: [&[u8]; 5] = [
        lc::PDA_DOMAIN,
        &header.authority,
        &header.key_account,
        &header.key_digest,
        &bump,
    ];
    match create_program_address(&seeds, program) {
        Ok(address) if &address == precompute.key() => Ok(header),
        _ => Err(fail_lc(lc::Error::AddressMismatch)),
    }
}

fn commitment(data: &[u8]) -> Result<[u8; 32], ProgramError> {
    sha256(&[
        lc::INTEGRITY_DOMAIN,
        &data[..lc::COMMITTED_HEADER_END],
        &data[lc::HEADER_LEN..],
    ])
}

/// Stage account of this identity, any payer: owned, canonical PDA (identity, payer).
fn load_stage(
    program: &Pubkey,
    identity: &AccountInfo,
    stage: &AccountInfo,
) -> Result<rl::Stage, ProgramError> {
    if !stage.is_owned_by(program) {
        return Err(fail(Error::InvalidStage));
    }
    let header = rl::parse_stage(&stage.try_borrow_data()?).map_err(fail)?;
    if &header.identity != identity.key() {
        return Err(fail(Error::InvalidStage));
    }
    check_pda(
        program,
        stage,
        &[rl::STAGE_SEED, identity.key(), &header.payer],
        header.bump,
    )?;
    Ok(header)
}

fn apply(
    record: &rl::Identity,
    op: u8,
    proof: (bool, u64, u64),
    slot: u64,
    expiry: u64,
) -> Result<(u8, u64, u64), ProgramError> {
    policy::step(
        (record.state, record.generation, record.sequence),
        op,
        proof,
        slot,
        expiry,
    )
    .ok_or(fail(Error::InvalidState))
}

// ------------------------------------------------------------------------------------
// Dispatch
// ------------------------------------------------------------------------------------
fn entry(program: &pinocchio::Address, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    process(program.as_array(), accounts, data)
}

fn process(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match rl::decode(data) {
        None => stage_upload(program, accounts, data),
        Some(Err(error)) => Err(fail(error)),
        Some(Ok(ix)) => match ix {
            Ix::Begin => begin(program, accounts),
            Ix::UploadKey { offset, chunk } => upload_key(program, accounts, offset, chunk),
            Ix::PrecomputeInit => precompute_init(program, accounts),
            Ix::PrecomputeGrow => precompute_grow(program, accounts),
            Ix::PrecomputeDerive { start, count } => {
                precompute_derive(program, accounts, start, count)
            }
            Ix::PrecomputeFinalize => precompute_finalize(program, accounts),
            Ix::CreateStage => create_stage(program, accounts),
            Ix::CloseStage => close_stage(program, accounts),
            Ix::Activate => operation(program, accounts, rl::MSG_ENROLLMENT_PROOF),
            Ix::Increment => operation(program, accounts, rl::MSG_COUNTER_INCREMENT),
            Ix::Revoke => operation(program, accounts, rl::MSG_REVOCATION),
            Ix::Cancel => cancel(program, accounts),
            Ix::CreateCounter => create_counter(program, accounts),
            Ix::CloseRevoked => close_revoked(program, accounts),
            Ix::Unsupported => Err(fail(Error::Unsupported)),
        },
    }
}

// ------------------------------------------------------------------------------------
// Enrollment
// ------------------------------------------------------------------------------------
/// [payer s w, owner s, identity w, key w, system program]
fn begin(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, owner, identity, key, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !payer.is_writable() || !owner.is_signer() {
        return Err(fail(Error::Unauthorized));
    }
    if system.key() != &SYSTEM_PROGRAM
        || !distinct(&[owner, identity, key, system])
        || !distinct(&[payer, identity, key, system])
    {
        return Err(fail(Error::AccountAliasing));
    }
    if !identity.is_writable() || !key.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if is_absent(identity) {
        let bump = canonical(program, identity, &[rl::IDENTITY_SEED, owner.key()])?;
        let bump_seed = [bump];
        let seeds = [
            Seed::from(rl::IDENTITY_SEED),
            Seed::from(owner.key()),
            Seed::from(&bump_seed),
        ];
        create_pda(
            payer,
            identity,
            rl::IDENTITY_LEN,
            rl::IDENTITY_LEN,
            program,
            &seeds,
        )?;
        rl::write_identity(
            &mut identity.try_borrow_mut_data()?,
            bump,
            program,
            owner.key(),
        )
        .map_err(fail)?;
    }
    let record = load_identity(program, identity)?;
    require_owner(owner, &record)?;
    let (state, generation, sequence) = apply(&record, policy::BEGIN, (false, 0, 0), 0, 0)?;
    let generation_le = generation.to_le_bytes();
    let key_bump = canonical(
        program,
        key,
        &[rl::KEY_SEED, identity.key(), &generation_le],
    )?;
    let bump_seed = [key_bump];
    let seeds = [
        Seed::from(rl::KEY_SEED),
        Seed::from(identity.key()),
        Seed::from(&generation_le),
        Seed::from(&bump_seed),
    ];
    create_pda(
        payer,
        key,
        rl::KEY_ACCOUNT_LEN,
        rl::KEY_ACCOUNT_LEN,
        program,
        &seeds,
    )?;
    rl::write_key_header(
        &mut key.try_borrow_mut_data()?,
        key_bump,
        identity.key(),
        generation,
    )
    .map_err(fail)?;
    let mut data = identity.try_borrow_mut_data()?;
    rl::store_progress(&mut data, state, generation, sequence);
    data[rl::ID_KEY_ACCOUNT..rl::ID_KEY_ACCOUNT + 32].copy_from_slice(key.key());
    data[rl::ID_KEY_DIGEST..rl::ID_KEY_DIGEST + 32].fill(0);
    data[rl::ID_PRECOMPUTE..rl::ID_PRECOMPUTE + 32].fill(0);
    Ok(())
}

/// [owner s, identity w, key w]; the second chunk seals the key.
fn upload_key(
    program: &Pubkey,
    accounts: &[AccountInfo],
    offset: usize,
    chunk: &[u8],
) -> ProgramResult {
    let [owner, identity, key] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !distinct(&[owner, identity, key]) {
        return Err(fail(Error::AccountAliasing));
    }
    let record = load_identity(program, identity)?;
    require_owner(owner, &record)?;
    if record.state != policy::ENROLLING {
        return Err(fail(Error::InvalidState));
    }
    let header = load_key(program, identity, &record, key)?;
    let received = rl::key_upload(&header, offset, chunk.len()).map_err(fail)?;
    let mut kdata = key.try_borrow_mut_data()?;
    let start = rl::KEY_HEADER_LEN + offset;
    kdata[start..start + chunk.len()].copy_from_slice(chunk);
    kdata[rl::KA_RECEIVED..rl::KA_RECEIVED + 2].copy_from_slice(&(received as u16).to_le_bytes());
    if received == rl::KEY_BYTES {
        let digest = sha256(&[lc::KEY_DIGEST_DOMAIN, &kdata[rl::KEY_HEADER_LEN..]])?;
        kdata[rl::KA_STATE] = rl::KEY_STATE_SEALED;
        kdata[rl::KA_DIGEST..rl::KA_DIGEST + 32].copy_from_slice(&digest);
        let (state, generation, sequence) = apply(&record, policy::SEAL, (false, 0, 0), 0, 0)?;
        let mut data = identity.try_borrow_mut_data()?;
        rl::store_progress(&mut data, state, generation, sequence);
        data[rl::ID_KEY_DIGEST..rl::ID_KEY_DIGEST + 32].copy_from_slice(&digest);
    }
    Ok(())
}

/// Identity in PENDING_PROOF with its sealed key; owner signs.
fn pending(
    program: &Pubkey,
    owner: &AccountInfo,
    identity: &AccountInfo,
    key: &AccountInfo,
) -> Result<rl::Identity, ProgramError> {
    let record = load_identity(program, identity)?;
    require_owner(owner, &record)?;
    apply(&record, policy::PRECOMPUTE, (false, 0, 0), 0, 0)?;
    load_sealed_key(program, identity, &record, key)?;
    Ok(record)
}

/// [payer s w, owner s, identity w, key, precompute w, system program]
fn precompute_init(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, owner, identity, key, precompute, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !payer.is_writable() {
        return Err(fail(Error::Unauthorized));
    }
    if system.key() != &SYSTEM_PROGRAM
        || !distinct(&[owner, identity, key, precompute, system])
        || !distinct(&[payer, identity, key, precompute, system])
    {
        return Err(fail(Error::AccountAliasing));
    }
    let record = pending(program, owner, identity, key)?;
    if record.precompute != [0u8; 32] {
        return Err(fail(Error::InvalidState));
    }
    let digest = record.key_digest;
    let bump = canonical(
        program,
        precompute,
        &[lc::PDA_DOMAIN, identity.key(), key.key(), &digest],
    )?;
    let bump_seed = [bump];
    let seeds = [
        Seed::from(lc::PDA_DOMAIN),
        Seed::from(identity.key()),
        Seed::from(key.key()),
        Seed::from(&digest),
        Seed::from(&bump_seed),
    ];
    create_pda(
        payer,
        precompute,
        lc::ALLOC_STEP,
        lc::ACCOUNT_LEN,
        program,
        &seeds,
    )?;
    let slot = Clock::get()?.slot;
    {
        let kdata = key.try_borrow_data()?;
        let mut pdata = precompute.try_borrow_mut_data()?;
        let fields = lc::InitFields {
            bump,
            program,
            authority: identity.key(),
            key_account: key.key(),
            key_digest: &digest,
            recipient: owner.key(),
            init_slot: slot,
            key: &kdata[rl::KEY_HEADER_LEN..],
        };
        lc::write_initial(&mut pdata, &fields).map_err(fail_lc)?;
    }
    identity.try_borrow_mut_data()?[rl::ID_PRECOMPUTE..rl::ID_PRECOMPUTE + 32]
        .copy_from_slice(precompute.key());
    Ok(())
}

/// [owner s, identity, key, precompute w] for Grow, Derive and Finalize.
fn managed<'a>(
    program: &Pubkey,
    accounts: &'a [AccountInfo],
) -> Result<
    (
        &'a AccountInfo,
        &'a AccountInfo,
        &'a AccountInfo,
        rl::Identity,
    ),
    ProgramError,
> {
    let [owner, identity, key, precompute] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !distinct(&[owner, identity, key, precompute]) {
        return Err(fail(Error::AccountAliasing));
    }
    if !precompute.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    let record = pending(program, owner, identity, key)?;
    Ok((identity, key, precompute, record))
}

fn precompute_grow(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let (identity, key, precompute, record) = managed(program, accounts)?;
    let (new_len, new_state) = {
        let pdata = precompute.try_borrow_data()?;
        let header = load_precompute(program, identity, &record, key, precompute, &pdata)?;
        lc::grow(header.state, pdata.len()).map_err(fail_lc)?
    };
    precompute.realloc(new_len)?;
    precompute.try_borrow_mut_data()?[lc::OFF_STATE] = new_state;
    Ok(())
}

fn precompute_derive(
    program: &Pubkey,
    accounts: &[AccountInfo],
    start: u16,
    count: u16,
) -> ProgramResult {
    let (identity, key, precompute, record) = managed(program, accounts)?;
    let mut pdata = precompute.try_borrow_mut_data()?;
    let header = load_precompute(program, identity, &record, key, precompute, &pdata)?;
    let end = lc::derive(header.state, header.cursor, start, count).map_err(fail_lc)?;
    let kdata = key.try_borrow_data()?;
    let pk: &[u8; lc::KEY_BYTES] = kdata[rl::KEY_HEADER_LEN..]
        .try_into()
        .map_err(|_| fail(Error::InvalidKeyAccount))?;
    for task in start..end {
        let (offset, len) = lc::task_region(task).ok_or(fail_lc(lc::Error::InvalidTaskRange))?;
        match ffi::derive(task, pk, &mut pdata[offset..offset + len]) {
            SQK_OK => {}
            SQK_RANGE => return Err(fail_lc(lc::Error::CoefficientRange)),
            _ => return Err(fail_lc(lc::Error::InvalidTaskRange)),
        }
    }
    pdata[lc::OFF_CURSOR..lc::OFF_CURSOR + 2].copy_from_slice(&end.to_le_bytes());
    Ok(())
}

fn precompute_finalize(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let (identity, key, precompute, record) = managed(program, accounts)?;
    let mut pdata = precompute.try_borrow_mut_data()?;
    let header = load_precompute(program, identity, &record, key, precompute, &pdata)?;
    lc::finalize(header.state, header.cursor).map_err(fail_lc)?;
    pdata[lc::OFF_STATE] = lc::STATE_FINALIZED;
    let digest = commitment(&pdata)?;
    pdata[lc::OFF_COMMITMENT..lc::OFF_COMMITMENT + 32].copy_from_slice(&digest);
    Ok(())
}

// ------------------------------------------------------------------------------------
// Staging
// ------------------------------------------------------------------------------------
/// [payer s w, identity, stage w, system program]
fn create_stage(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, identity, stage, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !payer.is_writable() {
        return Err(fail(Error::Unauthorized));
    }
    if system.key() != &SYSTEM_PROGRAM || !distinct(&[payer, identity, stage, system]) {
        return Err(fail(Error::AccountAliasing));
    }
    let record = load_identity(program, identity)?;
    if record.state == policy::REVOKED {
        return Err(fail(Error::InvalidState));
    }
    let bump = canonical(
        program,
        stage,
        &[rl::STAGE_SEED, identity.key(), payer.key()],
    )?;
    let bump_seed = [bump];
    let seeds = [
        Seed::from(rl::STAGE_SEED),
        Seed::from(identity.key()),
        Seed::from(payer.key()),
        Seed::from(&bump_seed),
    ];
    create_pda(payer, stage, rl::STAGE_LEN, rl::STAGE_LEN, program, &seeds)?;
    rl::write_stage_header(
        &mut stage.try_borrow_mut_data()?,
        bump,
        payer.key(),
        identity.key(),
    )
    .map_err(fail)
}

/// Signature fragment, receiver.rs format: [payer s, stage w, identity].
/// Only the payer whose address seeds the stage can write it. A fragment at offset 0
/// restarts the stage with the nonce and expiry in its header (safe retry); any other
/// fragment must be exactly the next one for the stage's nonce and expiry.
fn stage_upload(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [payer, stage, identity] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(fail(Error::Unauthorized));
    }
    if !distinct(&[payer, stage, identity]) || !stage.is_writable() {
        return Err(fail(Error::AccountAliasing));
    }
    let record = load_identity(program, identity)?;
    if record.state == policy::REVOKED {
        return Err(fail(Error::InvalidState));
    }
    let header = load_stage(program, identity, stage)?;
    if &header.payer != payer.key() {
        return Err(fail(Error::Unauthorized));
    }
    if data.len() < 19 {
        return Err(fail(Error::InvalidUpload));
    }
    let offset = u16::from_le_bytes([data[1], data[2]]) as usize;
    let mut number = [0u8; 8];
    number.copy_from_slice(&data[3..11]);
    let nonce = u64::from_le_bytes(number);
    number.copy_from_slice(&data[11..19]);
    let expiry = u64::from_le_bytes(number);
    if Clock::get()?.slot > expiry {
        return Err(fail(Error::Expired));
    }
    let (used, header_nonce, header_expiry) = if offset == 0 {
        (0, nonce, expiry)
    } else {
        (header.used, header.nonce, header.expiry)
    };
    let size = receiver::fragment_size(used, header_nonce, header_expiry, data);
    if size == 0 {
        return Err(fail(Error::InvalidUpload));
    }
    let mut sdata = stage.try_borrow_mut_data()?;
    if offset == 0 {
        sdata[rl::STAGE_HEADER_LEN..].fill(0);
        sdata[rl::ST_NONCE..rl::ST_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        sdata[rl::ST_EXPIRY..rl::ST_EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
    }
    let end = used + size;
    sdata[rl::STAGE_HEADER_LEN + used..rl::STAGE_HEADER_LEN + end].copy_from_slice(&data[19..]);
    sdata[rl::ST_USED..rl::ST_USED + 2].copy_from_slice(&(end as u16).to_le_bytes());
    Ok(())
}

/// [payer s w, stage w]: the payer reclaims its stage at any time.
fn close_stage(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, stage] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || payer.key() == stage.key() {
        return Err(fail(Error::Unauthorized));
    }
    if !stage.is_owned_by(program) {
        return Err(fail(Error::InvalidStage));
    }
    {
        let header = rl::parse_stage(&stage.try_borrow_data()?).map_err(fail)?;
        if &header.payer != payer.key() {
            return Err(fail(Error::Unauthorized));
        }
        check_pda(
            program,
            stage,
            &[rl::STAGE_SEED, &header.identity, &header.payer],
            header.bump,
        )?;
    }
    close_account(stage, payer)
}

// ------------------------------------------------------------------------------------
// ML-DSA-authorized operations
// ------------------------------------------------------------------------------------
/// Activate:  [owner s, identity w, key, precompute, stage w]
/// Increment: [submitter s, identity w, key, precompute, stage w, counter w]
/// Revoke:    [submitter s, identity w, key, precompute, stage w]
fn operation(program: &Pubkey, accounts: &[AccountInfo], kind: u8) -> ProgramResult {
    let (signer, identity, key, precompute, stage, counter) = match (kind, accounts) {
        (rl::MSG_COUNTER_INCREMENT, [s, i, k, p, st, c]) => (s, i, k, p, st, Some(c)),
        (rl::MSG_ENROLLMENT_PROOF | rl::MSG_REVOCATION, [s, i, k, p, st]) => (s, i, k, p, st, None),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if !signer.is_signer() {
        return Err(fail(Error::Unauthorized));
    }
    let distinct_ok = match counter {
        Some(c) => distinct(&[signer, identity, key, precompute, stage, c]),
        None => distinct(&[signer, identity, key, precompute, stage]),
    };
    if !distinct_ok || !identity.is_writable() || !stage.is_writable() {
        return Err(fail(Error::AccountAliasing));
    }
    let record = load_identity(program, identity)?;
    let (expected_state, op) = match kind {
        rl::MSG_ENROLLMENT_PROOF => {
            require_owner(signer, &record)?;
            (policy::PENDING_PROOF, policy::ACTIVATE)
        }
        rl::MSG_COUNTER_INCREMENT => (policy::ACTIVE, policy::INCREMENT),
        _ => (policy::ACTIVE, policy::REVOKE),
    };
    if record.state != expected_state {
        return Err(fail(Error::InvalidState));
    }
    load_sealed_key(program, identity, &record, key)?;
    if let Some(c) = counter {
        if !c.is_owned_by(program) || !c.is_writable() {
            return Err(fail(Error::InvalidCounter));
        }
        let header = rl::parse_counter(&c.try_borrow_data()?).map_err(fail)?;
        if &header.identity != identity.key() {
            return Err(fail(Error::InvalidCounter));
        }
        check_pda(program, c, &[rl::COUNTER_SEED, identity.key()], header.bump)?;
    }
    let staged = load_stage(program, identity, stage)?;
    if staged.used != rl::SIGNATURE_BYTES {
        return Err(fail(Error::StageIncomplete));
    }
    if staged.nonce != record.sequence {
        return Err(fail(Error::NonceMismatch));
    }
    let slot = Clock::get()?.slot;
    if slot > staged.expiry {
        return Err(fail(Error::Expired));
    }
    let verified = {
        let pdata = precompute.try_borrow_data()?;
        let header = load_precompute(program, identity, &record, key, precompute, &pdata)?;
        lc::verify(header.state, header.cursor).map_err(fail_lc)?;
        if commitment(&pdata)? != header.commitment {
            return Err(fail_lc(lc::Error::IntegrityMismatch));
        }
        let message = rl::encode_message(&rl::MessageFields {
            kind,
            network: &NETWORK_ID,
            program,
            owner: &record.owner,
            key_digest: &record.key_digest,
            generation: record.generation,
            nonce: staged.nonce,
            expiry: staged.expiry,
        });
        let region: &[u8; lc::DERIVED_LEN] = pdata[lc::OFF_DERIVED..]
            .try_into()
            .map_err(|_| fail_lc(lc::Error::InvalidAccount))?;
        let sdata = stage.try_borrow_data()?;
        let sig: &[u8; rl::SIGNATURE_BYTES] = sdata[rl::STAGE_HEADER_LEN..]
            .try_into()
            .map_err(|_| fail(Error::InvalidStage))?;
        match ffi::verify(region, &message, sig) {
            SQK_OK => true,
            SQK_INVALID_SIGNATURE => false,
            SQK_RANGE => return Err(fail_lc(lc::Error::CoefficientRange)),
            _ => return Err(ProgramError::InvalidAccountData),
        }
    };
    if !verified {
        return Err(ProgramError::Custom(INVALID_SIGNATURE));
    }
    let (state, generation, sequence) = apply(
        &record,
        op,
        (true, record.generation, staged.nonce),
        slot,
        staged.expiry,
    )?;
    {
        let mut data = identity.try_borrow_mut_data()?;
        rl::store_progress(&mut data, state, generation, sequence);
        let slot_field = if kind == rl::MSG_REVOCATION {
            rl::ID_REVOKED_SLOT
        } else {
            rl::ID_ACTIVATED_SLOT
        };
        if kind != rl::MSG_COUNTER_INCREMENT {
            data[slot_field..slot_field + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }
    if let Some(c) = counter {
        rl::counter_increment(&mut c.try_borrow_mut_data()?, staged.nonce).map_err(fail)?;
    }
    rl::consume_stage(&mut stage.try_borrow_mut_data()?);
    Ok(())
}

// ------------------------------------------------------------------------------------
// Counter, cancellation and closure
// ------------------------------------------------------------------------------------
/// [payer s w, identity, counter w, system program]
fn create_counter(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let [payer, identity, counter, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !payer.is_writable() {
        return Err(fail(Error::Unauthorized));
    }
    if system.key() != &SYSTEM_PROGRAM || !distinct(&[payer, identity, counter, system]) {
        return Err(fail(Error::AccountAliasing));
    }
    let record = load_identity(program, identity)?;
    if record.state != policy::ACTIVE {
        return Err(fail(Error::InvalidState));
    }
    let bump = canonical(program, counter, &[rl::COUNTER_SEED, identity.key()])?;
    let bump_seed = [bump];
    let seeds = [
        Seed::from(rl::COUNTER_SEED),
        Seed::from(identity.key()),
        Seed::from(&bump_seed),
    ];
    create_pda(
        payer,
        counter,
        rl::COUNTER_LEN,
        rl::COUNTER_LEN,
        program,
        &seeds,
    )?;
    rl::write_counter(&mut counter.try_borrow_mut_data()?, bump, identity.key()).map_err(fail)
}

/// Close the identity's key and (if present) precomputation accounts to the owner.
fn close_key_material(
    program: &Pubkey,
    accounts: &[AccountInfo],
    record: &rl::Identity,
) -> ProgramResult {
    let (owner, identity, key, precompute) = match accounts {
        [o, i, k] => (o, i, k, None),
        [o, i, k, p] => (o, i, k, Some(p)),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    load_key(program, identity, record, key)?;
    match (precompute, record.precompute != [0u8; 32]) {
        (Some(p), true) => {
            {
                let pdata = p.try_borrow_data()?;
                load_precompute(program, identity, record, key, p, &pdata)?;
            }
            close_account(p, owner)?;
        }
        (None, false) => {}
        _ => return Err(fail(Error::PrecomputeMismatch)),
    }
    close_account(key, owner)
}

fn owner_accounts<'a>(
    program: &Pubkey,
    accounts: &'a [AccountInfo],
) -> Result<(&'a AccountInfo, &'a AccountInfo, rl::Identity), ProgramError> {
    let (owner, identity) = match accounts {
        [o, i, rest @ ..] if !rest.is_empty() && rest.len() <= 2 => (o, i),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    let all: [&AccountInfo; 4] = match accounts {
        [a, b, c] => [a, b, c, c],
        [a, b, c, d] => [a, b, c, d],
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if !distinct(&all[..accounts.len()]) || !owner.is_writable() || !identity.is_writable() {
        return Err(fail(Error::AccountAliasing));
    }
    let record = load_identity(program, identity)?;
    require_owner(owner, &record)?;
    Ok((owner, identity, record))
}

/// [owner s w, identity w, key w, (precompute w)]: owner abandons a pending enrollment.
/// Allowed only before activation; the generation advances, so proofs made for the
/// cancelled attempt can never verify again.
fn cancel(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let (_, identity, record) = owner_accounts(program, accounts)?;
    let (state, generation, sequence) = apply(&record, policy::CANCEL, (false, 0, 0), 0, 0)?;
    close_key_material(program, accounts, &record)?;
    let mut data = identity.try_borrow_mut_data()?;
    rl::store_progress(&mut data, state, generation, sequence);
    data[rl::ID_KEY_ACCOUNT..rl::ID_KEY_ACCOUNT + 96].fill(0);
    Ok(())
}

/// [owner s w, identity w, key w, precompute w]: reclaim rent after revocation. The
/// identity stays as a REVOKED tombstone (it is never closed).
fn close_revoked(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let (_, _, record) = owner_accounts(program, accounts)?;
    apply(&record, policy::CLOSE_REVOKED, (false, 0, 0), 0, 0)?;
    close_key_material(program, accounts, &record)
}
