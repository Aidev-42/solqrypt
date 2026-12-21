#![no_std]
//! M5.4.0 profiling program. Experimental, local LiteSVM use only; never deploy.
//!
//! It is not part of the workspace, the SDK or any distribution artifact. It is built
//! only by experiments/sbf/profile/build.sh. It never writes account data.
//!
//! Accounts: [key, signature], both owned by this program, read only:
//!   key       1952 bytes (ML-DSA-65 public key)
//!   signature 3309 bytes (ML-DSA-65 signature)
//! Instruction data: tag (u8), kernel (u8), count (u16 LE), message (162 bytes).
//!   tag 0  no-op: the same account checks and data parsing, no verification
//!   tag 1  library verification (sq_verify, as in experiments/sbf/low.c)
//!   tag 2  segmented verification (instrumented copy, see profile.c)
//!   tag 3  calibration: `count` consecutive marks
//!   tag 4  kernel `kernel` executed `count` times
//! Return data (320 bytes, little endian): result i32 at 0, units u64[24] at 4,
//! counts u32[24] at 196, first u64 at 292, last u64 at 300, marks u32 at 308,
//! kernel checksum u64 at 312 (parsed by `Profiler.run` in run_profile.py).
//!
//! Unsafe code (approved for this experiment only, option A): the FFI calls into profile.c,
//! in one block whose invariants are stated next to it. profile.c performs the
//! sol_remaining_compute_units syscall itself.

use pinocchio::{
    ProgramResult, account_info::AccountInfo, cpi::set_return_data, program_error::ProgramError,
    pubkey::Pubkey,
};
pinocchio::program_entrypoint!(process, 2);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

const KEY_BYTES: usize = 1952;
const SIGNATURE_BYTES: usize = 3309;
const MESSAGE_BYTES: usize = 162;
const CATEGORIES: usize = 24;

/// Mirror of `sqp_profile` in profile.c (C layout, checked by the size assertion below).
#[repr(C)]
struct Profile {
    units: [u64; CATEGORIES],
    count: [u32; CATEGORIES],
    first: u64,
    last: u64,
    marks: u32,
}
// 24*8 + 24*4 = 288, then first/last at 288 and 296, marks at 304, padded to 312.
const _: () = assert!(core::mem::size_of::<Profile>() == 312);

extern "C" {
    fn sqp_library_verify(pk: *const u8, m: *const u8, sig: *const u8) -> i32;
    fn sqp_segmented_verify(pk: *const u8, m: *const u8, sig: *const u8, p: *mut Profile) -> i32;
    fn sqp_calibrate(p: *mut Profile, n: u32);
    fn sqp_kernel(kernel: u32, n: u32, pk: *const u8, sig: *const u8, status: *mut i32) -> u64;
}

fn process(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [key, signature] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !key.is_owned_by(program)
        || !signature.is_owned_by(program)
        || key.data_len() != KEY_BYTES
        || signature.data_len() != SIGNATURE_BYTES
        || data.len() != 4 + MESSAGE_BYTES
    {
        return Err(ProgramError::InvalidArgument);
    }
    let key = key.try_borrow_data()?;
    let signature = signature.try_borrow_data()?;
    // Fixed-size references: the lengths were checked above, so these conversions
    // cannot fail; they are what the FFI calls below rely on.
    let pk: &[u8; KEY_BYTES] = key[..]
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let sig: &[u8; SIGNATURE_BYTES] = signature[..]
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let message: &[u8; MESSAGE_BYTES] = data[4..]
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    let tag = data[0];
    let kernel = u32::from(data[1]);
    let count = u32::from(u16::from_le_bytes([data[2], data[3]]));

    let mut out = [0u8; 4 + 312 + 8];
    let mut profile = Profile {
        units: [0; CATEGORIES],
        count: [0; CATEGORIES],
        first: 0,
        last: 0,
        marks: 0,
    };
    let mut status: i32 = 0;
    let mut fold: u64 = 0;
    // SAFETY (all calls in this block):
    // - pk, message and sig point to arrays of exactly 1952, 162 and 3309 bytes that stay
    //   borrowed (alive and unaliased by writers) for the whole call; profile.c reads at
    //   most these lengths (fixed by ML-DSA-65) and never writes through them.
    // - `profile` and `status` are live, exclusively borrowed locals of the declared C
    //   types; C writes only within them and keeps no pointer after returning.
    // - Alignment: u8 arrays need none; `Profile` is #[repr(C)] with the size asserted
    //   above, matching `sqp_profile`; i32 is naturally aligned.
    // - The C code uses no heap (no allocator exists) and does not call back into Rust.
    let result = unsafe {
        match tag {
            0 => 0,
            1 => sqp_library_verify(pk.as_ptr(), message.as_ptr(), sig.as_ptr()),
            2 => sqp_segmented_verify(pk.as_ptr(), message.as_ptr(), sig.as_ptr(), &mut profile),
            3 => {
                sqp_calibrate(&mut profile, count);
                0
            }
            4 => {
                fold = sqp_kernel(kernel, count, pk.as_ptr(), sig.as_ptr(), &mut status);
                status
            }
            _ => return Err(ProgramError::InvalidInstructionData),
        }
    };
    out[..4].copy_from_slice(&result.to_le_bytes());
    for (i, value) in profile.units.iter().enumerate() {
        out[4 + 8 * i..12 + 8 * i].copy_from_slice(&value.to_le_bytes());
    }
    for (i, value) in profile.count.iter().enumerate() {
        out[196 + 4 * i..200 + 4 * i].copy_from_slice(&value.to_le_bytes());
    }
    out[292..300].copy_from_slice(&profile.first.to_le_bytes());
    out[300..308].copy_from_slice(&profile.last.to_le_bytes());
    out[308..312].copy_from_slice(&profile.marks.to_le_bytes());
    out[312..320].copy_from_slice(&fold.to_le_bytes());
    set_return_data(&out[..320]);
    Ok(())
}
