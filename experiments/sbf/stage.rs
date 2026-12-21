#![no_std]
// Local staging only. No initialization, transfers, signature approval or counter writes.
#[allow(dead_code)]
#[path = "../rattle/receiver.rs"]
mod receiver;

use pinocchio::{
    account_info::AccountInfo, program_error::ProgramError, pubkey::Pubkey,
    sysvars::{clock::Clock, Sysvar}, ProgramResult,
};
pinocchio::program_entrypoint!(process, 5);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

fn process(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [payer, stage, counter, key] = accounts else {
        return Err(ProgramError::InvalidArgument);
    };
    if !payer.is_signer() || !stage.is_writable() || key.is_writable()
        || !stage.is_owned_by(program) || !key.is_owned_by(program)
        || !counter.is_owned_by(program) || key.data_len() != 1952
        || counter.data_len() != 8 || stage.data_len() != 3427
    {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut buf = stage.try_borrow_mut_data()?;
    if &buf[..4] != b"SQ01" || &buf[4..36] != payer.key()
        || &buf[36..68] != counter.key() || &buf[68..100] != key.key()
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
