#![no_std]
// Isolated LiteSVM fixture. No funds, initialization or external authority.
#[cfg(local_verify)]
#[path = "low.rs"]
mod check;
#[cfg(local_verify)]
#[path = "../rattle/policy.rs"]
mod policy;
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
    #[cfg(local_verify)]
    if data == [2] {
        if used != 3309 || !counter.is_writable() {
            return Err(ProgramError::InvalidAccountData);
        }
        let mut message = [0; 162];
        message[..16].copy_from_slice(b"SolQrypt/counter");
        message[16] = 1;
        message[17..49].fill(1); // Synthetic fixture genesis only.
        message[49..81].copy_from_slice(program);
        message[81..113].copy_from_slice(key.key());
        message[113..145].copy_from_slice(counter.key());
        message[145] = 1;
        message[146..].copy_from_slice(&buf[100..116]);
        let public = key.try_borrow_data()?;
        let verified = check::verify(
            public[..].try_into().map_err(|_| ProgramError::InvalidAccountData)?,
            &message,
            buf[118..].try_into().map_err(|_| ProgramError::InvalidAccountData)?,
        );
        let mut state = counter.try_borrow_mut_data()?;
        let next = policy::advance(verified, number(&state), nonce, Clock::get()?.slot, expiry)
            .ok_or(ProgramError::Custom(65))?;
        state.copy_from_slice(&next.to_le_bytes());
        return Ok(());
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
