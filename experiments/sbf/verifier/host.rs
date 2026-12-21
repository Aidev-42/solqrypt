// Host-only verifier for the exact synthetic LiteSVM account snapshot.
// The harness must authenticate the account owners, signer and cluster.
mod check;
#[path = "../../rattle/policy.rs"]
mod policy;
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut key = [0; 1952];
    let mut stage = [0; 3427];
    let mut current = [0; 8];
    let mut slot = [0; 8];
    input.read_exact(&mut key)?;
    input.read_exact(&mut stage)?;
    input.read_exact(&mut current)?;
    input.read_exact(&mut slot)?;
    if input.read(&mut [0])? != 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let valid = stage[..4] == *b"SQ01"
        && stage[36..68] == [4; 32]
        && stage[68..100] == [3; 32]
        && stage[116..118] == 3309u16.to_le_bytes();
    if !valid {
        println!("invalid-state");
        return Ok(());
    }
    let mut message = [0; 162];
    message[..16].copy_from_slice(b"SolQrypt/counter");
    message[16] = 1;
    message[17..49].fill(1);
    message[49..81].fill(2);
    message[81..113].copy_from_slice(&stage[68..100]);
    message[113..145].copy_from_slice(&stage[36..68]);
    message[145] = 1;
    message[146..].copy_from_slice(&stage[100..116]);
    let signature = stage[118..].try_into().unwrap();
    let verified = check::verify(&key, &message, signature);
    let next = policy::advance(
        verified,
        u64::from_le_bytes(current),
        u64::from_le_bytes(stage[100..108].try_into().unwrap()),
        u64::from_le_bytes(slot),
        u64::from_le_bytes(stage[108..116].try_into().unwrap()),
    );
    match next {
        Some(value) => println!("verified {value}"),
        None if !verified => println!("invalid-signature"),
        None => println!("invalid-state"),
    }
    Ok(())
}
