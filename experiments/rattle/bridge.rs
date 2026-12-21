// Host-only adapter for the four fixed instruction bodies in the WASM demo.
mod receiver;
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut owner = [0; 32];
    input.read_exact(&mut owner)?;
    let mut upload = receiver::Receiver::new(owner, 0, 100);
    let mut data = [0; 962];
    for size in [962, 962, 962, 499] {
        let mut signer = [0; 32];
        input.read_exact(&mut signer)?;
        input.read_exact(&mut data[..size])?;
        assert!(upload.append(&signer, 100, &data[..size]));
    }
    assert_eq!(input.read(&mut data)?, 0);
    assert_eq!(upload.written(), 3309);
    io::stdout().write_all(upload.sealed().unwrap())
}
