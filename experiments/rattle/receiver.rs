// Fixed local legacy layout. The host authenticates the signer and binds the
// account set before calling this parser. Completion does not authorize a write.
pub struct Receiver {
    owner: [u8; 32],
    nonce: u64,
    expiry: u64,
    used: usize,
    bytes: [u8; 3309],
}

impl Receiver {
    pub fn new(owner: [u8; 32], nonce: u64, expiry: u64) -> Self {
        Self { owner, nonce, expiry, used: 0, bytes: [0; 3309] }
    }

    pub fn written(&self) -> usize {
        self.used
    }

    pub fn sealed(&self) -> Option<&[u8]> {
        if self.used == self.bytes.len() { Some(&self.bytes) } else { None }
    }

    // Reject without mutating state. Only the exact next fragment is valid.
    pub fn append(&mut self, signer: &[u8; 32], slot: u64, data: &[u8]) -> bool {
        if signer != &self.owner || slot > self.expiry {
            return false;
        }
        let count = fragment_size(self.used, self.nonce, self.expiry, data);
        if count == 0 { return false; }
        let end = self.used + count;
        self.bytes[self.used..end].copy_from_slice(&data[19..]);
        self.used = end;
        true
    }
}

// Shared by the Rattle fixture and the SBF staging program. Zero means reject.
pub fn fragment_size(used: usize, nonce: u64, expiry: u64, data: &[u8]) -> usize {
    if used >= 3309 { return 0; }
    let remaining = 3309 - used;
    let size = if remaining < 943 { remaining } else { 943 };
    if data.len() != 19 + size { return 0; }
    let offset = u16::from_le_bytes([data[1], data[2]]) as usize;
    let tag = if size == remaining { 1 } else { 0 };
    if data[0] != tag || offset != used
        || data[3..11] != nonce.to_le_bytes()
        || data[11..19] != expiry.to_le_bytes()
    {
        return 0;
    }
    size
}
