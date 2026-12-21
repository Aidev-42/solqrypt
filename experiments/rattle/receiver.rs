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
        if signer != &self.owner || slot > self.expiry || self.used == self.bytes.len() {
            return false;
        }
        let remaining = self.bytes.len() - self.used;
        let size = if remaining < 943 { remaining } else { 943 };
        if data.len() != 19 + size {
            return false;
        }
        let offset = u16::from_le_bytes([data[1], data[2]]) as usize;
        let tag = if size == remaining { 1 } else { 0 };
        if data[0] != tag || offset != self.used
            || data[3..11] != self.nonce.to_le_bytes()
            || data[11..19] != self.expiry.to_le_bytes()
        {
            return false;
        }
        let end = self.used + size;
        self.bytes[self.used..end].copy_from_slice(&data[19..]);
        self.used = end;
        true
    }
}
