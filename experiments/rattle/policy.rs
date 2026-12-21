// Offline reference only. The caller supplies the signature verification result.
// The counter is also the next expected nonce. Expiry is inclusive.
pub fn advance(verified: bool, current: u64, nonce: u64, slot: u64, expiry: u64) -> Option<u64> {
    if !verified || current != nonce || slot > expiry || current == u64::MAX {
        return None;
    }
    Some(current + 1)
}
