//! Solana runtime limits, checked against the official documentation on
//! 2026-12-04. See `docs/solana-integration.md`. Limits change through feature
//! activations: re-check them before relying on them.

/// Maximum serialized size of a legacy or v0 transaction.
pub const LEGACY_AND_V0_MAX_TRANSACTION_BYTES: usize = 1_232;

/// Maximum serialized size of a v1 transaction.
pub const V1_MAX_TRANSACTION_BYTES: usize = 4_096;

/// Maximum compute units per transaction.
pub const MAX_COMPUTE_UNITS_PER_TRANSACTION: u32 = 1_400_000;

/// SBF stack frame size.
pub const STACK_FRAME_BYTES: usize = 4_096;

/// Default program heap size.
pub const DEFAULT_HEAP_BYTES: usize = 32 * 1_024;

/// Largest heap a transaction can request.
pub const MAX_HEAP_BYTES: usize = 256 * 1_024;

/// Maximum data size of one account.
pub const MAX_ACCOUNT_DATA_BYTES: usize = 10 * 1_024 * 1_024;

/// Maximum growth of account data through one cross-program invocation.
pub const MAX_REALLOC_PER_CPI_BYTES: usize = 10 * 1_024;

/// Solana transaction wire formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransactionFormat {
    /// Original format.
    Legacy,
    /// Versioned format 0.
    V0,
    /// Versioned format 1.
    V1,
}

impl TransactionFormat {
    /// Maximum serialized transaction size.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Legacy | Self::V0 => LEGACY_AND_V0_MAX_TRANSACTION_BYTES,
            Self::V1 => V1_MAX_TRANSACTION_BYTES,
        }
    }

    /// Upper bound on the space left after embedding `payload_len` bytes, or
    /// `None` if the payload alone exceeds the limit.
    ///
    /// `Some` is **not** proof that a transaction fits: signatures, header,
    /// account addresses, blockhash and instruction framing must fit too.
    #[must_use]
    pub const fn headroom(self, payload_len: usize) -> Option<usize> {
        self.max_bytes().checked_sub(payload_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headroom_handles_the_boundary() {
        let format = TransactionFormat::V1;
        assert_eq!(format.headroom(4_096), Some(0));
        assert_eq!(format.headroom(4_097), None);
        assert_eq!(TransactionFormat::Legacy.headroom(0), Some(1_232));
    }
}
