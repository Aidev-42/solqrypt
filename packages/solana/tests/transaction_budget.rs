//! Size facts that constrain the future on-chain design.

use solqrypt_core::SignatureAlgorithm;
use solqrypt_solana::limits::TransactionFormat;

#[test]
fn no_known_signature_fits_legacy_or_v0() {
    for algorithm in SignatureAlgorithm::ALL {
        let length = algorithm.sizes().signature;
        assert_eq!(TransactionFormat::Legacy.headroom(length), None);
        assert_eq!(TransactionFormat::V0.headroom(length), None);
    }
}

#[test]
fn ml_dsa_65_signature_fits_v1_but_not_together_with_its_public_key() {
    let sizes = SignatureAlgorithm::MlDsa65.sizes();
    assert_eq!(TransactionFormat::V1.headroom(sizes.signature), Some(787));
    assert_eq!(
        TransactionFormat::V1.headroom(sizes.signature + sizes.public_key),
        None
    );
}

#[test]
fn slh_dsa_128s_signatures_exceed_v1() {
    for algorithm in [
        SignatureAlgorithm::SlhDsaSha2_128s,
        SignatureAlgorithm::SlhDsaShake128s,
    ] {
        assert_eq!(
            TransactionFormat::V1.headroom(algorithm.sizes().signature),
            None
        );
    }
}
