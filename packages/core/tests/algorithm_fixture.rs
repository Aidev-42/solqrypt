//! Checks the Rust algorithm registry against the fixture shared with the
//! TypeScript SDK, so the two cannot drift apart silently.

use solqrypt_core::serialization::expected_len;
use solqrypt_core::{AlgorithmId, ObjectKind, Standard};

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/algorithms.tsv"
));

fn standard_name(standard: Standard) -> &'static str {
    match standard {
        Standard::Fips203 => "FIPS 203",
        Standard::Fips204 => "FIPS 204",
        Standard::Fips205 => "FIPS 205",
        _ => "unknown",
    }
}

fn describe(algorithm: AlgorithmId) -> String {
    let size =
        |object| expected_len(algorithm, object).map_or_else(|| "-".to_owned(), |n| n.to_string());
    let kind = match algorithm {
        AlgorithmId::Signature(_) => "signature",
        AlgorithmId::Kem(_) => "kem",
    };
    [
        algorithm.name().to_owned(),
        kind.to_owned(),
        standard_name(algorithm.standard()).to_owned(),
        size(ObjectKind::PublicKey),
        size(ObjectKind::PrivateKey),
        size(ObjectKind::Signature),
        size(ObjectKind::Ciphertext),
        size(ObjectKind::SharedSecret),
        size(ObjectKind::ExpandedPrivateKey),
    ]
    .join("\t")
}

#[test]
fn registry_matches_shared_fixture() {
    let expected: Vec<&str> = FIXTURE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let actual: Vec<String> = AlgorithmId::all().map(describe).collect();
    assert_eq!(actual, expected);
}
