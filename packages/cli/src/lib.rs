//! Command handling for the `solqrypt` binary.

use std::fmt::Write as _;

use solqrypt_backend_fips203::MlKem768Backend;
use solqrypt_backend_fips204::MlDsa65;
use solqrypt_core::serialization::expected_len;
use solqrypt_core::{AlgorithmId, KeyEncapsulation, ObjectKind, SignatureScheme};

/// Usage text.
pub const USAGE: &str = "\
SolQrypt: post-quantum security toolkit for Solana (foundation stage)

Usage: solqrypt <COMMAND>

Commands:
  algorithms   List known algorithm identifiers and their sizes
  help         Show this help
  version      Show the version

The algorithms command reports linked cryptographic backend availability.
Operational cryptographic CLI commands are not implemented yet.
";

/// The command line could not be understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageError;

/// Runs a command and returns what should be written to standard output.
///
/// # Errors
///
/// [`UsageError`] for unknown commands or surplus arguments.
pub fn run(arguments: &[&str]) -> Result<String, UsageError> {
    match arguments {
        [] | ["help" | "--help" | "-h"] => Ok(USAGE.to_owned()),
        ["version" | "--version" | "-V"] => Ok(format!("solqrypt {}\n", env!("CARGO_PKG_VERSION"))),
        ["algorithms"] => Ok(algorithm_table()),
        _ => Err(UsageError),
    }
}

/// Reports whether a concrete backend is linked for an algorithm.
fn is_backend_available(algorithm: AlgorithmId) -> bool {
    match algorithm {
        AlgorithmId::Signature(signature) => signature == <MlDsa65 as SignatureScheme>::ALGORITHM,
        AlgorithmId::Kem(kem) => kem == <MlKem768Backend as KeyEncapsulation>::ALGORITHM,
    }
}

fn algorithm_table() -> String {
    let mut table =
        String::from("ALGORITHM            PUBLIC KEY  SIGNATURE  CIPHERTEXT  IMPLEMENTED\n");

    for algorithm in AlgorithmId::all() {
        let size = |object| {
            expected_len(algorithm, object).map_or_else(|| "-".to_owned(), |n| n.to_string())
        };

        let implemented = if is_backend_available(algorithm) {
            "yes"
        } else {
            "no"
        };

        // Writing into a String cannot fail.
        let _ = writeln!(
            table,
            "{:<20} {:>10}  {:>9}  {:>10}  {}",
            algorithm.name(),
            size(ObjectKind::PublicKey),
            size(ObjectKind::Signature),
            size(ObjectKind::Ciphertext),
            implemented,
        );
    }

    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_only_linked_backends_as_implemented() {
        let output = run(&["algorithms"]).unwrap();

        let expected = [
            ("ML-DSA-65", "yes"),
            ("SLH-DSA-SHA2-128s", "no"),
            ("SLH-DSA-SHAKE-128s", "no"),
            ("ML-KEM-768", "yes"),
        ];

        for (name, status) in expected {
            let line = output
                .lines()
                .find(|line| line.starts_with(name))
                .unwrap_or_else(|| panic!("missing algorithm: {name}"));

            assert!(
                line.ends_with(status),
                "unexpected implementation status for {name}: {line}"
            );
        }
    }

    #[test]
    fn rejects_unknown_commands() {
        assert_eq!(run(&["sign"]), Err(UsageError));
        assert_eq!(run(&["algorithms", "extra"]), Err(UsageError));
    }
}
