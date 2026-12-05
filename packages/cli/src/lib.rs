//! Command handling for the `solqrypt` binary.

use std::fmt::Write as _;

use solqrypt_core::serialization::expected_len;
use solqrypt_core::{AlgorithmId, ObjectKind};

/// Usage text.
pub const USAGE: &str = "\
SolQrypt: post-quantum security toolkit for Solana (foundation stage)

Usage: solqrypt <COMMAND>

Commands:
  algorithms   List known algorithm identifiers and their sizes
  help         Show this help
  version      Show the version

No cryptographic operation is implemented yet.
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

fn algorithm_table() -> String {
    let mut table =
        String::from("ALGORITHM            PUBLIC KEY  SIGNATURE  CIPHERTEXT  IMPLEMENTED\n");
    for algorithm in AlgorithmId::all() {
        let size = |object| {
            expected_len(algorithm, object).map_or_else(|| "-".to_owned(), |n| n.to_string())
        };
        // Writing into a `String` cannot fail.
        let _ = writeln!(
            table,
            "{:<20} {:>10}  {:>9}  {:>10}  no",
            algorithm.name(),
            size(ObjectKind::PublicKey),
            size(ObjectKind::Signature),
            size(ObjectKind::Ciphertext),
        );
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_every_algorithm_as_not_implemented() {
        let output = run(&["algorithms"]).unwrap();
        for algorithm in AlgorithmId::all() {
            let line = output
                .lines()
                .find(|l| l.starts_with(algorithm.name()))
                .unwrap();
            assert!(line.ends_with("no"));
        }
    }

    #[test]
    fn rejects_unknown_commands() {
        assert_eq!(run(&["sign"]), Err(UsageError));
        assert_eq!(run(&["algorithms", "extra"]), Err(UsageError));
    }
}
