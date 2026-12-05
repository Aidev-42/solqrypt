//! End-to-end tests of the compiled binary.

use std::process::{Command, Output};

fn solqrypt(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_solqrypt"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| unreachable!("failed to launch solqrypt: {error}"))
}

#[test]
fn version_succeeds() {
    let output = solqrypt(&["--version"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"solqrypt 0.1.0\n");
}

#[test]
fn algorithms_succeeds() {
    let output = solqrypt(&["algorithms"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("ML-KEM-768"));
}

#[test]
fn unknown_command_exits_with_usage_error() {
    let output = solqrypt(&["keygen"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Usage:"));
}
