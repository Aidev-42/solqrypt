//! `solqrypt` command-line entry point.

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    // `args_os` avoids the panic `args` raises on non-UTF-8 input.
    let arguments: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().ok())
        .collect();

    let result = arguments
        .ok_or(solqrypt_cli::UsageError)
        .and_then(|arguments| {
            let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
            solqrypt_cli::run(&borrowed)
        });

    if let Ok(output) = result {
        return match std::io::stdout().write_all(output.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    // Nothing useful can be done if standard error is closed.
    let _ = std::io::stderr().write_all(solqrypt_cli::USAGE.as_bytes());
    ExitCode::from(2)
}
