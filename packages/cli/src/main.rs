//! `solqrypt` command-line entry point.

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().ok())
        .collect();

    let result = arguments
        .ok_or(solqrypt_cli::UsageError)
        .map_err(solqrypt_cli::CliError::Usage)
        .and_then(|arguments| {
            let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
            solqrypt_cli::run(&borrowed)
        });

    match result {
        Ok(output) => match std::io::stdout().write_all(output.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(solqrypt_cli::CliError::Usage(_)) => {
            let _ = std::io::stderr().write_all(solqrypt_cli::USAGE.as_bytes());
            ExitCode::from(2)
        }
        Err(solqrypt_cli::CliError::Operation(message)) => {
            let _ = writeln!(std::io::stderr(), "Error: {message}");
            ExitCode::FAILURE
        }
    }
}
