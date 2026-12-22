//! IAM Analyzer CLI
//!
//! Evaluate AWS IAM policies with detailed reasoning.
//!
//! Exit codes:
//! - 0: ALLOW (or no evaluation performed, e.g., --generate-context-template)
//! - 1: Error (configuration, file read, invalid arguments)
//! - 2: EXPLICIT_DENY
//! - 3: IMPLICIT_DENY

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the command's output"
)]

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
