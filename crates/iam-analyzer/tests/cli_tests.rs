//! Runs the command and checks its exit codes, which scripts rely on.

#![expect(
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use std::process::{Command, Output};

struct Cli;

impl Cli {
    fn run(arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_iam-analyzer"))
            .args(arguments)
            .args(["--offline", "-o", "quiet"])
            .output()
            .unwrap()
    }

    fn evaluate(action: &str) -> Output {
        Self::run(&[
            "-a",
            action,
            "-r",
            "arn:aws:s3:::my-bucket/file.txt",
            "-i",
            "tests/fixtures/identity/allow-s3-full.json",
            "-i",
            "tests/fixtures/identity/deny-s3-delete.json",
            "-p",
            "arn:aws:iam::123456789012:user/alice",
        ])
    }
}

#[test]
fn exit_code_tells_the_decision() {
    for (action, code, decision) in [
        ("s3:GetObject", 0, "ALLOW"),
        ("s3:DeleteObject", 2, "EXPLICIT_DENY"),
        ("sqs:SendMessage", 3, "IMPLICIT_DENY"),
    ] {
        let output = Cli::evaluate(action);
        assert_eq!(output.status.code(), Some(code), "{action}");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), decision);
    }
}

/// A mistake in a script must not look like a decision.
#[test]
fn errors_exit_with_1_and_print_no_decision() {
    for arguments in [
        &["-a", "s3:GetObject"][..],
        &["--no-such-option"],
        &[
            "-a",
            "s3:GetObject",
            "-r",
            "arn:aws:s3:::b",
            "-i",
            "missing.json",
        ],
    ] {
        let output = Cli::run(arguments);
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}");
        assert!(!output.stderr.is_empty(), "{arguments:?}");
    }
}

#[test]
fn help_and_version_are_not_errors() {
    for argument in ["--help", "--version"] {
        let output = Cli::run(&[argument]);
        assert_eq!(output.status.code(), Some(0), "{argument}");
        assert!(!output.stdout.is_empty(), "{argument}");
    }
}
