//! Errors that stop the proxy from starting or serving.

use std::path::PathBuf;

/// A configuration or I/O failure. Per-request failures are not errors of
/// this type: they become AWS-shaped responses (see [`crate::Rejection`]).
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// A file named in the configuration could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The configuration file is not valid.
    #[error("invalid configuration {path}: {message}")]
    Config { path: PathBuf, message: String },

    /// A policy file is not a valid policy.
    #[error("cannot load policy or context files for {path}: {message}")]
    Policy { path: PathBuf, message: String },

    /// The listener or the upstream client could not be set up.
    #[error("{0}")]
    Setup(String),
}
