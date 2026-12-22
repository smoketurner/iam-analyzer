//! Errors.

use std::path::PathBuf;

/// What can go wrong when recording or comparing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
    /// A file does not have the expected JSON.
    #[error("{path}: {source}")]
    Json {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: serde_json::Error,
    },
    /// A case cannot be compared fairly, or the engine cannot read it.
    #[error("{case}: {message}")]
    Case {
        /// The case's name.
        case: String,
        /// What is wrong.
        message: String,
    },
    /// No suite has this name.
    #[error("no suite is called '{0}'")]
    UnknownSuite(String),
    /// AWS could not be asked, or its answer was not understood. This is not an
    /// answer to a case.
    #[error("AWS: {0}")]
    Aws(String),
}
