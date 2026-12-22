//! Errors of the catalog generator.

use std::path::PathBuf;

/// Why the catalog could not be generated.
#[derive(Debug, thiserror::Error)]
pub(crate) enum GenerateError {
    /// A file or directory could not be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path that failed.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },

    /// A file is not the JSON it should be.
    #[error("{}: {source}", path.display())]
    Json {
        /// The file that failed to parse.
        path: PathBuf,
        /// The underlying error.
        source: serde_json::Error,
    },

    /// A Smithy model does not have the shape the generator relies on.
    #[error("model {0}: {1}")]
    Model(String, String),

    /// The Service Reference could not be fetched.
    #[error("service reference: {0}")]
    Reference(String),

    /// `overrides.json` names something AWS's data does not have.
    #[error("overrides: {0}")]
    Overrides(String),

    /// The generated catalog is not one the resolver can read.
    #[error("the generated catalog does not load in the resolver: {0}")]
    Unreadable(serde_json::Error),
}

impl GenerateError {
    /// Wrap an I/O error with the path it happened at.
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.into();
        move |source| Self::Io { path, source }
    }

    /// Wrap a JSON error with the file it happened in.
    pub(crate) fn json(path: impl Into<PathBuf>) -> impl FnOnce(serde_json::Error) -> Self {
        let path = path.into();
        move |source| Self::Json { path, source }
    }
}
