//! Errors returned when a request cannot be resolved.

/// Why a request could not be resolved to IAM permissions.
///
/// The resolver fails closed: a request it does not fully understand is an
/// error, never a guess. A caller that enforces policy must treat every
/// variant as "do not forward".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// The request carries no SigV4 credential, so neither the service nor
    /// the Region can be identified.
    #[error("request has no SigV4 credential")]
    MissingCredential,

    /// The request is not a well-formed request for its service.
    #[error("malformed request: {0}")]
    Malformed(String),

    /// The request is well-formed, but uses a service, operation, parameter
    /// or header whose IAM mapping this crate has not encoded from an AWS
    /// source.
    #[error("unsupported request: {0}")]
    Unsupported(String),

    /// The catalog built into this crate cannot be read, which is a defect in
    /// the build rather than in the request.
    #[error("the built-in catalog cannot be read: {0}")]
    Catalog(String),
}

impl ResolveError {
    /// Build a [`ResolveError::Malformed`].
    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::Malformed(message.into())
    }

    /// Build a [`ResolveError::Unsupported`].
    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }
}
