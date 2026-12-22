//! # IAM Analyzer proxy
//!
//! An HTTP proxy that puts IAM policy enforcement in front of an
//! AWS-compatible endpoint that does not enforce it, such as a local
//! emulator. For each request it:
//!
//! 1. verifies the SigV4 signature against the configured secret key,
//! 2. resolves the request to IAM actions and resources
//!    (`iam-analyzer-resolve`),
//! 3. evaluates the caller's policies (`iam-analyzer`),
//! 4. forwards the request unchanged if every action is allowed, and
//!    otherwise answers with an AWS-shaped error.
//!
//! It fails closed: a request it cannot verify, resolve or authorize is not
//! forwarded.

mod authorize;
mod config;
mod credentials;
mod emulator;
mod error;
mod iam;
mod identity;
mod policy_fetch;
mod policy_files;
mod principal;
mod proxy;
mod rejection;
mod resources;
mod role;
mod server;
mod session;
mod signature;
mod sts;
mod upstream;
mod xml;

pub use config::ProxyConfig;
pub use credentials::{CredentialsFileConfig, UpstreamCredentials, UpstreamCredentialsConfig};
pub use error::ProxyError;
pub use proxy::Proxy;
pub use server::Server;
pub use signature::SignedRequest;
pub use upstream::Upstream;
