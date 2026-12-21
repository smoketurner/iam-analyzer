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

pub mod authorize;
pub mod config;
pub mod credentials;
pub mod emulator;
pub mod error;
pub mod identity;
pub mod policy_fetch;
pub mod proxy;
pub mod rejection;
pub mod resources;
pub mod server;
pub mod signature;
pub mod upstream;

pub use authorize::{Authorizer, ConnectionFacts, Denial};
pub use config::{IdentityConfig, ProxyConfig, ResourceConfig};
pub use credentials::{UpstreamCredentials, UpstreamCredentialsConfig};
pub use emulator::EmulatorFiles;
pub use error::ProxyError;
pub use identity::{Identity, IdentityStore};
pub use policy_fetch::{FetchError, FetchedPolicies, PolicyFetcher, PolicyLocation};
pub use proxy::{Outcome, Proxy};
pub use rejection::{ErrorFormat, Rejection, RejectionKind};
pub use resources::{ResourceEntry, ResourceStore};
pub use server::Server;
pub use signature::{SignatureError, SignedRequest};
pub use upstream::Upstream;
