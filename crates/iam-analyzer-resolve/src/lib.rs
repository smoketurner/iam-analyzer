//! # IAM Analyzer request resolver
//!
//! Turns an AWS wire request into what IAM authorizes: the action(s), the
//! resource ARN(s) and the condition keys the request supplies. The output
//! is the input `iam-analyzer`'s `EvaluationEngine` needs.
//!
//! Every AWS service is resolved the same way, from a [`Catalog`] generated
//! from AWS's Smithy API models and Service Reference.
//!
//! A request whose operation is unknown, or for which AWS's data names no
//! single IAM action, returns [`ResolveError::Unsupported`].
//!
//! Signatures are not verified here; only the SigV4 credential scope is read.
//!
//! Requests are [`HttpRequest`], a thin wrapper over [`http::Request`].

mod catalog;
mod error;
mod identified;
mod request;
mod resolved;
mod resolver;
mod s3;
mod service;
mod sigv4;

pub use catalog::Catalog;
pub use error::ResolveError;
pub use http::Method;
pub use request::{HttpRequest, Parameters};
pub use resolved::{Caller, Permission, ResolvedRequest};
pub use resolver::Resolver;
pub use service::Protocol;
pub use sigv4::CredentialScope;
