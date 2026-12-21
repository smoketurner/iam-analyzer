//! # IAM Analyzer request resolver
//!
//! Turns an AWS wire request into what IAM authorizes: the action(s), the
//! resource ARN(s) and the condition keys the request supplies. The output
//! is the input `iam-analyzer`'s `EvaluationEngine` needs.
//!
//! Every AWS service is resolved the same way, from a [`Catalog`] generated
//! from AWS's Smithy API models and Service Reference; see [`identified`].
//!
//! A request whose operation is unknown, or for which AWS's data names no
//! single IAM action, returns [`ResolveError::Unsupported`].
//!
//! Signatures are not verified here; only the SigV4 credential scope is read.
//!
//! Requests are [`HttpRequest`], a thin wrapper over [`http::Request`]. The
//! `http` crate is re-exported so callers use the same version.

pub use http;

pub mod catalog;
pub mod error;
pub mod identified;
pub mod request;
pub mod resolved;
pub mod resolver;
pub mod s3;
pub mod service;
pub mod sigv4;

pub use catalog::Catalog;
pub use error::ResolveError;
pub use identified::IdentifiedRequest;
pub use request::{HttpRequest, Method, Parameters};
pub use resolved::{Caller, ContextKey, Operation, Permission, ResolvedRequest, Resource};
pub use resolver::Resolver;
pub use s3::S3Endpoint;
pub use service::{AmzTarget, Protocol};
pub use sigv4::CredentialScope;
