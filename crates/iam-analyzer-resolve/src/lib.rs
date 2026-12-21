//! # IAM Analyzer request resolver
//!
//! Turns an AWS wire request into what IAM authorizes: the action(s), the
//! resource ARN(s) and the condition keys the request supplies. The output
//! is the input `iam-analyzer`'s `EvaluationEngine` needs.
//!
//! Supported: a documented set of Amazon S3 (restXml), Amazon DynamoDB
//! (awsJson1_0) and Amazon SQS (awsJson1_0 and query) operations. See
//! [`S3Operation`], [`DynamoDbOperation`] and [`SqsOperation`].
//!
//! The resolver fails closed. A request that uses an operation, parameter or
//! header whose IAM mapping has not been encoded from an AWS source returns
//! [`ResolveError::Unsupported`] instead of a guess.
//!
//! Signatures are not verified here; only the SigV4 credential scope is read.
//!
//! Requests are [`HttpRequest`], a thin wrapper over [`http::Request`]. The
//! `http` crate is re-exported so callers use the same version.

pub use http;

pub mod catalog;
pub mod derived;
pub mod dynamodb;
pub mod error;
pub mod request;
pub mod resolved;
pub mod resolver;
pub mod s3;
pub mod service;
pub mod sigv4;
pub mod sqs;

pub use catalog::Catalog;
pub use derived::{DerivedOperation, DerivedRequest};
pub use dynamodb::{DynamoDbOperation, DynamoDbRequest, TableName};
pub use error::ResolveError;
pub use request::{HttpRequest, Method, Parameters};
pub use resolved::{Caller, ContextKey, Mapping, Operation, Permission, ResolvedRequest, Resource};
pub use resolver::Resolver;
pub use s3::{BucketName, S3Address, S3Operation, S3Request};
pub use service::{AmzTarget, Protocol, Service};
pub use sigv4::CredentialScope;
pub use sqs::{Queue, QueueTarget, SqsOperation, SqsRequest};
