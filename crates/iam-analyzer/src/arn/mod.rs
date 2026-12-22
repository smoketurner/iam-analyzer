//! ARN parsing and pattern matching module.
//!
//! This module provides types and functions for working with AWS ARNs:
//! - [`Arn`] - A parsed, validated ARN
//! - [`ArnPattern`] - A pattern for matching ARNs with wildcards
//! - [`Partition`] - The AWS partitions

mod partition;
mod pattern;
mod types;

pub use partition::Partition;
pub use pattern::ArnPattern;
pub(crate) use pattern::Glob;
pub use types::Arn;
