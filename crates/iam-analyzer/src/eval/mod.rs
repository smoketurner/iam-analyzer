//! Policy evaluation engine.
//!
//! This module implements the AWS IAM policy evaluation logic:
//! - [`EvaluationEngine`] - Main evaluation orchestration
//! - [`RequestContext`] - Context for an access request
//! - [`Decision`] - The result of policy evaluation
//! - [`PolicySet`] - Collection of policies to evaluate

mod condition_eval;
mod context;
mod context_bags;
mod decision;
mod engine;
mod hierarchy;
mod matchers;
mod operand;
mod principal;
mod variables;

#[cfg(test)]
pub(crate) use condition_eval::PolicyValue;
pub use context::{RequestContext, RequestContextBuilder};
pub use decision::{Decision, EvaluationResult, PolicyType};
pub use engine::{EvaluationEngine, NamedPolicy, OrganizationHierarchy, OuPolicySet, PolicySet};
#[cfg(test)]
pub(crate) use matchers::PolicyUsage;
pub(crate) use operand::{Operand, Timestamp};
pub use principal::PrincipalType;
