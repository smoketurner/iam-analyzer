//! Policy parsing and AST types.
//!
//! This module contains the types for representing IAM policies:
//! - [`Policy`] - A complete IAM policy document
//! - [`Statement`] - A single policy statement
//! - [`Effect`] - Allow or Deny
//! - [`validation`] - Policy validation utilities

mod action;
mod ast;
mod validation;

pub(crate) use action::ActionPattern;
pub(crate) use ast::{
    ActionBlock, BaseOperator, Condition, ConditionBlock, ConditionOperator, Principal,
    PrincipalBlock, PrincipalKind, ResourceBlock, SetOperator, Statement,
};
pub use ast::{Effect, Policy};
pub use validation::{ServiceValidator, ValidationIssue};
