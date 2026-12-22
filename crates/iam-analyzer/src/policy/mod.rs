//! Policy parsing and AST types.
//!
//! This module contains the types for representing IAM policies:
//! - [`Policy`] - A complete IAM policy document
//! - [`Statement`] - A single policy statement
//! - [`Effect`] - Allow or Deny
//! - [`validation`] - Policy validation utilities

pub mod action;
mod ast;
pub mod validation;

pub use ast::{
    ActionBlock, BaseOperator, Condition, ConditionBlock, ConditionOperator, Effect, Policy,
    Principal, PrincipalBlock, PrincipalKind, ResourceBlock, SetOperator, Statement,
};
pub use validation::{ServiceValidator, Severity, ValidationIssue};
