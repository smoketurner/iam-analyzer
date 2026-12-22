//! SCP/RCP hierarchy evaluation.
//!
//! Implements the hierarchy evaluation logic where EVERY level must allow
//! for the request to proceed.
//!
//! Hierarchy structure:
//! ```text
//! Organization Root
//! ├── Root SCPs (must have at least one Allow)
//! │
//! ├── OU Level 1
//! │   ├── OU SCPs (must have at least one Allow)
//! │   │
//! │   └── OU Level 2
//! │       ├── OU SCPs (must have at least one Allow)
//! │       │
//! │       └── Account
//! │           └── Account SCPs (must have at least one Allow)
//! ```

use super::context::RequestContext;
use super::decision::{PolicyType, ReasoningStep};
#[cfg(test)]
use super::engine::OuPolicySet;
use super::engine::{NamedPolicy, OrganizationHierarchy};
use super::matchers::PolicyUsage;
use crate::error::{Error, Result};
use crate::policy::{Effect, Statement};
use std::iter;

/// What the statements of a list of policies say about a request.
#[derive(Debug, Default)]
struct LevelOutcome {
    has_allow: bool,
    has_deny: bool,
    reasoning: Vec<ReasoningStep>,
}

/// Whether a list of policies allows a request.
#[derive(Debug)]
pub(super) struct AllowCheck {
    pub(super) allowed: bool,
    pub(super) reasoning: Vec<ReasoningStep>,
}

/// The Deny statement that denies a request.
#[derive(Debug)]
pub(super) struct ExplicitDeny {
    pub(super) policy_type: PolicyType,
    pub(super) policy_name: String,
    pub(super) statement_sid: Option<String>,
    pub(super) reasoning: Vec<ReasoningStep>,
}

/// A place in the organization that policies are attached to.
#[derive(Debug)]
struct HierarchyLevel<'a> {
    name: String,
    policies: &'a [NamedPolicy],
}

/// Result of hierarchy evaluation.
#[derive(Debug)]
pub(crate) struct HierarchyResult {
    /// Whether the hierarchy allows the request.
    pub(crate) allowed: bool,
    /// Whether there was an explicit deny.
    pub(crate) explicit_deny: bool,
    /// The level that blocked or denied (if any).
    pub(crate) blocking_level: Option<String>,
    /// Reasoning steps for the evaluation.
    pub(crate) reasoning: Vec<ReasoningStep>,
}

impl HierarchyResult {
    fn allowed(reasoning: Vec<ReasoningStep>) -> Self {
        Self {
            allowed: true,
            explicit_deny: false,
            blocking_level: None,
            reasoning,
        }
    }

    fn implicit_deny(level: impl Into<String>, reasoning: Vec<ReasoningStep>) -> Self {
        Self {
            allowed: false,
            explicit_deny: false,
            blocking_level: Some(level.into()),
            reasoning,
        }
    }

    fn explicit_deny(level: impl Into<String>, reasoning: Vec<ReasoningStep>) -> Self {
        Self {
            allowed: false,
            explicit_deny: true,
            blocking_level: Some(level.into()),
            reasoning,
        }
    }
}

impl OrganizationHierarchy {
    /// Evaluate this hierarchy as SCPs.
    ///
    /// Every level in the hierarchy must have at least one Allow statement
    /// that matches the request. If any level lacks an Allow, the request
    /// is implicitly denied.
    pub(crate) fn evaluate_scps(&self, context: &RequestContext) -> Result<HierarchyResult> {
        let mut reasoning = Vec::new();
        for level in self.levels() {
            let outcome = level.evaluate(context, PolicyType::Scp)?;
            reasoning.extend(outcome.reasoning);
            if outcome.has_deny {
                return Ok(HierarchyResult::explicit_deny(
                    format!("{} SCPs", level.name),
                    reasoning,
                ));
            }
            if !outcome.has_allow {
                return Ok(HierarchyResult::implicit_deny(
                    format!("{} SCPs (no Allow found)", level.name),
                    reasoning,
                ));
            }
        }
        Ok(HierarchyResult::allowed(reasoning))
    }

    /// Evaluate this hierarchy as RCPs.
    ///
    /// Unlike SCPs, RCPs never implicitly deny: the AWS managed `RCPFullAWSAccess`
    /// policy "is automatically attached to the organization root, every OU, and
    /// every account" and cannot be detached, so only Deny statements matter.
    /// <https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_evaluation.html>
    pub(crate) fn evaluate_rcps(&self, context: &RequestContext) -> Result<HierarchyResult> {
        let mut reasoning = Vec::new();
        for level in self.levels() {
            let outcome = level.evaluate(context, PolicyType::Rcp)?;
            reasoning.extend(outcome.reasoning);
            if outcome.has_deny {
                return Ok(HierarchyResult::explicit_deny(
                    format!("{} RCPs", level.name),
                    reasoning,
                ));
            }
        }
        Ok(HierarchyResult::allowed(reasoning))
    }

    /// The levels with policies, from the root towards the account.
    fn levels(&self) -> impl Iterator<Item = HierarchyLevel<'_>> {
        let root = HierarchyLevel {
            name: "Root".to_string(),
            policies: &self.root_policies,
        };
        let ous = self.ou_policies.iter().map(|ou| HierarchyLevel {
            name: ou
                .ou_name
                .as_ref()
                .map_or_else(|| format!("OU {}", ou.ou_id), |name| format!("OU '{name}'")),
            policies: &ou.policies,
        });
        let account = HierarchyLevel {
            name: "Account".to_string(),
            policies: &self.account_policies,
        };
        iter::once(root)
            .chain(ous)
            .chain(iter::once(account))
            .filter(|level| !level.policies.is_empty())
    }
}

impl HierarchyLevel<'_> {
    /// Evaluate all policies at this level. Fails if a Deny statement could not
    /// be evaluated and no other Deny statement matches.
    fn evaluate(&self, context: &RequestContext, policy_type: PolicyType) -> Result<LevelOutcome> {
        let mut outcome = LevelOutcome::default();
        let mut deny_error = None;

        for named_policy in self.policies {
            for statement in &named_policy.policy.statement {
                let (mut step, error) =
                    named_policy.evaluate_statement(statement, context, policy_type);
                if step.matched {
                    match statement.effect {
                        Effect::Allow => outcome.has_allow = true,
                        Effect::Deny => outcome.has_deny = true,
                    }
                } else {
                    step.effect = None;
                }
                if statement.effect == Effect::Deny {
                    deny_error = deny_error.or(error);
                }
                step.details = format!("{} - {}", self.name, step.details);
                outcome.reasoning.push(step);
            }
        }

        match deny_error {
            Some(error) if !outcome.has_deny => Err(error),
            _ => Ok(outcome),
        }
    }
}

impl NamedPolicy {
    /// Evaluate one statement of this policy into a reasoning step.
    ///
    /// The second value is the error if the statement could not be evaluated
    /// (for example a `NumericEquals` value that is not a number). The step
    /// then says so and does not match. What an error means depends on the
    /// effect, so the caller decides: an Allow statement that cannot be
    /// evaluated grants nothing, and a Deny statement that cannot be evaluated
    /// must not be read as "no deny".
    pub(super) fn evaluate_statement(
        &self,
        statement: &Statement,
        context: &RequestContext,
        usage: impl Into<PolicyUsage>,
    ) -> (ReasoningStep, Option<Error>) {
        let usage = usage.into();
        let (matched, details, breakdown, error) =
            match self.policy.statement_matches(statement, context, usage) {
                Ok(result) => (result.matches, result.details, Some(result.breakdown), None),
                Err(e) => (false, format!("Evaluation error: {e}"), None, Some(e)),
            };
        let step = ReasoningStep {
            policy_type: usage.policy_type,
            policy_name: self.name.clone(),
            statement_sid: statement.sid.clone(),
            matched,
            effect: Some(statement.effect),
            details,
            breakdown,
        };
        (step, error)
    }

    /// Check if any policy in a list has an explicit deny that matches.
    ///
    /// AWS: "If the enforcement code finds even one explicit deny that applies,
    /// the enforcement code returns a final decision of Deny."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html>
    ///
    /// So a Deny statement that cannot be evaluated does not end the search. Its
    /// error is returned only if no Deny statement matches.
    pub(super) fn check_explicit_deny<'a>(
        policies: impl IntoIterator<Item = &'a NamedPolicy>,
        context: &RequestContext,
        usage: impl Into<PolicyUsage>,
    ) -> Result<Option<ExplicitDeny>> {
        let usage = usage.into();
        let mut reasoning = Vec::new();
        let mut first_error = None;

        for named_policy in policies {
            for statement in &named_policy.policy.statement {
                if statement.effect != Effect::Deny {
                    continue;
                }

                let (step, error) = named_policy.evaluate_statement(statement, context, usage);
                let matched = step.matched;
                reasoning.push(step);
                first_error = first_error.or(error);

                if matched {
                    return Ok(Some(ExplicitDeny {
                        policy_type: usage.policy_type,
                        policy_name: named_policy.name.clone(),
                        statement_sid: statement.sid.clone(),
                        reasoning,
                    }));
                }
            }
        }

        first_error.map_or(Ok(None), Err)
    }

    /// Check if any policy in a list has an allow that matches.
    ///
    /// An Allow statement that cannot be evaluated grants nothing; the reasoning
    /// records the error.
    pub(super) fn check_allows(
        policies: &[NamedPolicy],
        context: &RequestContext,
        policy_type: PolicyType,
    ) -> AllowCheck {
        let mut reasoning = Vec::new();

        for named_policy in policies {
            for statement in &named_policy.policy.statement {
                if statement.effect != Effect::Allow {
                    continue;
                }

                let (step, _) = named_policy.evaluate_statement(statement, context, policy_type);
                let matched = step.matched;
                reasoning.push(step);

                if matched {
                    return AllowCheck {
                        allowed: true,
                        reasoning,
                    };
                }
            }
        }

        AllowCheck {
            allowed: false,
            reasoning,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;

    fn parse_policy(name: &str, json: &str) -> NamedPolicy {
        let policy: Policy = serde_json::from_str(json).unwrap();
        NamedPolicy::new(name, policy)
    }

    fn full_access_scp() -> NamedPolicy {
        parse_policy(
            "FullAWSAccess",
            r#"{
                "Statement": [{
                    "Sid": "FullAccess",
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                }]
            }"#,
        )
    }

    fn allow_s3_ec2_scp() -> NamedPolicy {
        parse_policy(
            "AllowS3AndEC2",
            r#"{
                "Statement": [{
                    "Sid": "AllowS3EC2",
                    "Effect": "Allow",
                    "Action": ["s3:*", "ec2:*"],
                    "Resource": "*"
                }]
            }"#,
        )
    }

    fn deny_delete_scp() -> NamedPolicy {
        parse_policy(
            "DenyDelete",
            r#"{
                "Statement": [{
                    "Sid": "DenyDelete",
                    "Effect": "Deny",
                    "Action": ["*:Delete*", "*:Remove*"],
                    "Resource": "*"
                }]
            }"#,
        )
    }

    fn make_context(action: &str, resource: &str) -> RequestContext {
        RequestContext::builder()
            .action(action)
            .resource(resource)
            .build()
            .unwrap()
    }

    #[test]
    fn test_scp_all_levels_allow() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![OuPolicySet {
                ou_id: "ou-1234".to_string(),
                ou_name: Some("Production".to_string()),
                policies: vec![full_access_scp()],
            }],
            account_policies: vec![full_access_scp()],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(result.allowed);
        assert!(!result.explicit_deny);
        assert!(result.blocking_level.is_none());
    }

    #[test]
    fn test_scp_root_blocks() {
        // Root only allows S3 and EC2, but request is for DynamoDB
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![allow_s3_ec2_scp()],
            ou_policies: vec![],
            account_policies: vec![],
        };

        let ctx = make_context(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Users",
        );
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(!result.explicit_deny);
        assert!(result.blocking_level.as_ref().unwrap().contains("Root"));
    }

    #[test]
    fn test_scp_ou_blocks() {
        // Root allows all, but OU only allows S3/EC2
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![OuPolicySet {
                ou_id: "ou-1234".to_string(),
                ou_name: Some("Production".to_string()),
                policies: vec![allow_s3_ec2_scp()],
            }],
            account_policies: vec![],
        };

        let ctx = make_context(
            "lambda:InvokeFunction",
            "arn:aws:lambda:us-east-1:123456789012:function:MyFunc",
        );
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(!result.explicit_deny);
        assert!(
            result
                .blocking_level
                .as_ref()
                .unwrap()
                .contains("Production")
        );
    }

    #[test]
    fn test_scp_account_blocks() {
        // Root and OU allow all, but account only allows S3/EC2
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![OuPolicySet {
                ou_id: "ou-1234".to_string(),
                ou_name: Some("Production".to_string()),
                policies: vec![full_access_scp()],
            }],
            account_policies: vec![allow_s3_ec2_scp()],
        };

        let ctx = make_context("iam:CreateUser", "arn:aws:iam::123456789012:user/newuser");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(!result.explicit_deny);
        assert!(result.blocking_level.as_ref().unwrap().contains("Account"));
    }

    #[test]
    fn test_scp_explicit_deny() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![OuPolicySet {
                ou_id: "ou-1234".to_string(),
                ou_name: Some("Production".to_string()),
                policies: vec![deny_delete_scp(), full_access_scp()],
            }],
            account_policies: vec![],
        };

        let ctx = make_context("s3:DeleteObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(result.explicit_deny);
    }

    #[test]
    fn test_scp_multiple_ous() {
        // Test nested OUs where one blocks
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![
                OuPolicySet {
                    ou_id: "ou-1".to_string(),
                    ou_name: Some("Engineering".to_string()),
                    policies: vec![full_access_scp()],
                },
                OuPolicySet {
                    ou_id: "ou-2".to_string(),
                    ou_name: Some("Web-Tier".to_string()),
                    policies: vec![allow_s3_ec2_scp()], // Only S3/EC2
                },
            ],
            account_policies: vec![],
        };

        // S3 should be allowed
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();
        assert!(result.allowed);

        // DynamoDB should be blocked at Web-Tier level
        let ctx = make_context(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Users",
        );
        let result = hierarchy.evaluate_scps(&ctx).unwrap();
        assert!(!result.allowed);
        assert!(result.blocking_level.as_ref().unwrap().contains("Web-Tier"));
    }

    #[test]
    fn test_scp_empty_hierarchy() {
        // No SCPs means allow
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![],
            ou_policies: vec![],
            account_policies: vec![],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(result.allowed);
    }

    #[test]
    fn test_check_explicit_deny() {
        let policies = vec![deny_delete_scp()];
        let ctx = make_context("s3:DeleteObject", "arn:aws:s3:::bucket/key");

        let result = NamedPolicy::check_explicit_deny(&policies, &ctx, PolicyType::Scp).unwrap();
        let deny = result.unwrap();
        assert_eq!(deny.policy_type, PolicyType::Scp);
        assert_eq!(deny.policy_name, "DenyDelete");
        assert_eq!(deny.statement_sid, Some("DenyDelete".to_string()));
    }

    #[test]
    fn test_check_explicit_deny_no_match() {
        let policies = vec![deny_delete_scp()];
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");

        let result = NamedPolicy::check_explicit_deny(&policies, &ctx, PolicyType::Scp).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_check_allows() {
        let policies = vec![allow_s3_ec2_scp()];
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");

        let check = NamedPolicy::check_allows(&policies, &ctx, PolicyType::Scp);
        assert!(check.allowed);
    }

    #[test]
    fn test_check_allows_no_match() {
        let policies = vec![allow_s3_ec2_scp()];
        let ctx = make_context(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Users",
        );

        let check = NamedPolicy::check_allows(&policies, &ctx, PolicyType::Scp);
        assert!(!check.allowed);
    }

    // ==========================================================================
    // AWS Behavior Accuracy Tests - SCP Hierarchy Logic
    // ==========================================================================

    fn deny_s3_scp() -> NamedPolicy {
        parse_policy(
            "DenyS3",
            r#"{
                "Statement": [{
                    "Sid": "DenyS3",
                    "Effect": "Deny",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        )
    }

    fn allow_s3_only_scp() -> NamedPolicy {
        parse_policy(
            "AllowS3Only",
            r#"{
                "Statement": [{
                    "Sid": "AllowS3",
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        )
    }

    /// Test OR logic within a level: if multiple policies at the same level,
    /// ANY policy can provide the Allow (OR logic).
    /// AWS behavior: Within a level, policies are evaluated together.
    #[test]
    fn test_scp_or_logic_within_level_allow_wins() {
        // Two SCPs at account level: one only allows EC2, one only allows S3
        // S3 request should be allowed because one of them allows it
        let ec2_only_scp = parse_policy(
            "AllowEC2Only",
            r#"{
                "Statement": [{
                    "Sid": "AllowEC2",
                    "Effect": "Allow",
                    "Action": "ec2:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![],
            account_policies: vec![ec2_only_scp, allow_s3_only_scp()], // Two policies, OR logic
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        // Should be allowed because at least one policy at account level allows S3
        assert!(result.allowed);
        assert!(!result.explicit_deny);
    }

    /// Test that explicit deny still overrides allows within same level
    /// AWS behavior: Explicit deny always wins, even with OR logic for allows
    #[test]
    fn test_scp_deny_overrides_or_logic() {
        // Two SCPs: one allows S3, one denies S3 - deny should win
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![],
            account_policies: vec![allow_s3_only_scp(), deny_s3_scp()],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(result.explicit_deny);
    }

    /// Test deeply nested OU hierarchy (4+ levels)
    /// AWS behavior: Each level must allow, AND logic between all levels
    #[test]
    fn test_scp_deeply_nested_ous_all_allow() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![
                OuPolicySet {
                    ou_id: "ou-root".to_string(),
                    ou_name: Some("Root-OU".to_string()),
                    policies: vec![full_access_scp()],
                },
                OuPolicySet {
                    ou_id: "ou-dept".to_string(),
                    ou_name: Some("Department".to_string()),
                    policies: vec![full_access_scp()],
                },
                OuPolicySet {
                    ou_id: "ou-team".to_string(),
                    ou_name: Some("Team".to_string()),
                    policies: vec![full_access_scp()],
                },
                OuPolicySet {
                    ou_id: "ou-project".to_string(),
                    ou_name: Some("Project".to_string()),
                    policies: vec![full_access_scp()],
                },
            ],
            account_policies: vec![full_access_scp()],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(result.allowed);
    }

    /// Test that ANY level blocking in deep hierarchy stops the request
    /// AWS behavior: AND logic - every single level must allow
    #[test]
    fn test_scp_deeply_nested_ous_middle_blocks() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![
                OuPolicySet {
                    ou_id: "ou-root".to_string(),
                    ou_name: Some("Root-OU".to_string()),
                    policies: vec![full_access_scp()],
                },
                OuPolicySet {
                    ou_id: "ou-dept".to_string(),
                    ou_name: Some("Department".to_string()),
                    policies: vec![allow_s3_ec2_scp()], // Only allows S3/EC2
                },
                OuPolicySet {
                    ou_id: "ou-team".to_string(),
                    ou_name: Some("Team".to_string()),
                    policies: vec![full_access_scp()],
                },
            ],
            account_policies: vec![full_access_scp()],
        };

        // DynamoDB should be blocked at Department level
        let ctx = make_context(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Users",
        );
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(!result.explicit_deny);
        assert!(
            result
                .blocking_level
                .as_ref()
                .unwrap()
                .contains("Department")
        );
    }

    /// Test OU with empty policies list - should be skipped
    /// AWS behavior: OUs without SCPs are skipped, not implicit deny
    #[test]
    fn test_scp_ou_with_empty_policies_skipped() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![
                OuPolicySet {
                    ou_id: "ou-parent".to_string(),
                    ou_name: Some("Parent".to_string()),
                    policies: vec![full_access_scp()],
                },
                OuPolicySet {
                    ou_id: "ou-empty".to_string(),
                    ou_name: Some("EmptyOU".to_string()),
                    policies: vec![], // Empty - should be skipped
                },
            ],
            account_policies: vec![full_access_scp()],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        // Should succeed because empty OU is skipped
        assert!(result.allowed);
    }

    /// Test OU without name uses ID in blocking message
    #[test]
    fn test_scp_ou_without_name_uses_id() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()],
            ou_policies: vec![OuPolicySet {
                ou_id: "ou-abc123".to_string(),
                ou_name: None, // No name
                policies: vec![allow_s3_only_scp()],
            }],
            account_policies: vec![],
        };

        let ctx = make_context(
            "ec2:RunInstances",
            "arn:aws:ec2:us-east-1:123456789012:instance/*",
        );
        let result = hierarchy.evaluate_scps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(
            result
                .blocking_level
                .as_ref()
                .unwrap()
                .contains("ou-abc123")
        );
    }

    // ==========================================================================
    // RCP Hierarchy Tests
    // ==========================================================================

    /// Test RCP hierarchy with all levels allowing
    #[test]
    fn test_rcp_all_levels_allow() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![full_access_scp()], // Note: uses root_policies field for RCPs too
            ou_policies: vec![OuPolicySet {
                ou_id: "ou-1234".to_string(),
                ou_name: Some("Production".to_string()),
                policies: vec![full_access_scp()],
            }],
            account_policies: vec![full_access_scp()],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_rcps(&ctx).unwrap();

        assert!(result.allowed);
        assert!(!result.explicit_deny);
    }

    /// Test RCP explicit deny
    #[test]
    fn test_rcp_explicit_deny() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![deny_s3_scp()],
            ou_policies: vec![],
            account_policies: vec![],
        };

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = hierarchy.evaluate_rcps(&ctx).unwrap();

        assert!(!result.allowed);
        assert!(result.explicit_deny);
        assert!(
            result
                .blocking_level
                .as_ref()
                .unwrap()
                .contains("Root RCPs")
        );
    }

    /// RCPs never implicitly deny: RCPFullAWSAccess is always attached in AWS,
    /// so a hierarchy with no matching Allow still passes.
    #[test]
    fn test_rcp_no_implicit_deny_without_allow() {
        let hierarchy = OrganizationHierarchy {
            root_policies: vec![allow_s3_only_scp()], // Only allows S3
            ou_policies: vec![],
            account_policies: vec![],
        };

        let ctx = make_context(
            "ec2:RunInstances",
            "arn:aws:ec2:us-east-1:123456789012:instance/*",
        );
        let result = hierarchy.evaluate_rcps(&ctx).unwrap();

        assert!(result.allowed);
        assert!(!result.explicit_deny);
    }
}
