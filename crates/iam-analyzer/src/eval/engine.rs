//! Main evaluation engine.
//!
//! Implements the complete AWS IAM policy evaluation flow.

use super::context::RequestContext;
use super::decision::{Decision, EvaluationResult, PolicyType, ReasoningStep};
use super::matchers::{PolicyUsage, PrincipalGrant, ResourceMatching};
use crate::error::Result;
use crate::policy::{Effect, Policy};

/// Result type for checking explicit denies across policy types.
type DenyCheckResult = Result<Option<(PolicyType, String, Option<String>, Vec<ReasoningStep>)>>;

/// A named policy with its source file name.
///
/// # Examples
///
/// ```
/// use iam_analyzer::{NamedPolicy, Policy};
///
/// let policy: Policy = serde_json::from_str(r#"{"Statement": []}"#).unwrap();
/// let named = NamedPolicy::new("my-policy.json", policy);
/// assert_eq!(named.name, "my-policy.json");
/// ```
#[derive(Debug, Clone)]
pub struct NamedPolicy {
    /// The policy name or file path.
    pub name: String,
    /// The parsed policy.
    pub policy: Policy,
}

/// Policies at an OU level in the organization hierarchy.
#[derive(Debug, Clone)]
pub struct OuPolicySet {
    /// The OU ID.
    pub ou_id: String,
    /// The OU name (optional).
    pub ou_name: Option<String>,
    /// Policies attached to this OU.
    pub policies: Vec<NamedPolicy>,
}

/// The SCP/RCP hierarchy for evaluation.
///
/// Represents the path from organization root to the principal's account,
/// with policies at each level.
///
/// # Examples
///
/// ```
/// use iam_analyzer::OrganizationHierarchy;
///
/// // Create an empty hierarchy (allows everything by default)
/// let hierarchy = OrganizationHierarchy::default();
/// assert!(hierarchy.root_policies.is_empty());
/// assert!(hierarchy.ou_policies.is_empty());
/// assert!(hierarchy.account_policies.is_empty());
/// ```
#[derive(Debug, Clone, Default)]
pub struct OrganizationHierarchy {
    /// Policies at organization root level.
    pub root_policies: Vec<NamedPolicy>,
    /// Policies at each OU level in the path (ordered from root to account).
    pub ou_policies: Vec<OuPolicySet>,
    /// Policies directly attached to the account.
    pub account_policies: Vec<NamedPolicy>,
}

/// The complete set of policies to evaluate.
///
/// Contains all policy types that the evaluation engine considers:
/// SCPs, RCPs, VPC endpoint policies, identity policies, resource policies,
/// permission boundaries, and session policies.
///
/// # Examples
///
/// ```
/// use iam_analyzer::{PolicySet, NamedPolicy, Policy};
///
/// // Create an empty policy set (results in implicit deny)
/// let policies = PolicySet::default();
/// assert!(policies.identity_policies.is_empty());
/// ```
///
/// ```
/// use iam_analyzer::{PolicySet, NamedPolicy, Policy};
///
/// // Create a policy set with an identity policy
/// let policy: Policy = serde_json::from_str(r#"{
///     "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
/// }"#).unwrap();
///
/// let policies = PolicySet {
///     identity_policies: vec![NamedPolicy::new("S3ReadPolicy", policy)],
///     ..Default::default()
/// };
/// assert_eq!(policies.identity_policies.len(), 1);
/// ```
#[derive(Debug, Clone, Default)]
pub struct PolicySet {
    /// SCP hierarchy (optional).
    pub scp_hierarchy: Option<OrganizationHierarchy>,
    /// RCP hierarchy (optional).
    pub rcp_hierarchy: Option<OrganizationHierarchy>,
    /// VPC endpoint policies.
    pub vpc_endpoint_policies: Vec<NamedPolicy>,
    /// Identity-based policies.
    pub identity_policies: Vec<NamedPolicy>,
    /// Resource-based policies.
    pub resource_policies: Vec<NamedPolicy>,
    /// Permission boundaries.
    pub permission_boundaries: Vec<NamedPolicy>,
    /// Session policies.
    pub session_policies: Vec<NamedPolicy>,
}

/// The IAM policy evaluation engine.
///
/// Implements the exact AWS IAM policy evaluation logic.
///
/// # Examples
///
/// ```
/// use iam_analyzer::{EvaluationEngine, PolicySet, RequestContext, Decision, NamedPolicy, Policy};
///
/// let engine = EvaluationEngine::new();
///
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:s3:::bucket/file.txt")
///     .principal_arn("arn:aws:iam::123456789012:user/alice")
///     .build()
///     .unwrap();
///
/// // No policies = implicit deny
/// let result = engine.evaluate(&ctx, &PolicySet::default());
/// assert_eq!(result.decision, Decision::ImplicitDeny);
/// ```
///
/// ```
/// use iam_analyzer::{EvaluationEngine, PolicySet, RequestContext, Decision, NamedPolicy, Policy};
///
/// // Evaluate with an identity policy that allows the action
/// let engine = EvaluationEngine::new();
///
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:s3:::my-bucket/file.txt")
///     .principal_arn("arn:aws:iam::123456789012:user/alice")
///     .build()
///     .unwrap();
///
/// let policy: Policy = serde_json::from_str(r#"{
///     "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]
/// }"#).unwrap();
///
/// let policies = PolicySet {
///     identity_policies: vec![NamedPolicy::new("S3Admin", policy)],
///     ..Default::default()
/// };
///
/// let result = engine.evaluate(&ctx, &policies);
/// assert_eq!(result.decision, Decision::Allow);
/// ```
#[derive(Debug, Default)]
pub struct EvaluationEngine;

impl EvaluationEngine {
    /// Create a new evaluation engine.
    pub fn new() -> Self {
        Self
    }

    /// Evaluate a request against a set of policies.
    ///
    /// Follows the AWS IAM evaluation flow:
    /// 1. Check for explicit deny in ALL policies
    /// 2. Check SCP hierarchy (every level must allow)
    /// 3. Check RCP hierarchy (explicit Deny only)
    /// 4. Check VPC endpoint policy
    /// 5. Check permission boundaries
    /// 6. Check session policies
    /// 7. Check identity + resource policies (union same-account, intersection cross-account)
    ///
    /// If no policy decides, the request is evaluated once more with looser matching
    /// of resource ARNs, in which wildcards match colons.
    ///
    /// # Examples
    ///
    /// SCP explicit deny overrides identity policy allows:
    ///
    /// ```
    /// use iam_analyzer::{EvaluationEngine, PolicySet, RequestContext, Decision, NamedPolicy, Policy, OrganizationHierarchy};
    ///
    /// let engine = EvaluationEngine::new();
    ///
    /// // Request to launch EC2 in eu-west-1
    /// let ctx = RequestContext::builder()
    ///     .action("ec2:RunInstances")
    ///     .resource("arn:aws:ec2:eu-west-1:123456789012:instance/*")
    ///     .principal_arn("arn:aws:iam::123456789012:user/developer")
    ///     .requested_region("eu-west-1")
    ///     .build()
    ///     .unwrap();
    ///
    /// // Identity policy allows all EC2 actions
    /// let identity: Policy = serde_json::from_str(r#"{
    ///     "Statement": [{"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}]
    /// }"#).unwrap();
    ///
    /// // SCP denies actions outside allowed regions
    /// let scp: Policy = serde_json::from_str(r#"{
    ///     "Statement": [{
    ///         "Effect": "Deny",
    ///         "Action": "*",
    ///         "Resource": "*",
    ///         "Condition": {
    ///             "StringNotEquals": {"aws:RequestedRegion": ["us-east-1", "us-west-2"]}
    ///         }
    ///     }]
    /// }"#).unwrap();
    ///
    /// // Full access SCP required at each level
    /// let full_access: Policy = serde_json::from_str(r#"{
    ///     "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    /// }"#).unwrap();
    ///
    /// let policies = PolicySet {
    ///     identity_policies: vec![NamedPolicy::new("EC2FullAccess", identity)],
    ///     scp_hierarchy: Some(OrganizationHierarchy {
    ///         root_policies: vec![NamedPolicy::new("FullAccess", full_access.clone())],
    ///         ou_policies: vec![],
    ///         account_policies: vec![
    ///             NamedPolicy::new("FullAccess", full_access),
    ///             NamedPolicy::new("RegionRestriction", scp),
    ///         ],
    ///     }),
    ///     ..Default::default()
    /// };
    ///
    /// let result = engine.evaluate(&ctx, &policies);
    /// assert_eq!(result.decision, Decision::ExplicitDeny);
    /// ```
    pub fn evaluate(&self, context: &RequestContext, policies: &PolicySet) -> EvaluationResult {
        let result = self.evaluate_impl(context, policies).and_then(|result| {
            if result.decision != Decision::ImplicitDeny {
                return Ok(result);
            }
            // See `ResourceMatching` for why there is a second evaluation. An error
            // in the first one is final: a Deny statement might have applied.
            let as_text = context.with_resource_matching(ResourceMatching::WholeText);
            let second = self.evaluate_impl(&as_text, policies)?;
            Ok(match second.decision {
                Decision::Allow => second,
                Decision::ImplicitDeny | Decision::ExplicitDeny => result,
            })
        });
        match result {
            Ok(result) => result,
            Err(e) => {
                // Return an error result
                let step = ReasoningStep {
                    policy_type: PolicyType::IdentityBased,
                    policy_name: String::new(),
                    statement_sid: None,
                    matched: false,
                    effect: None,
                    details: format!("Evaluation error: {}", e),
                    breakdown: None,
                };
                EvaluationResult::implicit_deny(PolicyType::IdentityBased, vec![step])
            }
        }
    }

    fn evaluate_impl(
        &self,
        context: &RequestContext,
        policies: &PolicySet,
    ) -> Result<EvaluationResult> {
        let mut all_reasoning = Vec::new();

        // Check if this is an anonymous request (no principal)
        // Anonymous requests bypass SCPs, permission boundaries, and session policies
        // but NOT RCPs or VPC endpoint policies (which protect resources/network)
        let is_anonymous = context.principal_arn.is_none() && context.principal_account.is_none();

        // Step 1: Check for EXPLICIT DENY across ALL policies
        // Explicit deny in any policy type immediately denies the request
        // For anonymous requests, only check resource policies for explicit deny
        let deny_result = self.check_all_explicit_denies(context, policies, is_anonymous)?;
        if let Some((policy_type, policy_name, statement_sid, reasoning)) = deny_result {
            all_reasoning.extend(reasoning);
            return Ok(EvaluationResult::explicit_deny(
                policy_type,
                Some(format!(
                    "{} - {}",
                    policy_name,
                    statement_sid.unwrap_or_else(|| "unnamed".to_string())
                )),
                all_reasoning,
            ));
        }

        // Step 2: Check SCP hierarchy (if present)
        // Anonymous requests bypass SCPs (no principal in organization)
        if let Some(scp_hierarchy) = &policies.scp_hierarchy {
            // Anonymous requests, management account principals, and service-linked roles bypass SCPs
            if is_anonymous {
                let step = ReasoningStep {
                    policy_type: PolicyType::Scp,
                    policy_name: String::new(),
                    statement_sid: None,
                    matched: false,
                    effect: None,
                    details: "Anonymous request - SCPs bypassed".to_string(),
                    breakdown: None,
                };
                all_reasoning.push(step);
            } else if context.is_management_account {
                let step = ReasoningStep {
                    policy_type: PolicyType::Scp,
                    policy_name: String::new(),
                    statement_sid: None,
                    matched: false,
                    effect: None,
                    details: "Management account - SCPs bypassed".to_string(),
                    breakdown: None,
                };
                all_reasoning.push(step);
            } else if context.is_service_linked_role {
                let step = ReasoningStep {
                    policy_type: PolicyType::Scp,
                    policy_name: String::new(),
                    statement_sid: None,
                    matched: false,
                    effect: None,
                    details: "Service-linked role - SCPs bypassed".to_string(),
                    breakdown: None,
                };
                all_reasoning.push(step);
            } else {
                let result = scp_hierarchy.evaluate_scps(context)?;
                all_reasoning.extend(result.reasoning);

                if result.explicit_deny {
                    return Ok(EvaluationResult::explicit_deny(
                        PolicyType::Scp,
                        result.blocking_level,
                        all_reasoning,
                    ));
                }

                if !result.allowed {
                    return Ok(EvaluationResult::implicit_deny(
                        PolicyType::Scp,
                        all_reasoning,
                    ));
                }
            }
        }

        // Step 3: Check RCP hierarchy (if present)
        if !context.is_service_linked_role
            && let Some(rcp_hierarchy) = &policies.rcp_hierarchy
        {
            let result = rcp_hierarchy.evaluate_rcps(context)?;
            all_reasoning.extend(result.reasoning);

            if result.explicit_deny {
                return Ok(EvaluationResult::explicit_deny(
                    PolicyType::Rcp,
                    result.blocking_level,
                    all_reasoning,
                ));
            }

            if !result.allowed {
                return Ok(EvaluationResult::implicit_deny(
                    PolicyType::Rcp,
                    all_reasoning,
                ));
            }
        }

        // Step 4: Check VPC endpoint policies (if present)
        if !policies.vpc_endpoint_policies.is_empty() {
            let (has_allow, reasoning) = NamedPolicy::check_allows(
                &policies.vpc_endpoint_policies,
                context,
                PolicyType::VpcEndpoint,
            );
            all_reasoning.extend(reasoning);

            if !has_allow {
                return Ok(EvaluationResult::implicit_deny(
                    PolicyType::VpcEndpoint,
                    all_reasoning,
                ));
            }
        }

        // Resource-based policies are evaluated here because how they name the
        // caller decides whether boundaries and session policies can limit them.
        let mut resource_reasoning = Vec::new();
        let resource_grant = self.check_resource_allows(context, policies, &mut resource_reasoning);
        let resource_allow = resource_grant.is_some();
        // AWS: within the same account, a resource-based policy that grants to
        // the IAM user ARN or the role-session ARN is "not limited by an implicit
        // deny in an identity-based policy, a permissions boundary, or session policy".
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
        let direct_grant =
            !context.is_cross_account && resource_grant == Some(PrincipalGrant::Direct);

        // AWS documents that only for a policy that names the user. Its recorded
        // decisions (the `resource-policy-names-*-boundary-does-not` cases in
        // `crates/iam-analyzer-conformance`) are the same when the policy names the
        // user's account or everyone. They cover IAM users only, so for roles, which
        // are "limited by an implicit deny in a permissions boundary", nothing changes.
        // A trust or key policy that names the account only delegates to the identity
        // policies, which the boundary does limit.
        let action_lower = context.action.to_lowercase();
        let must_allow_explicitly =
            action_lower.starts_with("sts:assumerole") || action_lower.starts_with("kms:");
        let delegates = must_allow_explicitly && resource_grant == Some(PrincipalGrant::Account);
        let user_grant =
            !context.is_cross_account && resource_allow && context.is_iam_user() && !delegates;

        // Step 5: Check permission boundaries (if present)
        // Anonymous requests bypass permission boundaries (no principal to attach boundary to)
        if !policies.permission_boundaries.is_empty()
            && !is_anonymous
            && !direct_grant
            && !user_grant
            && !context.is_root_user()
        {
            let (has_allow, reasoning) = Self::check_boundary(policies, context)?;
            all_reasoning.extend(reasoning);

            if !has_allow {
                return Ok(EvaluationResult::implicit_deny(
                    PolicyType::PermissionBoundary,
                    all_reasoning,
                ));
            }
        }

        // Step 6: Check session policies (if present)
        // Anonymous requests bypass session policies (no session)
        if !policies.session_policies.is_empty() && !is_anonymous && !direct_grant {
            let (has_allow, reasoning) = NamedPolicy::check_allows(
                &policies.session_policies,
                context,
                PolicyType::SessionPolicy,
            );
            all_reasoning.extend(reasoning);

            if !has_allow {
                return Ok(EvaluationResult::implicit_deny(
                    PolicyType::SessionPolicy,
                    all_reasoning,
                ));
            }
        }

        // Step 7: Check identity + resource policies
        // Same-account: UNION (either can allow)
        // Cross-account: INTERSECTION (both must allow)
        // AWS: the root user "has complete access to all AWS services and
        // resources in the account" (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html);
        // "SCPs affect all users and roles in attached accounts, including the
        // root user" (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html).
        let identity_allow = self.check_identity_allows(context, policies, &mut all_reasoning)
            || context.is_root_user();
        all_reasoning.extend(resource_reasoning);

        if context.is_cross_account {
            // Special case: federated sts:AssumeRoleWith* actions - trust policy alone
            // grants access. Plain sts:AssumeRole is a standard cross-account action that
            // still requires an identity policy on the calling principal.
            let is_role_assumption = action_lower == "sts:assumerolewithsaml"
                || action_lower == "sts:assumerolewithwebidentity";

            if is_role_assumption {
                // Trust policy alone can grant cross-account role access
                if resource_allow {
                    Ok(EvaluationResult::allow(all_reasoning))
                } else {
                    Ok(EvaluationResult::implicit_deny(
                        PolicyType::ResourceBased,
                        all_reasoning,
                    ))
                }
            } else {
                // Standard cross-account: both must allow
                if identity_allow && resource_allow {
                    Ok(EvaluationResult::allow(all_reasoning))
                } else if !identity_allow {
                    Ok(EvaluationResult::implicit_deny(
                        PolicyType::IdentityBased,
                        all_reasoning,
                    ))
                } else {
                    Ok(EvaluationResult::implicit_deny(
                        PolicyType::ResourceBased,
                        all_reasoning,
                    ))
                }
            }
        } else {
            // Same-account: either can allow
            // Special case: anonymous requests (no principal) with Principal: "*"
            let is_anonymous =
                context.principal_arn.is_none() && context.principal_account.is_none();

            if is_anonymous {
                // Only resource-based policy can grant access to anonymous requests
                if resource_allow {
                    Ok(EvaluationResult::allow(all_reasoning))
                } else {
                    Ok(EvaluationResult::implicit_deny(
                        PolicyType::ResourceBased,
                        all_reasoning,
                    ))
                }
            } else if must_allow_explicitly {
                // AWS: "IAM role trust policies and KMS key policies are exceptions
                // to this logic, because they must explicitly allow access for
                // principals." (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
                // Naming the account only delegates: the KMS default key policy
                // "gives the AWS account that owns the KMS key permission to use
                // IAM policies to allow access"
                // (https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html).
                let allowed = match resource_grant {
                    Some(PrincipalGrant::Account) => identity_allow,
                    Some(_) => true,
                    None => false,
                };
                if allowed {
                    Ok(EvaluationResult::allow(all_reasoning))
                } else if resource_allow {
                    Ok(EvaluationResult::implicit_deny(
                        PolicyType::IdentityBased,
                        all_reasoning,
                    ))
                } else {
                    Ok(EvaluationResult::implicit_deny(
                        PolicyType::ResourceBased,
                        all_reasoning,
                    ))
                }
            } else if identity_allow || resource_allow {
                Ok(EvaluationResult::allow(all_reasoning))
            } else {
                // Neither allows - implicit deny
                Ok(EvaluationResult::implicit_deny(
                    PolicyType::IdentityBased,
                    all_reasoning,
                ))
            }
        }
    }

    /// Check for explicit deny across all policy types.
    /// For anonymous requests, only checks resource policies (and RCPs/VPC endpoint).
    ///
    /// A Deny statement that cannot be evaluated does not hide one that matches,
    /// in the same policy type or another (see
    /// [`NamedPolicy::check_explicit_deny`]). The error is returned only if no
    /// Deny matches, and the request is then denied, because the statement might
    /// have applied.
    fn check_all_explicit_denies(
        &self,
        context: &RequestContext,
        policies: &PolicySet,
        is_anonymous: bool,
    ) -> DenyCheckResult {
        // AWS: "SCPs don't affect users or roles in the management account" and
        // "SCPs do not affect any service-linked role".
        // https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html
        // Anonymous requests skip them too: no principal in the organization.
        let scps_apply =
            !is_anonymous && !context.is_management_account && !context.is_service_linked_role;
        // RCPs still apply to anonymous requests, because they protect resources.
        // AWS: "RCPs do not apply to calls made by service-linked roles."
        // https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html
        let rcps_apply = !context.is_service_linked_role;
        // An anonymous caller has no identity policies, boundary or session.
        let has_principal = !is_anonymous;

        let scps = policies.scp_hierarchy.iter().flat_map(|h| h.policies());
        let rcps = policies.rcp_hierarchy.iter().flat_map(|h| h.policies());
        let checks: [(PolicyType, bool, Vec<&NamedPolicy>); 7] = [
            (PolicyType::Scp, scps_apply, scps.collect()),
            (PolicyType::Rcp, rcps_apply, rcps.collect()),
            (
                PolicyType::VpcEndpoint,
                true,
                policies.vpc_endpoint_policies.iter().collect(),
            ),
            (
                PolicyType::IdentityBased,
                has_principal,
                policies.identity_policies.iter().collect(),
            ),
            (
                PolicyType::ResourceBased,
                true,
                policies.resource_policies.iter().collect(),
            ),
            (
                PolicyType::PermissionBoundary,
                has_principal,
                policies.permission_boundaries.iter().collect(),
            ),
            (
                PolicyType::SessionPolicy,
                has_principal,
                policies.session_policies.iter().collect(),
            ),
        ];

        // AWS supports "permissions boundaries for IAM entities (users or roles)", so
        // not for the root user.
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
        let principal_has_boundary =
            has_principal && !context.is_root_user() && !policies.permission_boundaries.is_empty();

        let by_field = context.with_resource_matching(ResourceMatching::Fields);
        let mut first_error = None;
        for (policy_type, applies, named_policies) in checks {
            if !applies {
                continue;
            }
            let usage = PolicyUsage {
                policy_type,
                principal_has_boundary,
            };
            // A boundary explicitly denies only what it matches field by field.
            let context = match policy_type {
                PolicyType::PermissionBoundary => &by_field,
                _ => context,
            };
            match NamedPolicy::check_explicit_deny(named_policies, context, usage) {
                Ok(Some((policy, sid, reasoning))) => {
                    return Ok(Some((policy_type, policy, sid, reasoning)));
                }
                Ok(None) => {}
                Err(error) => first_error = first_error.or(Some(error)),
            }
        }

        first_error.map_or(Ok(None), Err)
    }

    /// Check if the permissions boundary allows the request, in either of the ways of
    /// [`ResourceMatching`], whatever the way of `context`.
    ///
    /// The SCPs must allow it in the same way, although they are also checked with
    /// the other policies.
    fn check_boundary(
        policies: &PolicySet,
        context: &RequestContext,
    ) -> Result<(bool, Vec<ReasoningStep>)> {
        let boundaries = &policies.permission_boundaries;
        let scps = policies
            .scp_hierarchy
            .as_ref()
            .filter(|_| !context.is_management_account && !context.is_service_linked_role);
        let mut reasoning = Vec::new();
        for matching in [ResourceMatching::Fields, ResourceMatching::WholeText] {
            let context = context.with_resource_matching(matching);
            let (has_allow, steps) =
                NamedPolicy::check_allows(boundaries, &context, PolicyType::PermissionBoundary);
            reasoning = steps;
            if !has_allow {
                continue;
            }
            let usage = PolicyUsage {
                policy_type: PolicyType::PermissionBoundary,
                principal_has_boundary: true,
            };
            if NamedPolicy::check_explicit_deny(boundaries, &context, usage)?.is_some() {
                continue;
            }
            let scps_allow = match scps {
                Some(scps) => {
                    let result = scps.evaluate_scps(&context)?;
                    result.allowed && !result.explicit_deny
                }
                None => true,
            };
            if scps_allow {
                return Ok((true, reasoning));
            }
        }
        Ok((false, reasoning))
    }

    /// Check if identity-based policies allow the request.
    fn check_identity_allows(
        &self,
        context: &RequestContext,
        policies: &PolicySet,
        reasoning: &mut Vec<ReasoningStep>,
    ) -> bool {
        let (has_allow, steps) = NamedPolicy::check_allows(
            &policies.identity_policies,
            context,
            PolicyType::IdentityBased,
        );
        reasoning.extend(steps);
        has_allow
    }

    /// Check if resource-based policies allow the request, and how the
    /// strongest matching Allow statement names the caller.
    fn check_resource_allows(
        &self,
        context: &RequestContext,
        policies: &PolicySet,
        reasoning: &mut Vec<ReasoningStep>,
    ) -> Option<PrincipalGrant> {
        let mut grant = None;
        for named_policy in &policies.resource_policies {
            for statement in &named_policy.policy.statement {
                if statement.effect != Effect::Allow {
                    continue;
                }

                // An Allow statement that cannot be evaluated grants nothing.
                let (step, _) =
                    named_policy.evaluate_statement(statement, context, PolicyType::ResourceBased);
                if step.matched {
                    grant = grant.max(Some(statement.principal_grant(context)));
                }
                reasoning.push(step);
            }
        }

        grant
    }
}

impl OrganizationHierarchy {
    /// True if no policies are attached at any level.
    pub fn is_empty(&self) -> bool {
        self.policies().next().is_none()
    }

    /// Every policy in the hierarchy, from the root down to the account.
    pub fn policies(&self) -> impl Iterator<Item = &NamedPolicy> {
        self.root_policies
            .iter()
            .chain(self.ou_policies.iter().flat_map(|ou| &ou.policies))
            .chain(&self.account_policies)
    }
}

impl PolicySet {
    /// Every policy document in the set, including SCP and RCP hierarchies.
    pub fn all_policies(&self) -> Vec<&Policy> {
        self.identity_policies
            .iter()
            .chain(&self.resource_policies)
            .chain(&self.permission_boundaries)
            .chain(&self.session_policies)
            .chain(&self.vpc_endpoint_policies)
            .chain(self.scp_hierarchy.iter().flat_map(|h| h.policies()))
            .chain(self.rcp_hierarchy.iter().flat_map(|h| h.policies()))
            .map(|named| &named.policy)
            .collect()
    }
}

impl NamedPolicy {
    /// Create a new named policy.
    pub fn new(name: impl Into<String>, policy: Policy) -> Self {
        Self {
            name: name.into(),
            policy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::Decision;

    fn parse_policy(name: &str, json: &str) -> NamedPolicy {
        let policy: Policy = serde_json::from_str(json).unwrap();
        NamedPolicy::new(name, policy)
    }

    fn make_context(action: &str, resource: &str) -> RequestContext {
        RequestContext::builder()
            .action(action)
            .resource(resource)
            // Add default principal to avoid being treated as anonymous
            .principal_arn("arn:aws:iam::123456789012:user/testuser")
            .principal_account("123456789012")
            .build()
            .unwrap()
    }

    fn full_access_policy() -> NamedPolicy {
        parse_policy(
            "FullAccess",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                }]
            }"#,
        )
    }

    fn allow_s3_policy() -> NamedPolicy {
        parse_policy(
            "AllowS3",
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

    fn deny_s3_delete_policy() -> NamedPolicy {
        parse_policy(
            "DenyS3Delete",
            r#"{
                "Statement": [{
                    "Sid": "DenyS3Delete",
                    "Effect": "Deny",
                    "Action": "s3:DeleteObject",
                    "Resource": "*"
                }]
            }"#,
        )
    }

    #[test]
    fn test_engine_creation() {
        let engine = EvaluationEngine::new();
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let policies = PolicySet::default();

        let result = engine.evaluate(&ctx, &policies);
        // With no policies, should be implicit deny
        assert_eq!(result.decision, Decision::ImplicitDeny);
    }

    #[test]
    fn test_identity_policy_allows() {
        let engine = EvaluationEngine::new();
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let policies = PolicySet {
            identity_policies: vec![allow_s3_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_identity_policy_no_match() {
        let engine = EvaluationEngine::new();
        let ctx = make_context(
            "ec2:RunInstances",
            "arn:aws:ec2:us-east-1:123456789012:instance/*",
        );
        let policies = PolicySet {
            identity_policies: vec![allow_s3_policy()], // Only allows S3
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::ImplicitDeny);
    }

    #[test]
    fn test_explicit_deny_overrides_allow() {
        let engine = EvaluationEngine::new();
        let ctx = make_context("s3:DeleteObject", "arn:aws:s3:::bucket/key");
        let policies = PolicySet {
            identity_policies: vec![full_access_policy(), deny_s3_delete_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::ExplicitDeny);
    }

    #[test]
    fn test_resource_policy_allows_same_account() {
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .principal_account("123456789012")
            .resource_account("123456789012") // Same account
            .build()
            .unwrap();

        let bucket_policy = parse_policy(
            "BucketPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        let policies = PolicySet {
            resource_policies: vec![bucket_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Same-account: resource policy alone can allow
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_cross_account_requires_both() {
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::111111111111:user/alice")
            .principal_account("111111111111")
            .resource_account("222222222222") // Different account
            .cross_account(true)
            .build()
            .unwrap();

        let bucket_policy = parse_policy(
            "BucketPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        // Only resource policy, no identity policy
        let policies = PolicySet {
            resource_policies: vec![bucket_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Cross-account: both must allow, but identity doesn't allow
        assert_eq!(result.decision, Decision::ImplicitDeny);
    }

    #[test]
    fn test_cross_account_both_allow() {
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::111111111111:user/alice")
            .principal_account("111111111111")
            .resource_account("222222222222")
            .cross_account(true)
            .build()
            .unwrap();

        let bucket_policy = parse_policy(
            "BucketPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        let policies = PolicySet {
            identity_policies: vec![allow_s3_policy()],
            resource_policies: vec![bucket_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Cross-account: both allow
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_scp_blocks() {
        let engine = EvaluationEngine::new();
        let ctx = make_context(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Users",
        );

        let scp = parse_policy(
            "AllowS3Only",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            scp_hierarchy: Some(OrganizationHierarchy {
                root_policies: vec![scp],
                ou_policies: vec![],
                account_policies: vec![],
            }),
            identity_policies: vec![full_access_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // SCP doesn't allow dynamodb, even though identity allows all
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::Scp));
    }

    #[test]
    fn test_permission_boundary_blocks() {
        let engine = EvaluationEngine::new();
        let ctx = make_context("iam:CreateUser", "arn:aws:iam::123456789012:user/newuser");

        let boundary = parse_policy(
            "S3OnlyBoundary",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            identity_policies: vec![full_access_policy()],
            permission_boundaries: vec![boundary],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Permission boundary doesn't allow IAM
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(
            result.deciding_policy_type,
            Some(PolicyType::PermissionBoundary)
        );
    }

    #[test]
    fn test_session_policy_blocks() {
        let engine = EvaluationEngine::new();
        let ctx = make_context(
            "ec2:RunInstances",
            "arn:aws:ec2:us-east-1:123456789012:instance/*",
        );

        let session = parse_policy(
            "S3OnlySession",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            identity_policies: vec![full_access_policy()],
            session_policies: vec![session],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Session policy doesn't allow EC2
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::SessionPolicy));
    }

    #[test]
    fn test_vpc_endpoint_policy_blocks() {
        let engine = EvaluationEngine::new();
        let ctx = make_context(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Users",
        );

        let vpc_policy = parse_policy(
            "S3OnlyEndpoint",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            identity_policies: vec![full_access_policy()],
            vpc_endpoint_policies: vec![vpc_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // VPC endpoint policy doesn't allow DynamoDB
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::VpcEndpoint));
    }

    #[test]
    fn test_all_policies_allow() {
        let engine = EvaluationEngine::new();
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");

        let full_access = full_access_policy();

        let policies = PolicySet {
            scp_hierarchy: Some(OrganizationHierarchy {
                root_policies: vec![full_access.clone()],
                ou_policies: vec![],
                account_policies: vec![],
            }),
            identity_policies: vec![full_access.clone()],
            permission_boundaries: vec![full_access.clone()],
            session_policies: vec![full_access],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_named_policy() {
        let json = r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*"
            }]
        }"#;
        let policy: Policy = serde_json::from_str(json).unwrap();
        let named = NamedPolicy::new("test-policy.json", policy);
        assert_eq!(named.name, "test-policy.json");
    }

    #[test]
    fn test_output_format() {
        let engine = EvaluationEngine::new();
        let ctx = make_context("s3:DeleteObject", "arn:aws:s3:::bucket/key");
        let policies = PolicySet {
            identity_policies: vec![full_access_policy(), deny_s3_delete_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        let output = result.to_string();

        assert!(output.contains("EXPLICIT_DENY"));
        assert!(output.contains("DenyS3Delete"));
    }

    #[test]
    fn test_cross_account_assume_role_trust_policy_only() {
        // sts:AssumeRoleWithSAML uses the trust-policy-only path: a trust policy
        // alone is sufficient for federated role assumption.
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("sts:AssumeRoleWithSAML")
            .resource("arn:aws:iam::222222222222:role/SamlRole")
            .principal_account("111111111111")
            .resource_account("222222222222")
            .cross_account(true)
            .build()
            .unwrap();

        let trust_policy = parse_policy(
            "TrustPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRoleWithSAML",
                    "Resource": "*"
                }]
            }"#,
        );

        // Only resource policy (trust policy), no identity policy
        let policies = PolicySet {
            resource_policies: vec![trust_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_cross_account_assume_role_requires_both_policies() {
        // Plain sts:AssumeRole is a standard cross-account action: the calling
        // principal must have an identity policy that allows it, in addition to
        // the role's trust policy. A trust policy alone is not enough.
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::222222222222:role/CrossAccountRole")
            .principal_arn("arn:aws:iam::111111111111:user/alice")
            .principal_account("111111111111")
            .resource_account("222222222222")
            .cross_account(true)
            .build()
            .unwrap();

        let trust_policy = parse_policy(
            "TrustPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": "arn:aws:iam::111111111111:root"
                    },
                    "Action": "sts:AssumeRole",
                    "Resource": "*"
                }]
            }"#,
        );

        // Only trust policy, no identity policy
        let policies = PolicySet {
            resource_policies: vec![trust_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::IdentityBased));
    }

    #[test]
    fn test_cross_account_assume_role_with_web_identity() {
        // sts:AssumeRoleWithWebIdentity should also work with only trust policy
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("sts:AssumeRoleWithWebIdentity")
            .resource("arn:aws:iam::222222222222:role/WebIdentityRole")
            .principal_account("111111111111")
            .resource_account("222222222222")
            .cross_account(true)
            .build()
            .unwrap();

        let trust_policy = parse_policy(
            "TrustPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            resource_policies: vec![trust_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_cross_account_s3_still_requires_both() {
        // s3:GetObject cross-account should still require both policies
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::111111111111:user/alice")
            .principal_account("111111111111")
            .resource_account("222222222222")
            .cross_account(true)
            .build()
            .unwrap();

        let bucket_policy = parse_policy(
            "BucketPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        // Only bucket policy, no identity policy - should fail for S3
        let policies = PolicySet {
            resource_policies: vec![bucket_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // S3 cross-account requires both policies
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::IdentityBased));
    }

    #[test]
    fn test_management_account_bypasses_scps() {
        // Management account principals bypass SCPs
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("dynamodb:GetItem")
            .resource("arn:aws:dynamodb:us-east-1:123456789012:table/Users")
            .principal_arn("arn:aws:iam::123456789012:user/admin")
            .principal_account("123456789012")
            .management_account(true)
            .build()
            .unwrap();

        let scp = parse_policy(
            "AllowS3Only",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            scp_hierarchy: Some(OrganizationHierarchy {
                root_policies: vec![scp],
                ou_policies: vec![],
                account_policies: vec![],
            }),
            identity_policies: vec![full_access_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Management account bypasses SCPs, so this should be allowed
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_non_management_account_blocked_by_scp() {
        // Non-management account principals are affected by SCPs
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("dynamodb:GetItem")
            .resource("arn:aws:dynamodb:us-east-1:123456789012:table/Users")
            .principal_arn("arn:aws:iam::123456789012:user/developer")
            .principal_account("123456789012")
            .management_account(false)
            .build()
            .unwrap();

        let scp = parse_policy(
            "AllowS3Only",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let policies = PolicySet {
            scp_hierarchy: Some(OrganizationHierarchy {
                root_policies: vec![scp],
                ou_policies: vec![],
                account_policies: vec![],
            }),
            identity_policies: vec![full_access_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // SCP doesn't allow dynamodb, so this should be denied
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::Scp));
    }

    #[test]
    fn test_anonymous_request_allowed_by_resource_policy() {
        // Anonymous requests (no principal) can be allowed by resource-based policy
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::public-bucket/file.txt")
            // No principal_arn or principal_account set
            .build()
            .unwrap();

        let bucket_policy = parse_policy(
            "PublicBucketPolicy",
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::public-bucket/*"
                }]
            }"#,
        );

        let policies = PolicySet {
            resource_policies: vec![bucket_policy],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Anonymous request should be allowed by resource policy with Principal: "*"
        assert_eq!(result.decision, Decision::Allow);
    }

    #[test]
    fn test_anonymous_request_denied_without_resource_policy() {
        // Anonymous requests without matching resource policy should be denied
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::private-bucket/file.txt")
            // No principal_arn or principal_account set
            .build()
            .unwrap();

        // No policies at all
        let policies = PolicySet::default();

        let result = engine.evaluate(&ctx, &policies);
        // Anonymous request should be denied (resource policy type for anonymous)
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::ResourceBased));
    }

    #[test]
    fn test_anonymous_request_identity_policy_ignored() {
        // Anonymous requests should not use identity policies
        let engine = EvaluationEngine::new();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/file.txt")
            // No principal_arn or principal_account set
            .build()
            .unwrap();

        // Only identity policy, no resource policy
        let policies = PolicySet {
            identity_policies: vec![full_access_policy()],
            ..Default::default()
        };

        let result = engine.evaluate(&ctx, &policies);
        // Identity policy should not grant access to anonymous requests
        assert_eq!(result.decision, Decision::ImplicitDeny);
        assert_eq!(result.deciding_policy_type, Some(PolicyType::ResourceBased));
    }
}
