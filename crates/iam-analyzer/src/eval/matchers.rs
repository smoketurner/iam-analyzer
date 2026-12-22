//! Statement matching logic.
//!
//! Determines if a request matches a policy statement based on:
//! - Action matching (with wildcards)
//! - Resource matching (ARN patterns)
//! - Principal matching
//! - Condition evaluation

use super::condition_eval::{ConditionEvaluator, PolicyValue};
use super::context::RequestContext;
use super::decision::PolicyType;
use super::principal::PrincipalArn;
use crate::arn::pattern::Glob;
use crate::error::Result;
use crate::policy::action::ActionPattern;
use crate::policy::{
    ActionBlock, Condition, ConditionBlock, ConditionOperator, Effect, Policy, Principal,
    PrincipalBlock, ResourceBlock, Statement,
};

use serde::Serialize;

/// Detail about a single condition evaluation.
#[derive(Debug, Clone, Serialize)]
pub struct ConditionMatchDetail {
    /// The condition operator (e.g., "StringEquals", "IpAddress").
    pub operator: String,
    /// The condition key being evaluated (e.g., "aws:SourceIp").
    pub key: String,
    /// The values expected by the policy.
    pub expected_values: Vec<String>,
    /// The actual values from the request context (None if key was missing).
    pub actual_values: Option<Vec<String>>,
    /// Whether this condition matched.
    pub matched: bool,
    /// Whether the condition key was missing from the request context.
    pub key_missing: bool,
}

impl ConditionMatchDetail {
    /// Create a new condition match detail.
    pub fn new(
        operator: impl Into<String>,
        key: impl Into<String>,
        expected_values: Vec<String>,
        actual_values: Option<Vec<String>>,
        matched: bool,
    ) -> Self {
        let key_missing = actual_values.is_none();
        Self {
            operator: operator.into(),
            key: key.into(),
            expected_values,
            actual_values,
            matched,
            key_missing,
        }
    }
}

impl std::fmt::Display for ConditionMatchDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}({}", self.operator, self.key)?;
        if self.key_missing {
            write!(f, " [KEY MISSING]")?;
        } else if let Some(actual) = &self.actual_values {
            write!(f, " actual={:?}", actual)?;
        }
        write!(f, " expected={:?})", self.expected_values)?;
        write!(f, " -> {}", if self.matched { "MATCH" } else { "NO MATCH" })
    }
}

/// Detailed breakdown of what matched or didn't match in a statement.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MatchBreakdown {
    /// Whether the action element matched (None if not evaluated).
    pub action_matched: Option<bool>,
    /// Details about action matching.
    pub action_details: Option<String>,
    /// Whether the resource element matched (None if not evaluated).
    pub resource_matched: Option<bool>,
    /// Details about resource matching.
    pub resource_details: Option<String>,
    /// Whether the principal element matched (None if not present/evaluated).
    pub principal_matched: Option<bool>,
    /// Details about principal matching.
    pub principal_details: Option<String>,
    /// Details about each condition evaluation.
    pub conditions: Vec<ConditionMatchDetail>,
    /// Whether all conditions matched (None if no conditions present).
    pub conditions_matched: Option<bool>,
}

impl MatchBreakdown {
    /// Create a new empty breakdown.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set action match result.
    pub fn with_action(mut self, matched: bool, details: impl Into<String>) -> Self {
        self.action_matched = Some(matched);
        self.action_details = Some(details.into());
        self
    }

    /// Set resource match result.
    pub fn with_resource(mut self, matched: bool, details: impl Into<String>) -> Self {
        self.resource_matched = Some(matched);
        self.resource_details = Some(details.into());
        self
    }

    /// Set principal match result.
    pub fn with_principal(mut self, matched: bool, details: impl Into<String>) -> Self {
        self.principal_matched = Some(matched);
        self.principal_details = Some(details.into());
        self
    }

    /// Add a condition evaluation result.
    pub fn add_condition(&mut self, detail: ConditionMatchDetail) {
        self.conditions.push(detail);
    }

    /// Set the overall conditions match result.
    pub fn with_conditions_result(mut self, matched: bool) -> Self {
        self.conditions_matched = Some(matched);
        self
    }

    /// Check if any condition key was missing.
    pub fn has_missing_keys(&self) -> bool {
        self.conditions.iter().any(|c| c.key_missing)
    }

    /// Get the list of missing condition keys.
    pub fn missing_keys(&self) -> Vec<&str> {
        self.conditions
            .iter()
            .filter(|c| c.key_missing)
            .map(|c| c.key.as_str())
            .collect()
    }
}

impl std::fmt::Display for MatchBreakdown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(matched) = self.action_matched {
            write!(f, "Action: {} ", if matched { "✓" } else { "✗" })?;
            if let Some(details) = &self.action_details {
                write!(f, "({})", details)?;
            }
            writeln!(f)?;
        }
        if let Some(matched) = self.resource_matched {
            write!(f, "Resource: {} ", if matched { "✓" } else { "✗" })?;
            if let Some(details) = &self.resource_details {
                write!(f, "({})", details)?;
            }
            writeln!(f)?;
        }
        if let Some(matched) = self.principal_matched {
            write!(f, "Principal: {} ", if matched { "✓" } else { "✗" })?;
            if let Some(details) = &self.principal_details {
                write!(f, "({})", details)?;
            }
            writeln!(f)?;
        }
        if !self.conditions.is_empty() {
            writeln!(f, "Conditions:")?;
            for cond in &self.conditions {
                writeln!(f, "  {}", cond)?;
            }
        }
        Ok(())
    }
}

/// Result of matching a statement against a request.
#[derive(Debug, Clone)]
pub struct MatchResult {
    /// Whether the statement matches the request.
    pub matches: bool,
    /// Details about why it matched or didn't match.
    pub details: String,
    /// Detailed breakdown of what matched or didn't.
    pub breakdown: MatchBreakdown,
}

impl MatchResult {
    fn matched(details: impl Into<String>, breakdown: MatchBreakdown) -> Self {
        Self {
            matches: true,
            details: details.into(),
            breakdown,
        }
    }

    fn not_matched(details: impl Into<String>, breakdown: MatchBreakdown) -> Self {
        Self {
            matches: false,
            details: details.into(),
            breakdown,
        }
    }
}

impl Policy {
    /// The policy language version that introduced policy variables.
    const VARIABLES_VERSION: &'static str = "2012-10-17";

    /// True if the policy's language version supports policy variables.
    ///
    /// AWS: variables were introduced in version `2012-10-17`. Without a `Version`
    /// element set to that version, "variables like `${aws:username}` are treated
    /// as literal strings in the policy."
    pub fn supports_variables(&self) -> bool {
        self.version.as_deref() == Some(Self::VARIABLES_VERSION)
    }

    /// Check if `statement` of this policy matches the request.
    ///
    /// Policy variables in the statement are substituted only if the policy's
    /// `Version` is `2012-10-17`, as IAM does. `usage` says what the policy is
    /// attached as and to whom it applies; a [`PolicyType`] alone means a
    /// principal without a permissions boundary.
    pub fn statement_matches(
        &self,
        statement: &Statement,
        context: &RequestContext,
        usage: impl Into<PolicyUsage>,
    ) -> Result<MatchResult> {
        let usage = usage.into();
        statement.matches_with(
            context,
            MatchOptions {
                complete_arns: matches!(
                    usage.policy_type,
                    PolicyType::IdentityBased | PolicyType::PermissionBoundary
                ),
                variables: self.supports_variables(),
                principal_has_boundary: usage.principal_has_boundary,
            },
        )
    }
}

/// How a policy is used in an evaluation, as far as it changes which requests
/// its statements match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyUsage {
    /// What the policy is attached as. Incomplete ARNs are completed only in
    /// identity-based policies and permissions boundaries.
    pub policy_type: PolicyType,
    /// The calling IAM user or role has a permissions boundary. A `Deny`
    /// statement then ignores its `NotPrincipal` element.
    pub principal_has_boundary: bool,
}

impl From<PolicyType> for PolicyUsage {
    fn from(policy_type: PolicyType) -> Self {
        Self {
            policy_type,
            principal_has_boundary: false,
        }
    }
}

/// How to read the text of a statement, which depends on its policy.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MatchOptions {
    /// Complete incomplete ARNs in `Resource` and `NotResource`; see
    /// [`Glob::complete_arn`].
    complete_arns: bool,
    /// Substitute policy variables.
    variables: bool,
    /// See [`PolicyUsage::principal_has_boundary`].
    principal_has_boundary: bool,
}

/// How a resource-based policy statement's `Principal` grants to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrincipalGrant {
    /// Matched only through the account principal (account ID or `:root`),
    /// which delegates to the account's identity-based policies.
    Account,
    /// Matched some other way (role ARN, service, ...).
    Other,
    /// Names the caller's own IAM user ARN or role-session ARN, or everyone (`*`).
    Direct,
}

impl Statement {
    /// Check if this statement matches the request.
    ///
    /// Policy variables are always substituted. Use
    /// [`Policy::statement_matches`] to honor the policy's `Version` as IAM does.
    /// Resource ARNs are compared field by field.
    pub fn matches(&self, context: &RequestContext) -> Result<MatchResult> {
        self.matches_with(
            context,
            MatchOptions {
                complete_arns: false,
                variables: true,
                principal_has_boundary: false,
            },
        )
    }

    /// Check if this statement matches the request.
    fn matches_with(&self, context: &RequestContext, options: MatchOptions) -> Result<MatchResult> {
        let mut breakdown = MatchBreakdown::new();

        // 1. Check action match
        let (action_match, action_detail) = match (&self.action, &self.not_action) {
            (Some(action), None) => {
                let patterns = action.to_vec().join(", ");
                let matched = action.matches(&context.action)?;
                (
                    matched,
                    format!("Action '{}' vs pattern [{}]", context.action, patterns),
                )
            }
            (None, Some(not_action)) => {
                let patterns = not_action.to_vec().join(", ");
                let matched = !not_action.matches(&context.action)?;
                (
                    matched,
                    format!("Action '{}' vs NotAction [{}]", context.action, patterns),
                )
            }
            _ => {
                let bd = breakdown.with_action(false, "No Action or NotAction in statement");
                return Ok(MatchResult::not_matched(
                    "Statement has no Action or NotAction",
                    bd,
                ));
            }
        };
        breakdown = breakdown.with_action(action_match, &action_detail);

        if !action_match {
            return Ok(MatchResult::not_matched(
                format!("Action '{}' does not match", context.action),
                breakdown,
            ));
        }

        // 2. Check resource match
        let (resource_match, resource_detail) = match (&self.resource, &self.not_resource) {
            (Some(resource), None) => {
                let patterns = resource.to_vec().join(", ");
                let matched = resource.matches(context, options)?;
                (
                    matched,
                    format!("Resource '{}' vs pattern [{}]", context.resource, patterns),
                )
            }
            (None, Some(not_resource)) => {
                let patterns = not_resource.to_vec().join(", ");
                let matched = !not_resource.matches(context, options)?;
                (
                    matched,
                    format!(
                        "Resource '{}' vs NotResource [{}]",
                        context.resource, patterns
                    ),
                )
            }
            // A role trust policy statement has a Principal and no Resource: the
            // role it is attached to is the resource.
            (None, None) if self.is_trust_statement_without_resource() => (
                true,
                "No Resource element (trust policy): applies to the attached role".to_string(),
            ),
            _ => {
                let bd = breakdown.with_resource(false, "No Resource or NotResource in statement");
                return Ok(MatchResult::not_matched(
                    "Statement has no Resource or NotResource",
                    bd,
                ));
            }
        };
        breakdown = breakdown.with_resource(resource_match, &resource_detail);

        if !resource_match {
            return Ok(MatchResult::not_matched(
                format!("Resource '{}' does not match", context.resource),
                breakdown,
            ));
        }

        // 3. Check principal match (if present - only for resource-based policies)
        if let Some(principal) = &self.principal {
            let principal_match = principal.matches(context, true)?;
            let principal_detail = format!(
                "Principal {:?} vs {:?}",
                context.principal_arn.as_deref().unwrap_or("(none)"),
                principal
            );
            breakdown = breakdown.with_principal(principal_match, principal_detail);
            if !principal_match {
                return Ok(MatchResult::not_matched(
                    "Principal does not match",
                    breakdown,
                ));
            }
        }
        if let Some(not_principal) = &self.not_principal {
            // AWS: "The NotPrincipal element with a Deny effect will always deny
            // any IAM principal that has a permissions boundary policy attached,
            // regardless of the values specified in the NotPrincipal element."
            // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html
            // The statement's other elements must still match.
            let ignored = self.effect == Effect::Deny && options.principal_has_boundary;
            let principal_match = !ignored && not_principal.exempts(context)?;
            let principal_detail = format!(
                "Principal {:?} vs NotPrincipal {:?}{}",
                context.principal_arn.as_deref().unwrap_or("(none)"),
                not_principal,
                if ignored {
                    " (ignored: the principal has a permissions boundary)"
                } else {
                    ""
                }
            );
            // For NotPrincipal, if it matches, we should NOT match the statement
            breakdown = breakdown.with_principal(!principal_match, principal_detail);
            if principal_match {
                return Ok(MatchResult::not_matched(
                    "NotPrincipal excludes this principal",
                    breakdown,
                ));
            }
        }

        // 4. Check condition match (if present)
        if let Some(conditions) = &self.condition {
            let (condition_match, condition_details) =
                Self::conditions_match(conditions, context, options.variables)?;
            for detail in condition_details {
                breakdown.add_condition(detail);
            }
            breakdown = breakdown.with_conditions_result(condition_match);

            if !condition_match {
                let missing_keys = breakdown.missing_keys();
                let detail_msg = if !missing_keys.is_empty() {
                    format!(
                        "Condition not satisfied (missing keys: {})",
                        missing_keys.join(", ")
                    )
                } else {
                    "Condition not satisfied".to_string()
                };
                return Ok(MatchResult::not_matched(detail_msg, breakdown));
            }
        }

        Ok(MatchResult::matched(
            "All statement elements match",
            breakdown,
        ))
    }

    /// Classify how this statement, whose principal already matched, grants to
    /// the caller.
    pub fn principal_grant(&self, context: &RequestContext) -> PrincipalGrant {
        let Some(block) = &self.principal else {
            return PrincipalGrant::Other;
        };
        // AWS documents that a boundary or session policy does not limit a grant to
        // the caller's own ARN, or to `*` with an aws:PrincipalArn condition. Real
        // requests show the same for `*` alone (the `*-queue-names-everyone` cases in
        // `crates/iam-analyzer-conformance/live`).
        if block.names_everyone() {
            return PrincipalGrant::Direct;
        }
        if let (PrincipalBlock::Map(map), Some(caller)) = (block, &context.principal_arn) {
            let names_caller = map.iter().any(|(t, p)| {
                t.eq_ignore_ascii_case("AWS") && p.to_vec().iter().any(|v| *v == caller)
            });
            if PrincipalArn::new(caller).is_user_or_session() && names_caller {
                return PrincipalGrant::Direct;
            }
        }
        if block.matches(context, false).unwrap_or(false) {
            PrincipalGrant::Other
        } else {
            PrincipalGrant::Account
        }
    }

    /// Check if all conditions in the condition block are satisfied, returning
    /// detailed results.
    ///
    /// With `variables`, policy variables are substituted in the values of string
    /// and ARN operators. A value with a variable that has no value is null.
    fn conditions_match(
        conditions: &ConditionBlock,
        context: &RequestContext,
        variables: bool,
    ) -> Result<(bool, Vec<ConditionMatchDetail>)> {
        let mut details = Vec::new();
        let mut all_matched = true;

        // All condition operators must match (AND logic)
        for (operator, condition_map) in conditions {
            let parsed = ConditionOperator::parse(operator);
            let substitute = variables && parsed.supports_variables();
            for (key, values) in condition_map {
                // Get context values for this key
                let context_values = context.get_condition_value(key);

                let policy_values = values.to_strings();

                // Resolve variables in policy values, for the operators that allow them
                let resolved: Vec<PolicyValue> = policy_values
                    .iter()
                    .map(|v| {
                        if substitute {
                            PolicyValue::resolve(v, context).unwrap_or_else(|| PolicyValue::null(v))
                        } else {
                            PolicyValue::new(v.as_str())
                        }
                    })
                    .collect();

                // AWS: "Multivalued context keys require a condition set operator."
                // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
                // It does not say what happens without one. AWS's recorded decisions
                // (`list-without-set-operator*` in `crates/iam-analyzer-conformance`)
                // are that the condition is false, for a negated operator too.
                let matched = if parsed.compares_single_value() && context.is_multivalued(key) {
                    false
                } else {
                    ConditionEvaluator::evaluate_values(
                        operator,
                        context_values.as_ref(),
                        &resolved,
                    )?
                };
                let resolved_values: Vec<String> =
                    resolved.iter().map(|v| v.text().to_string()).collect();

                // Record the detail
                details.push(ConditionMatchDetail::new(
                    operator.to_string(),
                    key.clone(),
                    resolved_values,
                    context_values.clone(),
                    matched,
                ));

                if !matched {
                    all_matched = false;
                }
            }
        }

        Ok((all_matched, details))
    }
}

impl ActionBlock {
    /// Check if this action block matches the request action.
    ///
    /// For the `"*"` wildcard shortcut, the request action must still be a valid
    /// `service:action` string. This mirrors `ActionPattern::matches`, which parses
    /// the request action and returns `false` for malformed strings.
    pub(crate) fn matches(&self, request_action: &str) -> Result<bool> {
        let patterns = self.to_vec();

        for pattern_str in patterns {
            // Handle "*" wildcard — but only for well-formed `service:action` strings.
            // Delegating to ActionPattern::parse ensures consistent validation: the
            // parse call fails for anything without exactly one colon and non-empty
            // parts on both sides, so malformed actions are rejected here just as
            // they are in the non-wildcard path below.
            if pattern_str == "*" {
                return Ok(ActionPattern::parse(request_action).is_ok());
            }

            // Parse and match
            if let Ok(pattern) = ActionPattern::parse(pattern_str)
                && pattern.matches(request_action)
            {
                return Ok(true);
            }
        }

        Ok(false)
    }
}

/// How a resource pattern is compared with the request's resource ARN.
///
/// AWS: "If the `*` wildcard is the last character of a resource ARN segment, it can
/// expand to match beyond the colon boundaries."
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html>
///
/// It does not say when it does. What follows is not AWS documentation but AWS's
/// recorded decisions, the `colon-*` and `scp-*` cases in
/// `crates/iam-analyzer-conformance`. They are what this gives:
///
/// 1. Evaluate the request with [`ResourceMatching::Fields`]. If that allows or
///    explicitly denies it, that is the decision.
/// 2. Otherwise evaluate it again with [`ResourceMatching::WholeText`]. If that
///    allows it, it is allowed.
///
/// So `arn:aws:logs:*:log-group:app` allows access to that log group in an `Allow`
/// statement. In a `Deny` statement it takes away only what an equally loose pattern
/// allows, and not what `*` does.
///
/// Real requests confirm this for complete ARNs (the `function-*` cases in its
/// `live` directory).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ResourceMatching {
    /// Field by field; see [`Glob::matches_arn_fields`].
    #[default]
    Fields,
    /// The ARN is plain text, so any `*` or `?` can match colons.
    WholeText,
}

impl ResourceBlock {
    /// Check if this resource block matches the request resource.
    ///
    /// With `options.variables`, policy variables in each pattern are substituted. A
    /// pattern with a variable that has no value matches no resource (AWS: "the
    /// resource that includes a policy variable with no value will not match any
    /// resource").
    pub(crate) fn matches(&self, context: &RequestContext, options: MatchOptions) -> Result<bool> {
        let patterns = self.to_vec();

        for pattern_str in patterns {
            // Resolve any policy variables in the pattern. A `*` or `?` in their
            // values is literal, not a wildcard.
            let value = if options.variables {
                match PolicyValue::resolve(pattern_str, context) {
                    Some(value) => value,
                    None => continue,
                }
            } else {
                PolicyValue::new(pattern_str)
            };
            let mut pattern = value.glob().clone();
            if options.complete_arns {
                pattern.complete_arn();
            }
            let matched = match context.resource_matching {
                ResourceMatching::WholeText => pattern.matches(&context.resource),
                ResourceMatching::Fields => pattern.matches_arn_fields(&context.resource),
            };
            if matched {
                return Ok(true);
            }
        }

        Ok(false)
    }
}

impl PrincipalBlock {
    /// Check if this principal block matches the request principal.
    ///
    /// With `allow_account` false, an account principal (account ID or
    /// `:root` ARN) does not count as a match.
    pub(crate) fn matches(&self, context: &RequestContext, allow_account: bool) -> Result<bool> {
        match self {
            PrincipalBlock::Wildcard(s) if s == "*" => Ok(true),
            PrincipalBlock::Wildcard(_) => Ok(false),
            PrincipalBlock::Map(map) => {
                // Check each principal type
                for (principal_type, principals) in map {
                    if principals.matches(principal_type, context, allow_account)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }
}

impl PrincipalBlock {
    /// True for `"*"` and `{"AWS": "*"}`, which mean the same.
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html>
    fn names_everyone(&self) -> bool {
        match self {
            Self::Wildcard(text) => text == "*",
            Self::Map(map) => map.iter().any(|(kind, principals)| {
                kind.eq_ignore_ascii_case("AWS") && principals.to_vec().contains(&"*")
            }),
        }
    }

    /// True if this block, as a `NotPrincipal`, exempts the caller.
    ///
    /// AWS: "When you use NotPrincipal, you must also specify the account ARN of the
    /// not-denied principal. Otherwise, the policy might deny access to the entire
    /// account containing the principal."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html>
    /// "If an assumed-role user ... is being evaluated, AWS might validate the account
    /// first, then the role, and then the assumed-role user." Real requests show that
    /// each of them must be named (the `*not-principal-*` cases in
    /// `crates/iam-analyzer-conformance/live`).
    fn exempts(&self, context: &RequestContext) -> Result<bool> {
        let map = match self {
            Self::Wildcard(_) => return self.matches(context, false),
            Self::Map(map) => map,
        };
        if self.names_everyone() {
            return Ok(true);
        }
        let Some(account) = &context.principal_account else {
            return self.matches(context, false);
        };
        let names: Vec<&str> = map.values().flat_map(Principal::to_vec).collect();
        if !names
            .iter()
            .any(|name| PrincipalArn::new(name).names_account(account))
        {
            return Ok(false);
        }
        if context.is_root_user() {
            return Ok(true);
        }
        let caller = PrincipalArn::new(context.principal_arn.as_deref().unwrap_or_default());
        if caller.session_role_arn().is_none() {
            return self.matches(context, false);
        }
        let names_role = names.iter().any(|name| match &context.session_role_arn {
            Some(role_arn) => name == role_arn,
            None => caller.is_session_of_role(name),
        });
        Ok(names_role && names.contains(&caller.as_str()))
    }
}

impl Principal {
    /// Check if these principals, listed under `principal_type` (`AWS`,
    /// `Service`, ...), match the request principal.
    fn matches(
        &self,
        principal_type: &str,
        context: &RequestContext,
        allow_account: bool,
    ) -> Result<bool> {
        let principal_values = self.to_vec();

        for value in principal_values {
            if value == "*" {
                return Ok(true);
            }

            match principal_type.to_uppercase().as_str() {
                "AWS" => {
                    // Can be account ID, ARN, or "*"
                    if let Some(principal_arn) = &context.principal_arn {
                        // Check if it matches the full ARN
                        if Glob::new(value).matches(principal_arn) {
                            return Ok(true);
                        }
                        // A role ARN in Principal covers that role's sessions. AWS:
                        // "When you specify a role principal in a resource-based
                        // policy, the effective permissions for the principal are
                        // limited by any policy types that limit permissions for the
                        // role" (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html).
                        // When the session's role is stated, it is that role
                        // and no other of the same name under another path.
                        let covers_session = match &context.session_role_arn {
                            Some(role_arn) => Glob::new(value).matches(role_arn),
                            None => PrincipalArn::new(principal_arn).is_session_of_role(value),
                        };
                        if covers_session {
                            return Ok(true);
                        }
                    }

                    // Check if principal account matches
                    if let Some(account) = &context.principal_account
                        && allow_account
                    {
                        // Direct account ID match
                        if value == *account {
                            return Ok(true);
                        }

                        // If policy specifies arn:aws:iam::ACCOUNT:root, it matches ANY principal from that account
                        // Parse the root ARN pattern: arn:aws:iam::ACCOUNT:root or arn:aws-*:iam::ACCOUNT:root
                        if let Some(root_account) = PrincipalArn::new(value).root_account()
                            && root_account == *account
                        {
                            return Ok(true);
                        }
                    }
                }
                "SERVICE" => {
                    // Service principals like "s3.amazonaws.com"
                    if let Some(ctx_service) =
                        context.get_condition_value("aws:principalservicename")
                    {
                        for svc in &ctx_service {
                            if Glob::new(value).matches(svc) {
                                return Ok(true);
                            }
                        }
                    }
                }
                "FEDERATED" => {
                    // Federated identity providers
                    if let Some(ctx_fed) = context.get_condition_value("aws:federatedprovider") {
                        for fed in &ctx_fed {
                            if Glob::new(value).matches(fed) {
                                return Ok(true);
                            }
                        }
                    }
                }
                "CANONICALUSER" => {
                    // S3 canonical user ID
                    if let Some(ctx_canonical) = context.get_context_key("aws:canonicaluser") {
                        for canonical in ctx_canonical {
                            if value == canonical {
                                return Ok(true);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(false)
    }
}

impl Condition {
    /// The condition values as strings, for comparison.
    ///
    /// With `#[serde(untagged)]`, an array may be parsed as `Single(Array(...))`,
    /// which is expanded here.
    pub fn to_strings(&self) -> Vec<String> {
        match self {
            Condition::Single(serde_json::Value::Array(values)) | Condition::Multiple(values) => {
                values.iter().map(Self::value_to_string).collect()
            }
            Condition::Single(value) => vec![Self::value_to_string(value)],
        }
    }

    /// Convert a JSON value to a string for comparison.
    fn value_to_string(value: &serde_json::Value) -> String {
        match value {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Null => String::new(),
            other => other.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VARIABLES_ONLY: MatchOptions = MatchOptions {
        complete_arns: false,
        variables: true,
        principal_has_boundary: false,
    };
    use crate::policy::Policy;

    fn parse_policy(json: &str) -> Policy {
        serde_json::from_str(json).unwrap()
    }

    fn make_context(action: &str, resource: &str) -> RequestContext {
        RequestContext::builder()
            .action(action)
            .resource(resource)
            .build()
            .unwrap()
    }

    // ===================
    // Action matching tests
    // ===================

    #[test]
    fn test_action_exact_match() {
        let action_block = ActionBlock::Single("s3:GetObject".to_string());
        assert!(action_block.matches("s3:GetObject").unwrap());
        assert!(!action_block.matches("s3:PutObject").unwrap());
    }

    #[test]
    fn test_action_wildcard_all() {
        let action_block = ActionBlock::Single("*".to_string());
        assert!(action_block.matches("s3:GetObject").unwrap());
        assert!(action_block.matches("ec2:RunInstances").unwrap());
    }

    #[test]
    fn test_action_wildcard_with_invalid_format() {
        let action_block = ActionBlock::Single("*".to_string());

        // Valid actions should match
        assert!(action_block.matches("s3:GetObject").unwrap());
        assert!(action_block.matches("custom:MyAction").unwrap());
        assert!(action_block.matches("s3:GetObjct").unwrap()); // typo but valid format

        // Invalid format should NOT match
        assert!(!action_block.matches("invalid").unwrap());
    }

    #[test]
    fn test_action_wildcard_service() {
        let action_block = ActionBlock::Single("s3:*".to_string());
        assert!(action_block.matches("s3:GetObject").unwrap());
        assert!(action_block.matches("s3:PutObject").unwrap());
        assert!(!action_block.matches("ec2:RunInstances").unwrap());
    }

    #[test]
    fn test_action_wildcard_prefix() {
        let action_block = ActionBlock::Single("s3:Get*".to_string());
        assert!(action_block.matches("s3:GetObject").unwrap());
        assert!(action_block.matches("s3:GetBucketLocation").unwrap());
        assert!(!action_block.matches("s3:PutObject").unwrap());
    }

    #[test]
    fn test_action_multiple() {
        let action_block =
            ActionBlock::Multiple(vec!["s3:GetObject".to_string(), "s3:PutObject".to_string()]);
        assert!(action_block.matches("s3:GetObject").unwrap());
        assert!(action_block.matches("s3:PutObject").unwrap());
        assert!(!action_block.matches("s3:DeleteObject").unwrap());
    }

    // ===================
    // Resource matching tests
    // ===================

    #[test]
    fn test_resource_exact_match() {
        let resource_block = ResourceBlock::Single("arn:aws:s3:::my-bucket".to_string());
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::my-bucket");
        assert!(resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::other-bucket");
        assert!(!resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());
    }

    #[test]
    fn test_resource_wildcard_all() {
        let resource_block = ResourceBlock::Single("*".to_string());
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::my-bucket/file.txt");
        assert!(resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());
    }

    #[test]
    fn test_resource_wildcard_suffix() {
        let resource_block = ResourceBlock::Single("arn:aws:s3:::my-bucket/*".to_string());
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::my-bucket/file.txt");
        assert!(resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::my-bucket/path/to/file.txt");
        assert!(resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::other-bucket/file.txt");
        assert!(!resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());
    }

    #[test]
    fn test_resource_with_variable() {
        let resource_block =
            ResourceBlock::Single("arn:aws:s3:::bucket-${aws:PrincipalAccount}/*".to_string());
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket-123456789012/file.txt")
            .principal_account("123456789012")
            .build()
            .unwrap();
        assert!(resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket-999999999999/file.txt")
            .principal_account("123456789012")
            .build()
            .unwrap();
        assert!(!resource_block.matches(&ctx, VARIABLES_ONLY).unwrap());
    }

    // ===================
    // Statement matching tests
    // ===================

    #[test]
    fn test_statement_matches_simple() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::my-bucket/*"
            }]
        }"#,
        );

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::my-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    #[test]
    fn test_statement_action_mismatch() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        let ctx = make_context("s3:PutObject", "arn:aws:s3:::my-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
        assert!(result.details.contains("Action"));
    }

    #[test]
    fn test_statement_resource_mismatch() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::my-bucket/*"
            }]
        }"#,
        );

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::other-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
        assert!(result.details.contains("Resource"));
    }

    #[test]
    fn test_statement_not_action() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Deny",
                "NotAction": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        // NotAction: anything except s3:GetObject
        let ctx = make_context("s3:PutObject", "arn:aws:s3:::my-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::my-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    #[test]
    fn test_statement_not_resource() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Deny",
                "Action": "*",
                "NotResource": "arn:aws:s3:::protected-bucket/*"
            }]
        }"#,
        );

        // NotResource: anything except protected-bucket
        let ctx = make_context("s3:GetObject", "arn:aws:s3:::other-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::protected-bucket/file.txt");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    #[test]
    fn test_statement_with_condition() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalAccount": "123456789012"
                    }
                }
            }]
        }"#,
        );

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_account("123456789012")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_account("999999999999")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    #[test]
    fn test_statement_with_ip_condition() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "*",
                "Condition": {
                    "IpAddress": {
                        "aws:SourceIp": "192.168.1.0/24"
                    }
                }
            }]
        }"#,
        );

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("aws:SourceIp", "192.168.1.100")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("aws:SourceIp", "10.0.0.1")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    #[test]
    fn test_statement_with_principal_wildcard() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        let ctx = make_context("s3:GetObject", "arn:aws:s3:::bucket/key");
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    #[test]
    fn test_statement_with_principal_account() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "123456789012"
                },
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_account("123456789012")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_account("999999999999")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    #[test]
    fn test_statement_with_principal_arn() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::123456789012:user/johndoe"
                },
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/johndoe")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    // ===================
    // AWS Behavior Accuracy Tests - Root ARN Principal Matching
    // ===================

    /// Root ARN matches any user from the same account
    /// AWS behavior: arn:aws:iam::ACCOUNT:root matches ANY principal from that account
    #[test]
    fn test_root_arn_matches_user_from_same_account() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::123456789012:root"
                },
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        // User from the same account should match
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .principal_account("123456789012")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Root ARN matches any role from the same account
    #[test]
    fn test_root_arn_matches_role_from_same_account() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::123456789012:root"
                },
                "Action": "sts:AssumeRole",
                "Resource": "*"
            }]
        }"#,
        );

        // Role from the same account should match
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::123456789012:role/MyRole")
            .principal_arn("arn:aws:iam::123456789012:role/AdminRole")
            .principal_account("123456789012")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Root ARN does NOT match principals from different account
    #[test]
    fn test_root_arn_no_match_different_account() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::123456789012:root"
                },
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        // User from a DIFFERENT account should NOT match
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::999999999999:user/alice")
            .principal_account("999999999999")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    /// Root ARN in GovCloud partition
    #[test]
    fn test_root_arn_govcloud_partition() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws-us-gov:iam::123456789012:root"
                },
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        // GovCloud principal should match GovCloud root ARN
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws-us-gov:s3:::bucket/key")
            .principal_arn("arn:aws-us-gov:iam::123456789012:user/alice")
            .principal_account("123456789012")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Root ARN in China partition
    #[test]
    fn test_root_arn_china_partition() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws-cn:iam::123456789012:root"
                },
                "Action": "s3:GetObject",
                "Resource": "*"
            }]
        }"#,
        );

        // China principal should match China root ARN
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws-cn:s3:::bucket/key")
            .principal_arn("arn:aws-cn:iam::123456789012:user/alice")
            .principal_account("123456789012")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Service principal exact match
    /// Note: Uses context_key to set the service name where get_context_key looks it up
    #[test]
    fn test_service_principal_exact_match() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "Service": "lambda.amazonaws.com"
                },
                "Action": "sts:AssumeRole",
                "Resource": "*"
            }]
        }"#,
        );

        // Lambda service should match
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::123456789012:role/LambdaRole")
            .context_key("aws:principalservicename", "lambda.amazonaws.com")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Service principal array - match any
    #[test]
    fn test_service_principal_array() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "Service": ["lambda.amazonaws.com", "ec2.amazonaws.com"]
                },
                "Action": "sts:AssumeRole",
                "Resource": "*"
            }]
        }"#,
        );

        // EC2 service should match (second in list)
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::123456789012:role/EC2Role")
            .context_key("aws:principalservicename", "ec2.amazonaws.com")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Service principal match using context-bag builder method.
    /// Regression for issue #13: `principal_service_name()` writes only to the
    /// principal context bag, so matchers must read via `get_condition_value`.
    #[test]
    fn test_service_principal_via_builder_method() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "Service": "lambda.amazonaws.com"
                },
                "Action": "sts:AssumeRole",
                "Resource": "*"
            }]
        }"#,
        );

        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::123456789012:role/LambdaRole")
            .principal_service_name("lambda.amazonaws.com")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Federated principal match using context-bag builder method.
    /// Regression for issue #13: `federated_provider()` writes only to the
    /// session context bag, so matchers must read via `get_condition_value`.
    #[test]
    fn test_federated_principal_via_builder_method() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "Federated": "cognito-identity.amazonaws.com"
                },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Resource": "*"
            }]
        }"#,
        );

        let ctx = RequestContext::builder()
            .action("sts:AssumeRoleWithWebIdentity")
            .resource("arn:aws:iam::123456789012:role/CognitoRole")
            .federated_provider("cognito-identity.amazonaws.com")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);
    }

    /// Multiple AWS principals in array
    #[test]
    fn test_multiple_aws_principals() {
        let policy = parse_policy(
            r#"{
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": [
                        "arn:aws:iam::111111111111:root",
                        "arn:aws:iam::222222222222:root"
                    ]
                },
                "Action": "sts:AssumeRole",
                "Resource": "*"
            }]
        }"#,
        );

        // User from first account should match
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::333333333333:role/CrossAccountRole")
            .principal_arn("arn:aws:iam::111111111111:user/alice")
            .principal_account("111111111111")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        // User from second account should match
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::333333333333:role/CrossAccountRole")
            .principal_arn("arn:aws:iam::222222222222:user/bob")
            .principal_account("222222222222")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(result.matches);

        // User from third account should NOT match
        let ctx = RequestContext::builder()
            .action("sts:AssumeRole")
            .resource("arn:aws:iam::333333333333:role/CrossAccountRole")
            .principal_arn("arn:aws:iam::333333333333:user/charlie")
            .principal_account("333333333333")
            .build()
            .unwrap();
        let result = policy.statement[0].matches(&ctx).unwrap();
        assert!(!result.matches);
    }

    #[test]
    fn test_policy_supports_variables() {
        let policy = |version: &str| -> Policy {
            serde_json::from_str(&format!(
                r#"{{{version}"Statement": [{{"Effect": "Allow", "Action": "*", "Resource": "*"}}]}}"#
            ))
            .unwrap()
        };
        assert!(policy(r#""Version": "2012-10-17","#).supports_variables());
        assert!(!policy(r#""Version": "2008-10-17","#).supports_variables());
        assert!(!policy("").supports_variables());
    }

    #[test]
    fn test_not_resource_with_valueless_variable() {
        // A NotResource pattern with a valueless variable excludes nothing
        let policy: Policy = serde_json::from_str(
            r#"{
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "NotResource": "arn:aws:s3:::bucket-${aws:PrincipalTag/team}"
                }]
            }"#,
        )
        .unwrap();
        let ctx = RequestContext::builder()
            .action("s3:ListBucket")
            .resource("arn:aws:s3:::bucket-${aws:PrincipalTag/team}")
            .build()
            .unwrap();
        let result = policy
            .statement_matches(&policy.statement[0], &ctx, PolicyType::IdentityBased)
            .unwrap();
        assert!(result.matches);
    }

    #[test]
    fn test_escapes_literal_without_version() {
        // Without Version 2012-10-17, ${*} is literal text whose '*' is a wildcard
        let policy: Policy = serde_json::from_str(
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/${*}"
                }]
            }"#,
        )
        .unwrap();
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/${anything}")
            .build()
            .unwrap();
        let result = policy
            .statement_matches(&policy.statement[0], &ctx, PolicyType::IdentityBased)
            .unwrap();
        assert!(result.matches);
    }
}
