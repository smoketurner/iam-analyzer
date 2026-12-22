//! Policy validation.
//!
//! Validates IAM policy documents for common issues and provides helpful error messages.
//! Includes service-aware validation using AWS Service Authorization Reference data.

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;

use super::ast::{
    BaseOperator, ConditionOperator, Policy, PrincipalBlock, PrincipalKind, Statement,
};
use crate::arn::Partition;
use crate::error::{Error, Result};
use crate::eval::{Operand, Timestamp};
use crate::service::{ActionName, ServiceLoader};

/// A validation warning or error.
#[derive(Debug, Clone)]
pub struct ValidationIssue {
    /// The severity of the issue.
    pub(crate) severity: Severity,
    /// The statement ID or index where the issue was found.
    pub(crate) location: String,
    /// Description of the issue.
    pub message: String,
}

/// Severity levels for validation issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Severity {
    /// An error that will prevent the policy from working correctly.
    Error,
    /// A warning about potential issues or deprecated features.
    Warning,
}

impl std::fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let prefix = match self.severity {
            Severity::Error => "ERROR",
            Severity::Warning => "WARNING",
        };
        write!(f, "[{}] {}: {}", prefix, self.location, self.message)
    }
}

impl ValidationIssue {
    /// True if any of `issues` is an error (not just a warning).
    pub fn has_errors(issues: &[ValidationIssue]) -> bool {
        issues.iter().any(|i| i.severity == Severity::Error)
    }
}

impl Policy {
    /// Validate this policy document and return any issues found.
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();

        // Check policy version
        if let Some(version) = &self.version {
            if version != "2012-10-17" && version != "2008-10-17" {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    location: "Policy.Version".to_string(),
                    message: format!(
                        "Unrecognized policy version '{}'. Expected '2012-10-17' or '2008-10-17'.",
                        version
                    ),
                });
            }
            if version == "2008-10-17" {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    location: "Policy.Version".to_string(),
                    message:
                        "Policy version '2008-10-17' is deprecated. Consider upgrading to '2012-10-17'."
                            .to_string(),
                });
            }
        }

        // IAM refuses this too: "Policy input list item 1 has invalid content".
        if self.statement.is_empty() {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                location: "Policy.Statement".to_string(),
                message: "Policy has no statements.".to_string(),
            });
        }

        // Validate each statement
        let mut sids = HashSet::new();
        for (i, statement) in self.statement.iter().enumerate() {
            let location = statement.location(i);
            statement.validate(&location, &mut issues);
            let mut content = StatementContent {
                statement,
                variables: self.supports_variables(),
                location: &location,
                issues: &mut issues,
            };
            content.check();
            if let Some(sid) = &statement.sid
                && !sids.insert(sid)
            {
                content.warn(format!("Sid '{sid}' is used more than once."));
            }
        }

        issues
    }

    /// Validate this policy document for use as a session policy.
    ///
    /// Adds one rule to [`Policy::validate`]. AWS: "session policies passed to
    /// AWS STS AssumeRole, AssumeRoleWithWebIdentity, and AssumeRoleWithSAML
    /// requests, do not support incomplete ARNs. Using an incomplete ARN in a
    /// session policy will result in a MalformedPolicyDocumentException error."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html>
    ///
    /// AWS does not say what `GetFederationToken` does; it is ASSUMED to be the
    /// same.
    pub fn validate_session_policy(&self) -> Vec<ValidationIssue> {
        let mut issues = self.validate();
        for (i, statement) in self.statement.iter().enumerate() {
            let resources = [&statement.resource, &statement.not_resource];
            for arn in resources.into_iter().flatten().flat_map(|r| r.to_vec()) {
                if arn.starts_with("arn:") && arn.split(':').count() < 6 {
                    issues.push(ValidationIssue {
                        severity: Severity::Error,
                        location: statement.location(i),
                        message: format!(
                            "Incomplete ARN '{arn}': session policies need all six fields \
                             (arn:partition:service:region:account:resource)."
                        ),
                    });
                }
            }
        }
        issues
    }
}

impl Statement {
    /// What to call this statement in an issue: its `Sid`, or its position.
    fn location(&self, index: usize) -> String {
        self.sid
            .clone()
            .unwrap_or_else(|| format!("Statement[{index}]"))
    }

    /// Validate this statement, adding any issues found to `issues`.
    fn validate(&self, location: &str, issues: &mut Vec<ValidationIssue>) {
        // Check for Action or NotAction
        if self.action.is_none() && self.not_action.is_none() {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                location: location.to_string(),
                message: "Statement must have either 'Action' or 'NotAction'.".to_string(),
            });
        }

        // Check for Resource or NotResource; role trust policy statements may omit it.
        if self.resource.is_none()
            && self.not_resource.is_none()
            && !self.is_trust_statement_without_resource()
        {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                location: location.to_string(),
                message: "Statement must have either 'Resource' or 'NotResource'.".to_string(),
            });
        }

        // Check for both Action and NotAction (not allowed)
        if self.action.is_some() && self.not_action.is_some() {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                location: location.to_string(),
                message: "Statement cannot have both 'Action' and 'NotAction'.".to_string(),
            });
        }

        // Check for both Resource and NotResource (not allowed)
        if self.resource.is_some() && self.not_resource.is_some() {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                location: location.to_string(),
                message: "Statement cannot have both 'Resource' and 'NotResource'.".to_string(),
            });
        }

        // Check for both Principal and NotPrincipal (not allowed)
        if self.principal.is_some() && self.not_principal.is_some() {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                location: location.to_string(),
                message: "Statement cannot have both 'Principal' and 'NotPrincipal'.".to_string(),
            });
        }

        // Warn about NotAction usage (often misunderstood)
        if self.not_action.is_some() {
            issues.push(ValidationIssue {
                severity: Severity::Warning,
                location: location.to_string(),
                message: "NotAction is used. Ensure this is intentional - it matches ALL actions EXCEPT those listed.".to_string(),
            });
        }

        // Warn about NotResource usage
        if self.not_resource.is_some() {
            issues.push(ValidationIssue {
                severity: Severity::Warning,
                location: location.to_string(),
                message: "NotResource is used. Ensure this is intentional - it matches ALL resources EXCEPT those listed.".to_string(),
            });
        }

        // Warn about NotPrincipal usage
        if self.not_principal.is_some() {
            issues.push(ValidationIssue {
                severity: Severity::Warning,
                location: location.to_string(),
                message: "NotPrincipal is used. This is rarely needed and can be confusing. Consider using Principal with Conditions instead.".to_string(),
            });
        }
    }
}

/// Checks the values in a statement.
///
/// The rules are those that IAM Access Analyzer reports as an error; see
/// `crates/iam-analyzer-conformance/validation`. The ones IAM itself refuses
/// (the simulator answers "has invalid content", or a real request to save the policy
/// fails with MalformedPolicyDocument) are errors here, and the others,
/// which IAM evaluates, are warnings.
struct StatementContent<'a> {
    statement: &'a Statement,
    /// Whether the policy's version supports policy variables.
    variables: bool,
    location: &'a str,
    issues: &'a mut Vec<ValidationIssue>,
}

impl StatementContent<'_> {
    /// Global keys that hold a list. "Multivalued context keys require a condition
    /// set operator."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html>
    const MULTIVALUED_KEYS: &[&str] = &[
        "aws:CalledVia",
        "aws:PrincipalOrgPaths",
        "aws:PrincipalServiceNamesList",
        "aws:ResourceOrgPaths",
        "aws:SourceOrgPaths",
        "aws:TagKeys",
        "aws:VpceOrgPaths",
    ];

    fn issue(&mut self, severity: Severity, message: String) {
        self.issues.push(ValidationIssue {
            severity,
            location: self.location.to_string(),
            message,
        });
    }

    fn error(&mut self, message: String) {
        self.issue(Severity::Error, message);
    }

    fn warn(&mut self, message: String) {
        self.issue(Severity::Warning, message);
    }

    fn check(&mut self) {
        let statement = self.statement;
        if let Some(sid) = &statement.sid
            && !sid.chars().all(|c| c.is_ascii_alphanumeric())
        {
            self.warn(format!(
                "Sid '{sid}' has characters other than A-Z, a-z and 0-9, which IAM does not support."
            ));
        }
        for actions in [&statement.action, &statement.not_action]
            .into_iter()
            .flatten()
        {
            for action in actions.to_vec() {
                self.check_action(action);
            }
        }
        for resources in [&statement.resource, &statement.not_resource]
            .into_iter()
            .flatten()
        {
            for resource in resources.to_vec() {
                self.check_resource(resource);
            }
        }
        for principals in [&statement.principal, &statement.not_principal]
            .into_iter()
            .flatten()
        {
            self.check_principals(principals);
        }
        for (operator, keys) in statement.condition.iter().flatten() {
            self.check_operator(operator);
            for (key, values) in keys {
                self.check_condition(operator, key, &values.to_strings());
            }
        }
    }

    fn check_action(&mut self, action: &str) {
        if action == "*" {
            return;
        }
        match action.split(':').collect::<Vec<_>>().as_slice() {
            [service, name] if !service.is_empty() && !name.is_empty() => {
                if service.contains(['*', '?']) {
                    self.warn(format!(
                        "Action '{action}' has a wildcard in the service, which IAM Access \
                         Analyzer reports as an error."
                    ));
                }
            }
            _ => self.warn(format!(
                "Action '{action}' matches nothing. It must be '*' or 'service:action'."
            )),
        }
    }

    fn check_resource(&mut self, resource: &str) {
        if self.variables {
            self.check_variables(resource);
        }
        if resource == "*" {
            return;
        }
        let fields: Vec<&str> = resource.splitn(6, ':').collect();
        let is_pattern = |text: &str| text.contains(['*', '?', '$']);
        let [arn, partition, _, _, account, _] = fields.as_slice() else {
            self.warn(if is_pattern(resource) {
                format!(
                    "Resource '{resource}' has fewer than the six fields of an ARN \
                     (arn:partition:service:region:account:resource)."
                )
            } else {
                format!(
                    "Incomplete ARN '{resource}'. AWS adds ':*' for each missing field in an \
                     identity-based policy or permissions boundary, and elsewhere it matches \
                     no resource."
                )
            });
            return;
        };
        if !is_pattern(arn) && *arn != "arn" {
            self.warn(format!("Resource '{resource}' does not start with 'arn:'."));
        }
        if !is_pattern(partition) && Partition::parse(partition).is_none() {
            self.warn(format!(
                "Resource '{resource}' has the unknown partition '{partition}'."
            ));
        }
        // `aws` owns the AWS managed policies: arn:aws:iam::aws:policy/...
        let is_account = account.is_empty()
            || *account == "aws"
            || (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()));
        if !is_pattern(account) && !is_account {
            self.warn(format!(
                "Resource '{resource}' has '{account}' where an ARN has a 12-digit account ID. \
                 If a wildcard is meant to cover several fields, note that such a Deny does \
                 not limit an Allow for '*'."
            ));
        }
    }

    /// Check the `${...}` in a value.
    fn check_variables(&mut self, value: &str) {
        let mut rest = value;
        while let Some((_, after)) = rest.split_once("${") {
            let Some((name, after)) = after.split_once('}') else {
                self.error(format!("'{value}' has a policy variable with no '}}'."));
                return;
            };
            let name = name.split(',').next().unwrap_or(name).trim();
            if name.is_empty() {
                self.error(format!("'{value}' has a policy variable with no name."));
            } else if ConditionKey(name).is_unknown_global() {
                self.warn(format!("'{value}' uses the unknown global key '{name}'."));
            }
            rest = after;
        }
    }

    fn check_principals(&mut self, principals: &PrincipalBlock) {
        let map = match principals {
            PrincipalBlock::Wildcard(text) => {
                if text != "*" {
                    self.warn(format!(
                        "Principal '{text}' matches nobody. It must be '*' or an object such as \
                         {{\"AWS\": \"...\"}}."
                    ));
                }
                return;
            }
            PrincipalBlock::Map(map) => map,
        };
        for (name, values) in map {
            // Only the exact spelling is one AWS documents.
            let kind = PrincipalKind::parse(name).filter(|kind| kind.as_str() == name);
            if kind.is_none() {
                self.warn(format!("Unknown principal type '{name}'."));
            }
            for value in values.to_vec() {
                if kind == Some(PrincipalKind::Aws) && value != "*" && value.contains('*') {
                    self.warn(format!(
                        "Principal '{value}' has a wildcard in an ARN, which IAM Access Analyzer \
                         reports as an error. Use a condition on aws:PrincipalArn."
                    ));
                }
            }
        }
    }

    fn check_operator(&mut self, operator: &str) {
        let parsed = ConditionOperator::parse(operator);
        match parsed.kind {
            None => self.error(format!("Unknown condition operator '{operator}'.")),
            Some(BaseOperator::Null) if parsed.if_exists => {
                self.error("Null cannot be combined with IfExists.".to_string());
            }
            Some(_) => {}
        }
    }

    fn check_condition(&mut self, operator: &str, key: &str, values: &[String]) {
        let parsed = ConditionOperator::parse(operator);
        if !key.contains(':') {
            self.warn(format!(
                "Condition key '{key}' has no service prefix, such as 'aws:'."
            ));
        } else if ConditionKey(key).is_unknown_global() {
            self.warn(format!("Unknown global condition key '{key}'."));
        }
        if parsed.compares_single_value()
            && Self::MULTIVALUED_KEYS
                .iter()
                .any(|multivalued| multivalued.eq_ignore_ascii_case(key))
        {
            self.warn(format!(
                "Condition key '{key}' has a list of values, so '{operator}' never matches. Add \
                 ForAllValues: or ForAnyValue:."
            ));
        }
        let Some(kind) = parsed.kind else {
            return;
        };
        for value in values {
            // The variables may stand for anything.
            if parsed.supports_variables() && value.contains("${") {
                continue;
            }
            match kind {
                BaseOperator::IpAddress | BaseOperator::NotIpAddress
                    if value.parse::<IpNet>().is_err() && value.parse::<IpAddr>().is_err() =>
                {
                    self.error(format!("'{value}' is not an IP address or CIDR range."));
                }
                BaseOperator::NumericEquals
                | BaseOperator::NumericNotEquals
                | BaseOperator::NumericLessThan
                | BaseOperator::NumericLessThanEquals
                | BaseOperator::NumericGreaterThan
                | BaseOperator::NumericGreaterThanEquals
                    if value.parse::<f64>().is_err() =>
                {
                    self.error(format!("'{value}' is not a number."));
                }
                BaseOperator::DateEquals
                | BaseOperator::DateNotEquals
                | BaseOperator::DateLessThan
                | BaseOperator::DateLessThanEquals
                | BaseOperator::DateGreaterThan
                | BaseOperator::DateGreaterThanEquals
                    if Timestamp::parse(value).is_err() =>
                {
                    self.error(format!("'{value}' is not a date."));
                }
                BaseOperator::ArnEquals
                | BaseOperator::ArnLike
                | BaseOperator::ArnNotEquals
                | BaseOperator::ArnNotLike
                    if value != "*" && value.split(':').count() < 6 =>
                {
                    self.warn(format!(
                        "'{value}', compared with {operator}, is not an ARN of six fields."
                    ));
                }
                _ => {}
            }
        }
    }
}

// =============================================================================
// Service-aware validation
// =============================================================================

/// The name of a condition key, compared without regard to case.
#[derive(Debug, Clone, Copy)]
struct ConditionKey<'a>(&'a str);

impl ConditionKey<'_> {
    /// Global condition keys that are valid for all actions. One that ends in `/` is
    /// followed by a name.
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html>
    const GLOBAL: &[&str] = &[
        // Principal keys
        "aws:PrincipalArn",
        "aws:PrincipalAccount",
        "aws:PrincipalOrgID",
        "aws:PrincipalOrgPaths",
        "aws:PrincipalTag/",
        "aws:PrincipalType",
        "aws:PrincipalIsAWSService",
        "aws:PrincipalServiceName",
        "aws:PrincipalServiceNamesList",
        "aws:userid",
        "aws:username",
        // Resource keys
        "aws:ResourceAccount",
        "aws:ResourceOrgID",
        "aws:ResourceOrgPaths",
        "aws:ResourceTag/",
        // Network keys
        "aws:SourceIp",
        "aws:SourceVpc",
        "aws:SourceVpcArn",
        "aws:SourceVpce",
        "aws:VpcSourceIp",
        "aws:VpceAccount",
        "aws:VpceOrgID",
        "aws:VpceOrgPaths",
        // Session keys
        "aws:MultiFactorAuthPresent",
        "aws:MultiFactorAuthAge",
        "aws:TokenIssueTime",
        "aws:SourceIdentity",
        "aws:FederatedProvider",
        "aws:AssumedRoot",
        "aws:ChatbotSourceArn",
        "aws:Ec2InstanceSourceVpc",
        "aws:Ec2InstanceSourcePrivateIPv4",
        // Request keys
        "aws:RequestTag/",
        "aws:TagKeys",
        "aws:CalledVia",
        "aws:CalledViaFirst",
        "aws:CalledViaLast",
        "aws:ViaAWSService",
        "aws:SourceArn",
        "aws:SourceAccount",
        "aws:SourceOrgID",
        "aws:SourceOrgPaths",
        "aws:RequestedRegion",
        "aws:SecureTransport",
        "aws:CurrentTime",
        "aws:EpochTime",
        "aws:referer",
        "aws:UserAgent",
        "aws:IsMcpServiceAction",
        // Known to AWS, but a request context has no builder for them
        "aws:BackgroundJobResource",
        "aws:CalledViaAWSMCP",
        "aws:CodaDelegationArn",
        "aws:CodaOperator",
        "aws:CodaOperatorDepartment",
        "aws:CodaOperatorEntity",
        "aws:CodaOperatorTeam",
        "aws:CrossPartitionSourceRegion",
        "aws:IdentityCenterInstanceArn",
        "aws:IdentityStoreArn",
        "aws:OriginIdentity/",
        "aws:SignInSessionArn",
        "aws:TransactionContext/",
        "aws:ViaAWSMCPService",
        "aws:ViaCustomerDomain",
        "aws:WorkloadAttestation/",
    ];

    /// True for a global condition key that AWS documents.
    fn is_global(self) -> bool {
        Self::GLOBAL.iter().any(|global| {
            if global.ends_with('/') {
                self.starts_with(global)
            } else {
                self.0.eq_ignore_ascii_case(global)
            }
        })
    }

    /// True for a key that starts with `aws:` and is not one of the global keys.
    fn is_unknown_global(self) -> bool {
        self.starts_with("aws:") && !self.is_global()
    }

    fn starts_with(self, prefix: &str) -> bool {
        self.0
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    }
}

/// Result of validating an action against service definitions.
#[derive(Debug)]
pub(crate) struct ActionValidationResult {
    /// Whether the action is valid.
    pub(crate) valid: bool,
    /// Error message if invalid.
    pub(crate) error: Option<String>,
    /// Suggestion for similar action name.
    pub(crate) suggestion: Option<String>,
}

/// Result of validating a condition key against service definitions.
#[derive(Debug)]
pub(crate) struct ConditionKeyValidationResult {
    /// Whether the condition key is valid.
    pub(crate) valid: bool,
    /// Error message if invalid.
    pub(crate) error: Option<String>,
}

impl ActionValidationResult {
    fn valid() -> Self {
        Self {
            valid: true,
            error: None,
            suggestion: None,
        }
    }

    fn invalid(error: String, suggestion: Option<String>) -> Self {
        Self {
            valid: false,
            error: Some(error),
            suggestion,
        }
    }

    /// The error message, with the suggested action name if there is one.
    fn into_message(self) -> String {
        let mut msg = self.error.unwrap_or_default();
        if let Some(suggestion) = self.suggestion {
            msg.push_str(&format!(" - did you mean '{}'?", suggestion));
        }
        msg
    }
}

impl ConditionKeyValidationResult {
    fn valid() -> Self {
        Self {
            valid: true,
            error: None,
        }
    }
}

/// Validates policies against AWS Service Authorization Reference data.
pub struct ServiceValidator<'a> {
    loader: &'a ServiceLoader,
}

impl<'a> ServiceValidator<'a> {
    /// Create a validator that reads service definitions through `loader`.
    pub fn new(loader: &'a ServiceLoader) -> Self {
        Self { loader }
    }

    /// Validate an action (e.g., "s3:GetObject") against service definitions.
    ///
    /// Returns `Err` if the service cannot be loaded (network error, etc.).
    pub(crate) fn validate_action(&self, action: &str) -> Result<ActionValidationResult> {
        let name = ActionName::new(action);

        // Skip wildcard actions - can't validate patterns like "s3:*"
        if name.has_wildcard() {
            return Ok(ActionValidationResult::valid());
        }

        let (Some(service_name), Some(action_name)) = (name.service(), name.name()) else {
            return Ok(ActionValidationResult::invalid(
                format!("Invalid action format: '{}'", action),
                None,
            ));
        };

        // Service not available - skip validation
        let Some(service) = self.loader.load(service_name)? else {
            return Ok(ActionValidationResult::valid());
        };

        if service.has_action(action_name) {
            return Ok(ActionValidationResult::valid());
        }

        // Action not found - try to find a similar one
        Ok(ActionValidationResult::invalid(
            format!("Unknown action '{}'", action),
            Self::find_similar_action(&service.action_names(), action_name),
        ))
    }

    /// Validate a condition key (e.g., "s3:x-amz-acl") against service
    /// definitions for a specific action (e.g., "s3:GetObject").
    pub(crate) fn validate_condition_key(
        &self,
        key: &str,
        action: &str,
    ) -> Result<ConditionKeyValidationResult> {
        let name = ActionName::new(action);

        // Global condition keys are always valid; wildcard actions can't be checked
        if ConditionKey(key).is_global() || name.has_wildcard() {
            return Ok(ConditionKeyValidationResult::valid());
        }

        let (Some(service_name), Some(action_name)) = (name.service(), name.name()) else {
            return Ok(ConditionKeyValidationResult::valid());
        };

        // Service not available - skip validation
        let Some(service) = self.loader.load(service_name)? else {
            return Ok(ConditionKeyValidationResult::valid());
        };

        // Action not found - skip condition key validation
        let Some(action_def) = service.get_action(action_name) else {
            return Ok(ConditionKeyValidationResult::valid());
        };

        // Valid for this action, or a service-level condition key
        if action_def.has_condition_key(key) || service.has_condition_key(key) {
            return Ok(ConditionKeyValidationResult::valid());
        }

        Ok(ConditionKeyValidationResult {
            valid: false,
            error: Some(format!(
                "Condition key '{}' is not valid for action '{}'",
                key, action
            )),
        })
    }

    /// Validate all policies against service definitions.
    ///
    /// `request_action` is the action being requested (for condition key
    /// validation). Returns `Err(ValidationFailed)` if any validation fails.
    pub fn validate_policies(&self, policies: &[&Policy], request_action: &str) -> Result<()> {
        let mut errors: Vec<String> = Vec::new();

        // Validate the request action
        let action_result = self.validate_action(request_action)?;
        if !action_result.valid {
            errors.push(action_result.into_message());
        }

        // Validate actions in policies
        for policy in policies {
            for statement in &policy.statement {
                // Validate actions
                if let Some(actions) = &statement.action {
                    for action in actions.to_vec() {
                        let result = self.validate_action(action)?;
                        if !result.valid {
                            errors.push(result.into_message());
                        }
                    }
                }

                // Validate condition keys against the statement's own actions, mirroring
                // the per-statement action validation above. A key is valid if it is
                // valid for at least one action in this statement.
                if let Some(conditions) = &statement.condition {
                    let statement_actions: Vec<&str> =
                        statement.action.as_ref().map_or_default(|a| a.to_vec());

                    for key_values in conditions.values() {
                        for key in key_values.keys() {
                            // When the statement has no explicit actions (e.g. uses NotAction),
                            // fall back to validating against the request action so we don't
                            // silently skip validation entirely.
                            let actions_to_check: &[&str] = if statement_actions.is_empty() {
                                std::slice::from_ref(&request_action)
                            } else {
                                &statement_actions
                            };

                            let mut valid_for_any = false;
                            let mut first_error: Option<String> = None;
                            for action in actions_to_check {
                                let result = self.validate_condition_key(key, action)?;
                                if result.valid {
                                    valid_for_any = true;
                                    break;
                                }
                                if first_error.is_none() {
                                    first_error = result.error;
                                }
                            }

                            if !valid_for_any && let Some(error) = first_error {
                                errors.push(error);
                            }
                        }
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(Error::ValidationFailed(errors))
        }
    }

    /// Find a similar action name using simple string distance.
    fn find_similar_action(candidates: &[&str], target: &str) -> Option<String> {
        let target_lower = target.to_lowercase();

        // First, try prefix match
        for candidate in candidates {
            if candidate.to_lowercase().starts_with(&target_lower) {
                return Some(candidate.to_string());
            }
        }

        // Then try substring match
        for candidate in candidates {
            if candidate.to_lowercase().contains(&target_lower) {
                return Some(candidate.to_string());
            }
        }

        // Finally, try finding one with lowest edit distance
        let mut best_match: Option<&str> = None;
        let mut best_distance = usize::MAX;

        for candidate in candidates {
            let distance = Self::levenshtein_distance(&target_lower, &candidate.to_lowercase());
            if distance < best_distance && distance <= 3 {
                best_distance = distance;
                best_match = Some(candidate);
            }
        }

        best_match.map(|s| s.to_string())
    }

    /// Simple Levenshtein distance implementation.
    fn levenshtein_distance(a: &str, b: &str) -> usize {
        let b: Vec<char> = b.chars().collect();
        // Distances from the part of `a` read so far to each prefix of `b`.
        let mut distances: Vec<usize> = (0..=b.len()).collect();

        for (row, a_char) in (1_usize..).zip(a.chars()) {
            let mut left = row;
            let mut next = vec![left];
            let above = distances.iter().skip(1);
            for ((b_char, above), diagonal) in b.iter().zip(above).zip(&distances) {
                left = above
                    .saturating_add(1)
                    .min(left.saturating_add(1))
                    .min(diagonal.saturating_add(usize::from(a_char != *b_char)));
                next.push(left);
            }
            distances = next;
        }

        distances.last().copied().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_policy(json: &str) -> Policy {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn test_valid_policy() {
        let policy = parse_policy(
            r#"{
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert!(issues.is_empty());
    }

    #[test]
    fn test_deprecated_version() {
        let policy = parse_policy(
            r#"{
                "Version": "2008-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Warning);
        assert!(issues[0].message.contains("deprecated"));
    }

    #[test]
    fn test_missing_action() {
        let policy = parse_policy(
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Resource": "arn:aws:s3:::bucket/*"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert!(ValidationIssue::has_errors(&issues));
        assert!(issues.iter().any(|i| i.message.contains("Action")));
    }

    #[test]
    fn test_missing_resource() {
        let policy = parse_policy(
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert!(ValidationIssue::has_errors(&issues));
        assert!(issues.iter().any(|i| i.message.contains("Resource")));
    }

    #[test]
    fn test_both_action_and_notaction() {
        let policy = parse_policy(
            r#"{
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "NotAction": "s3:DeleteObject",
                    "Resource": "*"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert!(ValidationIssue::has_errors(&issues));
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("both 'Action' and 'NotAction'"))
        );
    }

    /// Whether each of these is an error follows IAM, whose simulator refuses the
    /// policy (`unevaluable-values` in `crates/iam-analyzer-conformance`); that the
    /// others are reported at all follows IAM Access Analyzer.
    #[test]
    fn test_statement_content() {
        let issues = |element: &str| {
            parse_policy(&format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny",{element}}}]}}"#
            ))
            .validate()
        };
        let resource = |r: &str| format!(r#""Action":"*","Resource":"{r}""#);
        let condition = |c: &str| format!(r#""Action":"*","Resource":"*","Condition":{{{c}}}"#);
        let errors = [
            resource("arn:aws:s3:::${aws:username"),
            resource("arn:aws:s3:::${}"),
            condition(r#""StringMatches":{"aws:userid":"a"}"#),
            condition(r#""stringequals":{"aws:userid":"a"}"#),
            condition(r#""NullIfExists":{"aws:userid":"true"}"#),
            condition(r#""IpAddress":{"aws:SourceIp":"10.0.0.0/99"}"#),
            condition(r#""DateLessThan":{"aws:CurrentTime":"tomorrow"}"#),
            condition(r#""NumericLessThan":{"s3:max-keys":"ten"}"#),
        ];
        for element in errors {
            assert!(ValidationIssue::has_errors(&issues(&element)), "{element}");
        }
        let warnings = [
            r#""Action":"GetObject","Resource":"*""#.to_string(),
            r#""Action":"s3:a:b","Resource":"*""#.to_string(),
            r#""Action":"s3:","Resource":"*""#.to_string(),
            r#""Action":"*:*","Resource":"*""#.to_string(),
            r#""Sid":"a b","Action":"*","Resource":"*""#.to_string(),
            r#""Principal":"bob","Action":"*","Resource":"*""#.to_string(),
            r#""Principal":{"Robot":"x"},"Action":"*","Resource":"*""#.to_string(),
            r#""Principal":{"AWS":"arn:aws:iam::1:user/*"},"Action":"*","Resource":"*""#
                .to_string(),
            resource("bucket"),
            resource("arn:aws:sqs"),
            resource("arn:aws:sqs:*"),
            resource("arn:awz:s3:::b"),
            resource("arn:aws:logs:*:log-group:app"),
            resource("arn:aws:s3:::${aws:nosuchkey}"),
            condition(r#""StringEquals":{"team":"a"}"#),
            condition(r#""StringEquals":{"aws:nosuchkey":"a"}"#),
            condition(r#""StringEquals":{"aws:TagKeys":"a"}"#),
            condition(r#""ArnLike":{"aws:SourceArn":"alice"}"#),
        ];
        for element in warnings {
            let issues = issues(&element);
            assert_eq!(issues.len(), 1, "{element}: {issues:?}");
            assert_eq!(issues[0].severity, Severity::Warning, "{element}");
        }
        let accepted = [
            resource("arn:aws:iam::aws:policy/ReadOnlyAccess"),
            resource("arn:aws-cn:s3:::b/${aws:PrincipalTag/team, 'x'}/${*}"),
            resource("arn:*:s3:::b"),
            resource("arn:aws:sqs:*:${aws:PrincipalAccount}:q"),
            condition(r#""ForAnyValue:StringEquals":{"aws:TagKeys":"a"}"#),
            condition(r#""Null":{"aws:TagKeys":"true"}"#),
            condition(r#""StringEquals":{"aws:OriginIdentity/Subject":"a","s3:prefix":"b"}"#),
            condition(r#""ArnLike":{"aws:SourceArn":["*","${aws:PrincipalArn}"]}"#),
            condition(
                r#""DateLessThan":{"aws:CurrentTime":["2026-01-01T00:00:00Z","1767225600"]}"#,
            ),
            condition(r#""NotIpAddress":{"aws:SourceIp":["10.0.0.1","2001:db8::/32"]}"#),
        ];
        for element in accepted {
            assert!(
                issues(&element).is_empty(),
                "{element}: {:?}",
                issues(&element)
            );
        }
    }

    #[test]
    fn test_variables_are_text_before_2012() {
        let policy = parse_policy(
            r#"{"Version":"2008-10-17","Statement":[
                {"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::${"}]}"#,
        );
        assert!(!ValidationIssue::has_errors(&policy.validate()));
    }

    #[test]
    fn test_statements_and_sids() {
        let empty = parse_policy(r#"{"Version":"2012-10-17","Statement":[]}"#);
        assert!(ValidationIssue::has_errors(&empty.validate()));
        let twice = parse_policy(
            r#"{"Version":"2012-10-17","Statement":[
                {"Sid":"a","Effect":"Allow","Action":"*","Resource":"*"},
                {"Sid":"a","Effect":"Deny","Action":"*","Resource":"*"}]}"#,
        );
        assert_eq!(twice.validate().len(), 1);
    }

    /// A misspelled `Condition` must not load as a statement without one.
    #[test]
    fn test_unknown_elements_are_refused() {
        for json in [
            r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Conditon":{}}]}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Conditon":{}}}"#,
            r#"{"Statement":[],"Conditon":{}}"#,
        ] {
            let error = serde_json::from_str::<Policy>(json)
                .unwrap_err()
                .to_string();
            assert!(error.contains("Conditon"), "{error}");
        }
    }

    #[test]
    fn test_notaction_warning() {
        let policy = parse_policy(
            r#"{
                "Statement": [{
                    "Effect": "Deny",
                    "NotAction": "s3:*",
                    "Resource": "*"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert!(!ValidationIssue::has_errors(&issues));
        assert!(issues.iter().any(|i| i.message.contains("NotAction")));
    }

    #[test]
    fn test_statement_with_sid() {
        let policy = parse_policy(
            r#"{
                "Statement": [{
                    "Sid": "MyStatement",
                    "Effect": "Allow",
                    "Resource": "*"
                }]
            }"#,
        );

        let issues = policy.validate();
        assert!(ValidationIssue::has_errors(&issues));
        assert!(issues[0].location.contains("MyStatement"));
    }

    /// A key with a part the author chooses is valid, and a wrong key is still found.
    #[test]
    fn test_condition_keys_with_a_variable_part() {
        let loader = ServiceLoader::from_directory("tests/fixtures/services");
        let validator = ServiceValidator::new(&loader);
        for (action, key, valid) in [
            ("kms:Decrypt", "kms:EncryptionContext:app", true),
            ("kms:Decrypt", "kms:EncryptionContexts:app", false),
            ("s3:GetObject", "s3:ExistingObjectTag/team", true),
            ("s3:GetObject", "s3:ExistingObjectTags/team", false),
        ] {
            let result = validator.validate_condition_key(key, action).unwrap();
            assert_eq!(result.valid, valid, "{action} {key}");
        }
    }

    /// Regression test for issue #12: condition keys must be validated against
    /// the statement's own actions, not against the request action.
    ///
    /// A multi-service policy (S3 + KMS) where each statement uses a
    /// service-specific condition key should pass validation regardless of
    /// which action is being requested. With the old code, requesting
    /// `s3:PutObject` caused the KMS condition key to be validated against S3
    /// (and vice versa), producing a false `ValidationFailed` error.
    ///
    /// This test uses an offline `ServiceLoader`, so no network requests are
    /// made. When no service definitions are cached the loader returns `None`,
    /// which causes `validate_condition_key` to skip validation for unknown
    /// services — this is the correct "give benefit of the doubt" behaviour.
    /// The test therefore confirms that the routing fix does not introduce a
    /// panic or an erroneous error on multi-service policies.
    #[test]
    fn test_multi_service_policy_condition_keys_validated_per_statement() {
        let policy = parse_policy(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "S3Statement",
                        "Effect": "Allow",
                        "Action": "s3:PutObject",
                        "Resource": "arn:aws:s3:::my-bucket/*",
                        "Condition": {
                            "StringEquals": {
                                "s3:x-amz-server-side-encryption": "aws:kms"
                            }
                        }
                    },
                    {
                        "Sid": "KmsStatement",
                        "Effect": "Allow",
                        "Action": "kms:GenerateDataKey",
                        "Resource": "arn:aws:kms:us-east-1:123456789012:key/mrk-abc123",
                        "Condition": {
                            "StringEquals": {
                                "kms:EncryptionContext:aws:s3:arn": "arn:aws:s3:::my-bucket"
                            }
                        }
                    }
                ]
            }"#,
        );

        let loader = ServiceLoader::from_directory("tests/fixtures/services");

        // Requesting the S3 action: the KMS statement's condition key must not
        // be validated against S3's service definition.
        assert!(
            ServiceValidator::new(&loader)
                .validate_policies(&[&policy], "s3:PutObject")
                .is_ok(),
            "multi-service policy should pass when requesting s3:PutObject"
        );

        // Requesting the KMS action: the S3 statement's condition key must not
        // be validated against KMS's service definition.
        assert!(
            ServiceValidator::new(&loader)
                .validate_policies(&[&policy], "kms:GenerateDataKey")
                .is_ok(),
            "multi-service policy should pass when requesting kms:GenerateDataKey"
        );
    }
}
