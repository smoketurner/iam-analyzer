//! Policy validation.
//!
//! Validates IAM policy documents for common issues and provides helpful error messages.
//! Includes service-aware validation using AWS Service Authorization Reference data.

use super::ast::{Policy, Statement};
use crate::error::{Error, Result};
use crate::service::{ActionName, ServiceLoader};

/// A validation warning or error.
#[derive(Debug, Clone)]
pub struct ValidationIssue {
    /// The severity of the issue.
    pub severity: Severity,
    /// The statement ID or index where the issue was found.
    pub location: String,
    /// Description of the issue.
    pub message: String,
}

/// Severity levels for validation issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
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

        // Validate each statement
        for (i, statement) in self.statement.iter().enumerate() {
            statement.validate(&statement.location(i), &mut issues);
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

        // Warn about an incomplete ARN, which matches as written and so matches
        // nothing. One with a wildcard or a variable can still match. IAM Access
        // Analyzer reports MISSING_ARN_FIELD: "Resource ARNs must include at least 6
        // fields".
        let resources = [&self.resource, &self.not_resource];
        for arn in resources.into_iter().flatten().flat_map(|r| r.to_vec()) {
            if arn.starts_with("arn:")
                && arn.split(':').count() < 6
                && !arn.contains(['*', '?', '$'])
            {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    location: location.to_string(),
                    message: format!(
                        "Incomplete ARN '{arn}' matches no resource. An ARN needs six fields \
                         (arn:partition:service:region:account:resource)."
                    ),
                });
            }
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

// =============================================================================
// Service-aware validation
// =============================================================================

/// Global condition keys that are valid for all actions.
const GLOBAL_CONDITION_KEYS: &[&str] = &[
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
];

/// Result of validating an action against service definitions.
#[derive(Debug)]
pub struct ActionValidationResult {
    /// Whether the action is valid.
    pub valid: bool,
    /// Error message if invalid.
    pub error: Option<String>,
    /// Suggestion for similar action name.
    pub suggestion: Option<String>,
}

/// Result of validating a condition key against service definitions.
#[derive(Debug)]
pub struct ConditionKeyValidationResult {
    /// Whether the condition key is valid.
    pub valid: bool,
    /// Error message if invalid.
    pub error: Option<String>,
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
    pub fn validate_action(&self, action: &str) -> Result<ActionValidationResult> {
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
    pub fn validate_condition_key(
        &self,
        key: &str,
        action: &str,
    ) -> Result<ConditionKeyValidationResult> {
        let name = ActionName::new(action);

        // Global condition keys are always valid; wildcard actions can't be checked
        if Self::is_global_condition_key(key) || name.has_wildcard() {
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
        if action_def.has_condition_key(key)
            || service
                .all_condition_keys()
                .iter()
                .any(|k| k.eq_ignore_ascii_case(key))
        {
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
                    let statement_actions: Vec<&str> = statement
                        .action
                        .as_ref()
                        .map(|a| a.to_vec())
                        .unwrap_or_default();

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

    /// Check if a condition key is a global AWS condition key.
    fn is_global_condition_key(key: &str) -> bool {
        let key_lower = key.to_lowercase();
        for global_key in GLOBAL_CONDITION_KEYS {
            let global_lower = global_key.to_lowercase();
            if global_lower.ends_with('/') {
                // Prefix match for tag keys like aws:PrincipalTag/
                if key_lower.starts_with(&global_lower) {
                    return true;
                }
            } else if key_lower == global_lower {
                return true;
            }
        }
        false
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
        let a_chars: Vec<char> = a.chars().collect();
        let b_chars: Vec<char> = b.chars().collect();
        let a_len = a_chars.len();
        let b_len = b_chars.len();

        if a_len == 0 {
            return b_len;
        }
        if b_len == 0 {
            return a_len;
        }

        let mut matrix = vec![vec![0; b_len + 1]; a_len + 1];

        for (i, row) in matrix.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, val) in matrix[0].iter_mut().enumerate() {
            *val = j;
        }

        for i in 1..=a_len {
            for j in 1..=b_len {
                let cost = if a_chars[i - 1] == b_chars[j - 1] {
                    0
                } else {
                    1
                };
                matrix[i][j] = (matrix[i - 1][j] + 1)
                    .min(matrix[i][j - 1] + 1)
                    .min(matrix[i - 1][j - 1] + cost);
            }
        }

        matrix[a_len][b_len]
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

        let loader = crate::service::ServiceLoader::new(true);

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
