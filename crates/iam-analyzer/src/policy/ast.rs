//! Policy AST types.
//!
//! These types represent the structure of an IAM policy document.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A complete IAM policy document.
///
/// # Examples
///
/// ```
/// use iam_analyzer::{Policy, Effect};
///
/// let json = r#"{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}"#;
/// let policy: Policy = serde_json::from_str(json).unwrap();
/// assert_eq!(policy.statement.len(), 1);
/// assert_eq!(policy.statement[0].effect, Effect::Allow);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Policy {
    /// Policy version (2012-10-17 or 2008-10-17)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional policy ID
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Policy statements. AWS: "The Statement element can contain a single
    /// statement or an array of individual statements."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_statement.html>
    #[serde(deserialize_with = "Statement::deserialize_one_or_many")]
    pub statement: Vec<Statement>,
}

/// A single policy statement.
///
/// An element with an unknown name is an error, as it is to IAM: a misspelled
/// `Condition` must not turn into a statement without one.
///
/// # Examples
///
/// ```
/// use iam_analyzer::{Statement, Effect};
///
/// let json = r#"{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}"#;
/// let stmt: Statement = serde_json::from_str(json).unwrap();
/// assert_eq!(stmt.effect, Effect::Allow);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Statement {
    /// Optional statement ID
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Effect: Allow or Deny
    pub effect: Effect,
    /// Principal block (for resource-based policies)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<PrincipalBlock>,
    /// NotPrincipal block
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_principal: Option<PrincipalBlock>,
    /// Action block
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionBlock>,
    /// NotAction block
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_action: Option<ActionBlock>,
    /// Resource block
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceBlock>,
    /// NotResource block
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_resource: Option<ResourceBlock>,
    /// Condition block
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<ConditionBlock>,
}

/// Effect: Allow or Deny.
///
/// # Examples
///
/// ```
/// use iam_analyzer::Effect;
///
/// let effect = Effect::Allow;
/// assert!(matches!(effect, Effect::Allow));
///
/// let deny = Effect::Deny;
/// assert!(matches!(deny, Effect::Deny));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

/// Principal block - can be "*" or a map of principal types.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PrincipalBlock {
    /// Wildcard principal - matches everyone
    Wildcard(String),
    /// Map of principal types to principal IDs
    Map(HashMap<String, Principal>),
}

/// The kinds of principal a [`PrincipalBlock::Map`] can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKind {
    Aws,
    Service,
    Federated,
    CanonicalUser,
}

impl PrincipalKind {
    const ALL: [Self; 4] = [
        Self::Aws,
        Self::Service,
        Self::Federated,
        Self::CanonicalUser,
    ];

    /// The kind that `name` names, whatever its case. `None` if there is none.
    ///
    /// AWS's grammar lists the names as [`as_str`](Self::as_str) writes them and
    /// does not say whether case counts, so ignoring it is an assumption.
    /// Validation warns about any other spelling.
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html>
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str().eq_ignore_ascii_case(name))
    }

    /// The name as AWS writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "AWS",
            Self::Service => "Service",
            Self::Federated => "Federated",
            Self::CanonicalUser => "CanonicalUser",
        }
    }
}

/// A principal value - can be a single string or array.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Principal {
    Single(String),
    Multiple(Vec<String>),
}

/// Action block - can be "*", a single action, or array.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ActionBlock {
    Single(String),
    Multiple(Vec<String>),
}

/// Resource block - can be "*", a single resource, or array.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResourceBlock {
    Single(String),
    Multiple(Vec<String>),
}

/// Condition block - map of operator to conditions.
pub type ConditionBlock = HashMap<String, HashMap<String, Condition>>;

/// A condition value - can be a single value or array.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Condition {
    Single(serde_json::Value),
    Multiple(Vec<serde_json::Value>),
}

/// A condition operator without its `ForAllValues:` / `ForAnyValue:` prefix
/// or `IfExists` suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BaseOperator {
    StringEquals,
    StringNotEquals,
    StringEqualsIgnoreCase,
    StringNotEqualsIgnoreCase,
    StringLike,
    StringNotLike,
    NumericEquals,
    NumericNotEquals,
    NumericLessThan,
    NumericLessThanEquals,
    NumericGreaterThan,
    NumericGreaterThanEquals,
    DateEquals,
    DateNotEquals,
    DateLessThan,
    DateLessThanEquals,
    DateGreaterThan,
    DateGreaterThanEquals,
    Bool,
    BinaryEquals,
    IpAddress,
    NotIpAddress,
    ArnEquals,
    ArnNotEquals,
    ArnLike,
    ArnNotLike,
    Null,
}

impl BaseOperator {
    /// Parse a base operator name. `None` if it is not a known operator.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "StringEquals" => Self::StringEquals,
            "StringNotEquals" => Self::StringNotEquals,
            "StringEqualsIgnoreCase" => Self::StringEqualsIgnoreCase,
            "StringNotEqualsIgnoreCase" => Self::StringNotEqualsIgnoreCase,
            "StringLike" => Self::StringLike,
            "StringNotLike" => Self::StringNotLike,
            "NumericEquals" => Self::NumericEquals,
            "NumericNotEquals" => Self::NumericNotEquals,
            "NumericLessThan" => Self::NumericLessThan,
            "NumericLessThanEquals" => Self::NumericLessThanEquals,
            "NumericGreaterThan" => Self::NumericGreaterThan,
            "NumericGreaterThanEquals" => Self::NumericGreaterThanEquals,
            "DateEquals" => Self::DateEquals,
            "DateNotEquals" => Self::DateNotEquals,
            "DateLessThan" => Self::DateLessThan,
            "DateLessThanEquals" => Self::DateLessThanEquals,
            "DateGreaterThan" => Self::DateGreaterThan,
            "DateGreaterThanEquals" => Self::DateGreaterThanEquals,
            "Bool" => Self::Bool,
            "BinaryEquals" => Self::BinaryEquals,
            "IpAddress" => Self::IpAddress,
            "NotIpAddress" => Self::NotIpAddress,
            "ArnEquals" => Self::ArnEquals,
            "ArnNotEquals" => Self::ArnNotEquals,
            "ArnLike" => Self::ArnLike,
            "ArnNotLike" => Self::ArnNotLike,
            "Null" => Self::Null,
            _ => return None,
        })
    }

    /// The operator name as written in a policy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StringEquals => "StringEquals",
            Self::StringNotEquals => "StringNotEquals",
            Self::StringEqualsIgnoreCase => "StringEqualsIgnoreCase",
            Self::StringNotEqualsIgnoreCase => "StringNotEqualsIgnoreCase",
            Self::StringLike => "StringLike",
            Self::StringNotLike => "StringNotLike",
            Self::NumericEquals => "NumericEquals",
            Self::NumericNotEquals => "NumericNotEquals",
            Self::NumericLessThan => "NumericLessThan",
            Self::NumericLessThanEquals => "NumericLessThanEquals",
            Self::NumericGreaterThan => "NumericGreaterThan",
            Self::NumericGreaterThanEquals => "NumericGreaterThanEquals",
            Self::DateEquals => "DateEquals",
            Self::DateNotEquals => "DateNotEquals",
            Self::DateLessThan => "DateLessThan",
            Self::DateLessThanEquals => "DateLessThanEquals",
            Self::DateGreaterThan => "DateGreaterThan",
            Self::DateGreaterThanEquals => "DateGreaterThanEquals",
            Self::Bool => "Bool",
            Self::BinaryEquals => "BinaryEquals",
            Self::IpAddress => "IpAddress",
            Self::NotIpAddress => "NotIpAddress",
            Self::ArnEquals => "ArnEquals",
            Self::ArnNotEquals => "ArnNotEquals",
            Self::ArnLike => "ArnLike",
            Self::ArnNotLike => "ArnNotLike",
            Self::Null => "Null",
        }
    }

    /// True for a negated operator, such as `StringNotEquals`. A request value
    /// satisfies it only if it differs from every policy value.
    pub fn is_negated(self) -> bool {
        matches!(
            self,
            Self::StringNotEquals
                | Self::StringNotEqualsIgnoreCase
                | Self::StringNotLike
                | Self::NumericNotEquals
                | Self::DateNotEquals
                | Self::ArnNotEquals
                | Self::ArnNotLike
                | Self::NotIpAddress
        )
    }

    /// True for an operator that compares ARNs.
    pub fn compares_arns(self) -> bool {
        matches!(
            self,
            Self::ArnEquals | Self::ArnNotEquals | Self::ArnLike | Self::ArnNotLike
        )
    }

    /// True if this operator's values can contain policy variables.
    ///
    /// AWS: "You can use a policy variable for `Condition` values in any condition
    /// that involves the string operators or the ARN operators ... You can't use a
    /// policy variable with other operators, such as `Numeric`, `Date`, `Boolean`,
    /// `Binary`, `IP Address`, or `Null` operators."
    pub fn supports_variables(self) -> bool {
        matches!(
            self,
            Self::StringEquals
                | Self::StringNotEquals
                | Self::StringEqualsIgnoreCase
                | Self::StringNotEqualsIgnoreCase
                | Self::StringLike
                | Self::StringNotLike
                | Self::ArnEquals
                | Self::ArnNotEquals
                | Self::ArnLike
                | Self::ArnNotLike
        )
    }
}

impl std::fmt::Display for BaseOperator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The set operator of a condition on a multivalued key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOperator {
    /// Every request value must satisfy the condition.
    ForAllValues,
    /// At least one request value must satisfy the condition.
    ForAnyValue,
}

/// Parsed condition operator with modifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionOperator {
    /// The base operator as written (StringEquals, NumericLessThan, etc.)
    pub base: String,
    /// The base operator, or `None` if `base` is not a known operator.
    pub kind: Option<BaseOperator>,
    /// The `ForAllValues:` or `ForAnyValue:` prefix, if any.
    pub set: Option<SetOperator>,
    /// IfExists modifier
    pub if_exists: bool,
}

impl ConditionOperator {
    /// Parse a condition operator string.
    pub fn parse(s: &str) -> Self {
        let (set, remaining) = if let Some(rest) = s.strip_prefix("ForAllValues:") {
            (Some(SetOperator::ForAllValues), rest)
        } else if let Some(rest) = s.strip_prefix("ForAnyValue:") {
            (Some(SetOperator::ForAnyValue), rest)
        } else {
            (None, s)
        };

        let (base, if_exists) = match remaining.strip_suffix("IfExists") {
            Some(base) => (base, true),
            None => (remaining, false),
        };

        Self {
            base: base.to_string(),
            kind: BaseOperator::parse(base),
            set,
            if_exists,
        }
    }

    /// True if the base operator is a negated operator.
    pub fn is_negated(&self) -> bool {
        self.kind.is_some_and(BaseOperator::is_negated)
    }

    /// True for a known operator that compares the key's one value: it has no set
    /// operator, and it is not `Null`, which only asks whether the key exists.
    pub fn compares_single_value(&self) -> bool {
        self.kind.is_some_and(|kind| kind != BaseOperator::Null) && self.set.is_none()
    }

    /// True if the operator's values can contain policy variables.
    pub fn supports_variables(&self) -> bool {
        self.kind.is_some_and(BaseOperator::supports_variables)
    }
}

impl ActionBlock {
    /// Convert to a vector of action strings.
    pub fn to_vec(&self) -> Vec<&str> {
        match self {
            ActionBlock::Single(s) => vec![s.as_str()],
            ActionBlock::Multiple(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

impl ResourceBlock {
    /// Convert to a vector of resource strings.
    pub fn to_vec(&self) -> Vec<&str> {
        match self {
            ResourceBlock::Single(s) => vec![s.as_str()],
            ResourceBlock::Multiple(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

impl Principal {
    /// Convert to a vector of principal strings.
    pub fn to_vec(&self) -> Vec<&str> {
        match self {
            Principal::Single(s) => vec![s.as_str()],
            Principal::Multiple(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

impl Statement {
    /// True for a role trust policy statement that may omit `Resource`.
    ///
    /// AWS: "Statements must include either a Resource or a NotResource
    /// element" (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html),
    /// but AWS's own role trust policy examples have a `Principal`, an
    /// `sts:AssumeRole` action and no `Resource`
    /// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user.html).
    /// So the exception is limited to statements with a principal whose
    /// actions are all STS actions.
    pub fn is_trust_statement_without_resource(&self) -> bool {
        self.resource.is_none()
            && self.not_resource.is_none()
            && (self.principal.is_some() || self.not_principal.is_some())
            && self.action.as_ref().is_some_and(|a| {
                let actions = a.to_vec();
                !actions.is_empty()
                    && actions
                        .iter()
                        .all(|x| x.to_ascii_lowercase().starts_with("sts:"))
            })
    }

    /// Deserialize `Statement` given as either a single object or an array.
    fn deserialize_one_or_many<'de, D>(deserializer: D) -> Result<Vec<Statement>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Not an untagged enum, whose error would not name the unknown element.
        match serde_json::Value::deserialize(deserializer)? {
            statements @ serde_json::Value::Array(_) => serde_json::from_value(statements),
            statement => serde_json::from_value(statement).map(|statement| vec![statement]),
        }
        .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_policy() {
        let json = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*"
                }
            ]
        }"#;

        let policy: Policy = serde_json::from_str(json).unwrap();
        assert_eq!(policy.version, Some("2012-10-17".to_string()));
        assert_eq!(policy.statement.len(), 1);
        assert_eq!(policy.statement[0].effect, Effect::Allow);
    }

    #[test]
    fn test_parse_multi_action_policy() {
        let json = r#"{
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "*"
                }
            ]
        }"#;

        let policy: Policy = serde_json::from_str(json).unwrap();
        let stmt = &policy.statement[0];
        if let Some(ActionBlock::Multiple(actions)) = &stmt.action {
            assert_eq!(actions.len(), 2);
        } else {
            panic!("Expected multiple actions");
        }
    }

    #[test]
    fn test_parse_principal_wildcard() {
        let json = r#"{
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*"
                }
            ]
        }"#;

        let policy: Policy = serde_json::from_str(json).unwrap();
        let stmt = &policy.statement[0];
        assert!(matches!(stmt.principal, Some(PrincipalBlock::Wildcard(_))));
    }

    #[test]
    fn test_parse_principal_map() {
        let json = r#"{
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": "arn:aws:iam::123456789012:root"
                    },
                    "Action": "s3:GetObject",
                    "Resource": "*"
                }
            ]
        }"#;

        let policy: Policy = serde_json::from_str(json).unwrap();
        let stmt = &policy.statement[0];
        if let Some(PrincipalBlock::Map(map)) = &stmt.principal {
            assert!(map.contains_key("AWS"));
        } else {
            panic!("Expected principal map");
        }
    }

    #[test]
    fn test_parse_condition() {
        let json = r#"{
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {
                        "StringNotEquals": {
                            "aws:PrincipalAccount": "123456789012"
                        }
                    }
                }
            ]
        }"#;

        let policy: Policy = serde_json::from_str(json).unwrap();
        let stmt = &policy.statement[0];
        let condition = stmt.condition.as_ref().unwrap();
        assert!(condition.contains_key("StringNotEquals"));
    }

    #[test]
    fn test_condition_operator_parse() {
        let op = ConditionOperator::parse("StringEquals");
        assert_eq!(op.base, "StringEquals");
        assert_eq!(op.set, None);
        assert!(!op.if_exists);

        let op = ConditionOperator::parse("StringEqualsIfExists");
        assert_eq!(op.base, "StringEquals");
        assert!(op.if_exists);

        let op = ConditionOperator::parse("ForAllValues:StringEquals");
        assert_eq!(op.base, "StringEquals");
        assert_eq!(op.set, Some(SetOperator::ForAllValues));

        let op = ConditionOperator::parse("ForAnyValue:StringLikeIfExists");
        assert_eq!(op.base, "StringLike");
        assert_eq!(op.set, Some(SetOperator::ForAnyValue));
        assert!(op.if_exists);
    }
}
