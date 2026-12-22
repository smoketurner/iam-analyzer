//! One question for the policy simulator, and the engine's answer to it.

use std::collections::BTreeSet;

use iam_analyzer::eval::PrincipalType;
use iam_analyzer::policy::ValidationIssue;
use iam_analyzer::{
    Arn, Decision, EvaluationEngine, NamedPolicy, OrganizationHierarchy, Policy, PolicySet,
    RequestContext, eval::OuPolicySet,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The type of a context entry, as `SimulateCustomPolicy` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ContextType {
    String,
    StringList,
    Numeric,
    NumericList,
    Boolean,
    BooleanList,
    Ip,
    IpList,
    Date,
    DateList,
    Binary,
    BinaryList,
}

impl ContextType {
    /// True for a type that holds a list of values.
    pub fn is_list(self) -> bool {
        match self {
            Self::StringList
            | Self::NumericList
            | Self::BooleanList
            | Self::IpList
            | Self::DateList
            | Self::BinaryList => true,
            Self::String | Self::Numeric | Self::Boolean | Self::Ip | Self::Date | Self::Binary => {
                false
            }
        }
    }

    /// The name in the API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::StringList => "stringList",
            Self::Numeric => "numeric",
            Self::NumericList => "numericList",
            Self::Boolean => "boolean",
            Self::BooleanList => "booleanList",
            Self::Ip => "ip",
            Self::IpList => "ipList",
            Self::Date => "date",
            Self::DateList => "dateList",
            Self::Binary => "binary",
            Self::BinaryList => "binaryList",
        }
    }
}

/// A condition key in the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEntry {
    /// The key, such as `aws:SourceIp`.
    pub key: String,
    /// Its type.
    #[serde(rename = "type")]
    pub kind: ContextType,
    /// Its values.
    pub values: Vec<String>,
}

impl ContextEntry {
    /// This entry's value as a suite writes it.
    pub(crate) fn document(&self) -> Value {
        let mut values = Vec::new();
        for value in &self.values {
            values.push(match self.kind {
                ContextType::Numeric
                | ContextType::NumericList
                | ContextType::Boolean
                | ContextType::BooleanList => {
                    serde_json::from_str(value).unwrap_or_else(|_| json!(value))
                }
                ContextType::String
                | ContextType::StringList
                | ContextType::Ip
                | ContextType::IpList
                | ContextType::Date
                | ContextType::DateList
                | ContextType::Binary
                | ContextType::BinaryList => json!(value),
            });
        }
        let value = match values.as_slice() {
            [value] if !self.kind.is_list() => value.clone(),
            values => json!(values),
        };
        match self.kind {
            ContextType::Date | ContextType::DateList => json!({ "date": value }),
            ContextType::Ip | ContextType::IpList => json!({ "ip": value }),
            ContextType::Binary | ContextType::BinaryList => json!({ "binary": value }),
            ContextType::String
            | ContextType::StringList
            | ContextType::Numeric
            | ContextType::NumericList
            | ContextType::Boolean
            | ContextType::BooleanList => value,
        }
    }
}

/// Everything one `SimulateCustomPolicy` call says. The engine evaluates this
/// same value, so both answer the same question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Simulation {
    /// `CallerArn`: an IAM user or role.
    pub caller: String,
    /// `ActionNames`, of which there is one.
    pub action: String,
    /// `ResourceArns`, of which there is one.
    pub resource: String,
    /// `ResourceOwner`, as an account ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_owner: Option<String>,
    /// `ContextEntries`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<ContextEntry>,
    /// `PolicyInputList`.
    pub identity: Vec<Value>,
    /// `ResourcePolicy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_policy: Option<Value>,
    /// `PermissionsBoundaryPolicyInputList`, of which there is at most one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Value>,
    /// `OrderedOrganizationPolicyInputList`: the SCPs at each level, from the
    /// organization root to the account.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scps: Vec<Vec<Value>>,
}

impl Simulation {
    /// "Array Members: Maximum number of 7 items."
    /// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html>
    const MAX_SCP_LEVELS: usize = 7;

    /// Keys the simulator fills in with values the engine works out too.
    ///
    /// AWS lists the keys it populates: "Principal context: aws:PrincipalAccount,
    /// aws:PrincipalArn, aws:PrincipalId, aws:PrincipalType, aws:UserId,
    /// aws:UserName. Organization context: aws:PrincipalOrgID,
    /// aws:PrincipalOrgMasterAccountId, aws:PrincipalOrgPaths".
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html>
    const POPULATED_BY_BOTH: &[&str] = &[
        "aws:principalaccount",
        "aws:principalarn",
        "aws:principaltype",
        "aws:username",
    ];

    /// The rest of that list: the simulator has values the engine cannot know.
    const POPULATED_BY_AWS: &[&str] = &[
        "aws:principalid",
        "aws:userid",
        "aws:principalorgid",
        "aws:principalorgmasteraccountid",
        "aws:principalorgpaths",
    ];

    /// The engine's decision.
    pub fn evaluate(&self) -> Result<Decision, String> {
        let context = self.request_context()?;
        let policies = self.policy_set()?;
        Ok(EvaluationEngine::new()
            .evaluate(&context, &policies)
            .decision)
    }

    /// Check that the simulator can answer this and that it would be the same
    /// question the engine answers.
    pub fn check(&self) -> Result<(), String> {
        match PrincipalType::infer(&self.caller) {
            PrincipalType::User => {}
            // AWS: "Simulation of resource-based policies isn't supported for IAM
            // roles." Read here as covering a role as the caller or the resource.
            PrincipalType::Role if self.resource_policy.is_none() => {}
            PrincipalType::Role => {
                return Err("a role caller cannot be simulated with a resource policy".into());
            }
            // AWS: "You cannot specify the ARN of an assumed role, federated
            // user, or a service principal."
            other => return Err(format!("a caller of type {other} cannot be simulated")),
        }
        let arn = Arn::parse(&self.resource).ok();
        if self.resource_policy.is_some()
            && arn.is_some_and(|a| a.service == "iam" && a.resource.starts_with("role/"))
        {
            return Err("a role trust policy cannot be simulated".into());
        }
        if self.action.contains(['*', '?']) {
            return Err("the action cannot contain wildcards".into());
        }
        if self.identity.is_empty() {
            return Err("the simulator requires an identity policy".into());
        }
        if self.scps.len() > Self::MAX_SCP_LEVELS {
            return Err(format!("more than {} SCP levels", Self::MAX_SCP_LEVELS));
        }
        if self.scps.iter().any(Vec::is_empty) {
            return Err("an SCP level has no policies".into());
        }

        let context = self.request_context()?;
        // Without one, the simulator decides on the caller's side alone. The engine
        // reads it as a resource that does not let the other account in.
        if context.is_cross_account && self.resource_policy.is_none() {
            return Err("a cross-account request needs a resource policy".into());
        }
        for key in self.condition_keys() {
            let sent = self
                .context
                .iter()
                .any(|e| e.key.eq_ignore_ascii_case(&key));
            if sent || Self::POPULATED_BY_BOTH.contains(&key.as_str()) {
                continue;
            }
            if Self::POPULATED_BY_AWS.contains(&key.as_str()) {
                return Err(format!(
                    "the simulator sets {key} itself, to a value the engine does not know"
                ));
            }
            if context.get_condition_value(&key).is_some() {
                return Err(format!(
                    "the engine sets {key} but the request does not send it to the simulator"
                ));
            }
        }
        self.evaluate().map(|_| ())
    }

    /// True if AWS's implicit deny is the simulator's answer to SCPs that do not
    /// allow the request. It gives that answer even if a policy of another type
    /// explicitly denies the request. AWS documents the opposite: "If the enforcement
    /// code finds even one explicit deny that applies, the enforcement code returns a
    /// final decision of Deny".
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html>
    /// The request is denied either way.
    pub(crate) fn scps_stop_first(&self, aws: Decision) -> bool {
        let everything = json!({
            "Statement": {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}
        });
        let scps_only = Self {
            identity: vec![everything.clone()],
            resource_policy: Some(everything),
            boundary: None,
            ..self.clone()
        };
        aws == Decision::ImplicitDeny && scps_only.evaluate() == Ok(Decision::ImplicitDeny)
    }

    /// True if the engine accepts every policy, as valid ones only are of interest.
    pub(crate) fn policies_are_valid(&self) -> bool {
        self.documents().all(|document| {
            serde_json::from_value::<Policy>(document.clone())
                .is_ok_and(|policy| !ValidationIssue::has_errors(&policy.validate()))
        })
    }

    /// The condition keys and policy variables used, in lower case.
    fn condition_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for document in self.documents() {
            let statements = match &document["Statement"] {
                Value::Array(statements) => statements.iter().collect(),
                statement => vec![statement],
            };
            let blocks = statements.iter().filter_map(|s| s["Condition"].as_object());
            for conditions in blocks.flat_map(|b| b.values()).filter_map(Value::as_object) {
                keys.extend(conditions.keys().map(|k| k.to_lowercase()));
            }
            for rest in document.to_string().split("${").skip(1) {
                let name = rest.split(['}', ',']).next().unwrap_or_default().trim();
                if name.contains(':') {
                    keys.insert(name.to_lowercase());
                }
            }
        }
        keys
    }

    fn documents(&self) -> impl Iterator<Item = &Value> {
        self.identity
            .iter()
            .chain(&self.resource_policy)
            .chain(&self.boundary)
            .chain(self.scps.iter().flatten())
    }

    fn request_context(&self) -> Result<RequestContext, String> {
        let mut builder = RequestContext::builder()
            .action(&self.action)
            .resource(&self.resource)
            .principal_arn(&self.caller);
        if let Some(owner) = &self.resource_owner {
            builder = builder.resource_account(owner);
        }
        for ContextEntry { key, kind, values } in &self.context {
            // Tags have their own builder methods, which record the tag's name.
            let tag = key.split_once('/').zip(values.first());
            builder = match tag.map(|((p, name), value)| (p.to_lowercase(), name, value)) {
                Some((p, name, value)) if p == "aws:principaltag" => {
                    builder.principal_tag(name, value)
                }
                Some((p, name, value)) if p == "aws:resourcetag" => {
                    builder.resource_tag(name, value)
                }
                Some((p, name, value)) if p == "aws:requesttag" => builder.request_tag(name, value),
                _ if kind.is_list() => builder.context_key_multi(key, values.clone()),
                _ => values
                    .iter()
                    .fold(builder, |builder, value| builder.context_key(key, value)),
            };
        }
        builder.build().map_err(|e| e.to_string())
    }

    fn policy_set(&self) -> Result<PolicySet, String> {
        let named = |document: &Value| {
            serde_json::from_value::<Policy>(document.clone())
                .map(|policy| NamedPolicy::new("policy", policy))
                .map_err(|e| format!("the engine cannot read a policy: {e}"))
        };
        let list = |documents: &[Value]| documents.iter().map(named).collect::<Result<Vec<_>, _>>();
        // The engine combines levels the same way whatever they are called.
        let levels = self
            .scps
            .iter()
            .enumerate()
            .map(|(i, documents)| {
                Ok(OuPolicySet {
                    ou_id: format!("level-{i}"),
                    ou_name: None,
                    policies: list(documents)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(PolicySet {
            identity_policies: list(&self.identity)?,
            resource_policies: self
                .resource_policy
                .iter()
                .map(named)
                .collect::<Result<_, _>>()?,
            permission_boundaries: self.boundary.iter().map(named).collect::<Result<_, _>>()?,
            scp_hierarchy: (!levels.is_empty()).then(|| OrganizationHierarchy {
                ou_policies: levels,
                ..Default::default()
            }),
            ..Default::default()
        })
    }
}
