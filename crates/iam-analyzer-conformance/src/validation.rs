//! Compares the engine's policy validation with IAM Access Analyzer's.

use std::cell::Cell;
use std::collections::BTreeMap;

use aws_sdk_accessanalyzer::Client;
use aws_sdk_accessanalyzer::error::DisplayErrorContext;
use aws_sdk_accessanalyzer::types::{PolicyType, ValidatePolicyResourceType};
use iam_analyzer::config::{LoadEvent, PolicyLoader};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Error;

/// What a policy is attached as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyKind {
    /// To a principal.
    Identity,
    /// To a resource.
    Resource,
    /// To an organization.
    Scp,
    /// To a role, as its trust policy.
    Trust,
}

/// A policy to validate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCase {
    /// What it is attached as.
    #[serde(rename = "type")]
    pub kind: PolicyKind,
    /// The document.
    pub policy: Value,
    /// Set when the two are known to disagree: why that is accepted.
    pub known_difference: Option<String>,
}

/// One finding of Access Analyzer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// `ERROR`, `SECURITY_WARNING`, `WARNING` or `SUGGESTION`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Its code, such as `MISSING_ARN_FIELD`.
    pub code: String,
    /// The explanation.
    pub details: String,
}

/// What Access Analyzer said about a policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Validation {
    /// The date it was asked (UTC).
    pub recorded_on: String,
    /// What it found.
    pub findings: Vec<Finding>,
    /// What the policy is attached as.
    #[serde(rename = "type")]
    pub kind: PolicyKind,
    /// The policy it was asked about.
    pub policy: Value,
}

/// The recorded validations, by the name of the case.
pub type Validations = BTreeMap<String, Validation>;

/// What the engine does with a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It loads the policy and reports nothing.
    Accepts,
    /// It loads the policy and reports an issue.
    Warns,
    /// It does not load the policy.
    Refuses,
}

/// How the engine's validation compares with Access Analyzer's.
///
/// Access Analyzer calls more things an error than IAM refuses: IAM's own
/// simulator evaluates a policy with an incomplete ARN. So the engine only has to
/// say something about each error, and must not refuse a policy without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationComparison {
    /// They agree.
    Same,
    /// Access Analyzer reports an error and the engine nothing.
    Missed(Vec<String>),
    /// The engine refuses a policy that Access Analyzer finds no error in.
    TooStrict,
    /// They disagree, which the case says to expect.
    KnownDifference,
    /// The case says to expect a difference, but there is none now.
    DifferenceGone,
    /// The case changed after it was recorded.
    Stale,
    /// Never recorded.
    NotRecorded,
}

impl PolicyCase {
    /// What the engine does with this policy.
    pub fn verdict(&self) -> Verdict {
        let warned = Cell::new(false);
        let loader = PolicyLoader::new().with_observer(|event| {
            if let LoadEvent::Issue { .. } = event {
                warned.set(true);
            }
        });
        match loader.parse("policy", &self.policy.to_string()) {
            Err(_) => Verdict::Refuses,
            Ok(_) if warned.get() => Verdict::Warns,
            Ok(_) => Verdict::Accepts,
        }
    }

    /// Compare the engine with the recording of this case.
    pub fn compare(&self, recording: Option<&Validation>) -> ValidationComparison {
        use ValidationComparison as Comparison;
        let Some(recording) = recording else {
            return Comparison::NotRecorded;
        };
        if !recording.is_of(self) {
            return Comparison::Stale;
        }
        let mut errors = Vec::new();
        for finding in &recording.findings {
            if finding.kind == "ERROR" {
                errors.push(finding.code.clone());
            }
        }
        let comparison = match (self.verdict(), errors.is_empty()) {
            (Verdict::Accepts, false) => Comparison::Missed(errors),
            (Verdict::Refuses, true) => Comparison::TooStrict,
            (Verdict::Accepts | Verdict::Warns, true)
            | (Verdict::Warns | Verdict::Refuses, false) => Comparison::Same,
        };
        match (comparison, &self.known_difference) {
            (Comparison::Same, Some(_)) => Comparison::DifferenceGone,
            (Comparison::Missed(_) | Comparison::TooStrict, Some(_)) => Comparison::KnownDifference,
            (comparison, _) => comparison,
        }
    }
}

impl Validation {
    /// True if this was recorded for `case` as it is now.
    pub fn is_of(&self, case: &PolicyCase) -> bool {
        self.policy == case.policy && self.kind == case.kind
    }
}

impl ValidationComparison {
    /// True if someone has to act on this.
    pub fn is_failure(&self) -> bool {
        match self {
            Self::Missed(_) | Self::TooStrict | Self::DifferenceGone | Self::Stale => true,
            Self::Same | Self::KnownDifference | Self::NotRecorded => false,
        }
    }
}

impl std::fmt::Display for ValidationComparison {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Same => write!(f, "same"),
            Self::Missed(codes) => write!(f, "MISSED: AWS reports {}", codes.join(", ")),
            Self::TooStrict => write!(f, "TOO STRICT: AWS reports no error"),
            Self::KnownDifference => write!(f, "known difference"),
            Self::DifferenceGone => write!(f, "NO LONGER DIFFERENT: remove `known_difference`"),
            Self::Stale => write!(f, "STALE: the case changed, record it again"),
            Self::NotRecorded => write!(f, "not recorded"),
        }
    }
}

/// Asks IAM Access Analyzer's `ValidatePolicy`.
/// <https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ValidatePolicy.html>
#[derive(Debug, Clone)]
pub struct Validator {
    client: Client,
}

impl Validator {
    /// A validator that uses `client`.
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// Ask AWS. An error means there is no answer; it must not be recorded.
    pub async fn ask(&self, case: &PolicyCase) -> Result<Vec<Finding>, Error> {
        let (kind, resource_type) = match case.kind {
            PolicyKind::Identity => (PolicyType::IdentityPolicy, None),
            PolicyKind::Resource => (PolicyType::ResourcePolicy, None),
            PolicyKind::Scp => (PolicyType::ServiceControlPolicy, None),
            PolicyKind::Trust => (
                PolicyType::ResourcePolicy,
                Some(ValidatePolicyResourceType::RoleTrust),
            ),
        };
        let mut pages = self
            .client
            .validate_policy()
            .policy_document(case.policy.to_string())
            .policy_type(kind)
            .set_validate_policy_resource_type(resource_type)
            .into_paginator()
            .send();
        let mut findings = Vec::new();
        while let Some(page) = pages.next().await {
            let page = page.map_err(|e| Error::Aws(DisplayErrorContext(e).to_string()))?;
            for finding in page.findings() {
                findings.push(Finding {
                    kind: finding.finding_type().as_str().to_string(),
                    code: finding.issue_code().to_string(),
                    details: finding.finding_details().to_string(),
                });
            }
        }
        findings.sort_by(|a, b| (&a.kind, &a.code).cmp(&(&b.kind, &b.code)));
        Ok(findings)
    }
}
