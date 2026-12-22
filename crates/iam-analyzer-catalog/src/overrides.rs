//! `overrides.json`: facts about operations that AWS documents in prose and
//! publishes in neither the Smithy models nor the Service Reference.
//!
//! They are merged into the generated entries, so every operation of every
//! service is described and resolved the same way.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::Binding;
use crate::error::GenerateError;
use crate::smithy::Member;

/// One alternative of a rule's condition: a member that is present, has a
/// value (`is`) or has another value (`not`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Condition {
    member: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    is: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not: Option<String>,
}

/// What a request needs, or that it is refused, when any condition holds.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    when: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    add: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refuse: Option<String>,
}

impl Rule {
    /// The actions the rule names, as `prefix:Name`.
    pub(crate) fn actions(&self) -> impl Iterator<Item = &str> {
        self.action
            .iter()
            .chain(self.add.iter().flatten())
            .map(String::as_str)
    }
}

/// What `overrides.json` says about one operation.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationOverride {
    /// The AWS sentence and URL the entry comes from. Not copied to the
    /// catalog.
    #[serde(default, rename = "source")]
    _source: Option<String>,
    /// The action, as `prefix:Name`, when AWS's data does not single one
    /// out.
    pub action: Option<String>,
    /// Rules that change the action, add one or refuse the request.
    pub rules: Option<Vec<Rule>>,
    /// The request member behind each condition key.
    pub keys: Option<BTreeMap<String, String>>,
    /// The operation's resources, in place of the generated ones.
    pub resources: Option<Vec<Binding>>,
    /// Why the operation cannot be told apart by its route.
    pub unroutable: Option<String>,
}

/// Which request members name a resource type, for every operation of a
/// service.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceOverride {
    #[serde(default, rename = "source")]
    _source: Option<String>,
    #[serde(default)]
    variables: IndexMap<String, Vec<String>>,
    #[serde(default)]
    arns: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceOverrides {
    #[serde(default)]
    operations: BTreeMap<String, OperationOverride>,
    #[serde(default)]
    resources: BTreeMap<String, ResourceOverride>,
}

/// The parsed file, and which of its operations the models turned out to
/// have.
#[derive(Debug)]
pub(crate) struct Overrides {
    services: BTreeMap<String, ServiceOverrides>,
    used: RefCell<BTreeSet<(String, String)>>,
}

impl Overrides {
    /// Read the file. Top-level keys that start with `_` are comments.
    pub(crate) fn load(path: &Path) -> Result<Self, GenerateError> {
        let bytes = std::fs::read(path).map_err(GenerateError::io(path))?;
        let entries: BTreeMap<String, Value> =
            serde_json::from_slice(&bytes).map_err(GenerateError::json(path))?;
        let services = entries
            .into_iter()
            .filter(|(key, _)| !key.starts_with('_'))
            .map(|(key, value)| Ok((key, serde_json::from_value(value)?)))
            .collect::<Result<_, serde_json::Error>>()
            .map_err(GenerateError::json(path))?;
        Ok(Self {
            services,
            used: RefCell::default(),
        })
    }

    /// The entry for an operation, or an empty one.
    pub(crate) fn operation(&self, service_id: &str, name: &str) -> OperationOverride {
        let entry = self
            .services
            .get(service_id)
            .and_then(|service| service.operations.get(name));
        if entry.is_some() {
            self.used
                .borrow_mut()
                .insert((service_id.to_string(), name.to_string()));
        }
        entry.cloned().unwrap_or_default()
    }

    /// A service-wide binding for a resource type, limited to the members
    /// this operation declares, so a field the service would ignore can
    /// never name the resource.
    pub(crate) fn binding(
        &self,
        service_id: &str,
        resource_type: &str,
        members: &[Member],
    ) -> Option<Binding> {
        let binding = self
            .services
            .get(service_id)?
            .resources
            .get(resource_type)?;
        let declared: BTreeSet<&str> = members.iter().map(Member::declared).collect();
        // A request-path reference stands in for the member before it, so
        // it goes when that member does.
        let kept = |references: &[String]| {
            let mut previous = false;
            references
                .iter()
                .filter(|reference| {
                    if !reference.starts_with("p:") {
                        let member = reference.split('|').next().unwrap_or(reference);
                        previous = declared.contains(member);
                    }
                    previous
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let variables = binding
            .variables
            .iter()
            .map(|(variable, references)| (variable.clone(), kept(references)))
            .collect();
        Some(Binding(
            resource_type.to_string(),
            variables,
            kept(&binding.arns),
        ))
    }

    /// Fail if the file names an operation no model has.
    pub(crate) fn check_used(&self) -> Result<(), GenerateError> {
        let used = self.used.borrow();
        for (service_id, service) in &self.services {
            for name in service.operations.keys() {
                if !used.contains(&(service_id.clone(), name.clone())) {
                    return Err(GenerateError::Overrides(format!(
                        "{service_id} has no operation {name}"
                    )));
                }
            }
        }
        Ok(())
    }
}
