//! Builds `catalog.json` from the Smithy models, the Service Reference and
//! `overrides.json`.
//!
//! The Smithy model says how an operation is recognised on the wire and
//! what its input members are. The Service Reference says which IAM action
//! authorizes the operation, which resource types the action applies to
//! and each type's ARN format. An ARN variable such as `${KeyId}` is paired
//! with the request member of the same name; where the names differ,
//! `overrides.json` says which member to use.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use iam_analyzer_resolve::Protocol;

use crate::error::GenerateError;
use crate::overrides::{OperationOverride, Overrides, Rule};
use crate::reference::{Reference, ReferenceSet};
use crate::smithy::{IamAction, Member, Route, Service, Shape};

/// One resource type of an action: its name, the members that may fill
/// each ARN variable, and the members that may carry a whole ARN.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Binding(
    pub String,
    pub IndexMap<String, Vec<String>>,
    pub Vec<String>,
);

impl Binding {
    /// ARN variables the resolver fills from the caller and the credential
    /// scope.
    const STANDARD_VARIABLES: [&str; 3] = ["Partition", "Region", "Account"];
    /// How many members are kept for one ARN variable.
    const MAX_VARIABLE_MEMBERS: usize = 3;
    /// How many members are kept as possible whole ARNs.
    const MAX_ARN_MEMBERS: usize = 4;

    /// Pair the variables of a resource type's first ARN format with the
    /// members whose names fit them best.
    fn generate(
        resource_type: &str,
        format: &str,
        members: &[Member],
        only_resource: bool,
    ) -> Self {
        let mut names: Vec<&str> = Vec::new();
        for part in format.split("${").skip(1) {
            let Some((name, _)) = part.split_once('}') else {
                continue;
            };
            if !Self::STANDARD_VARIABLES.contains(&name) && !names.contains(&name) {
                names.push(name);
            }
        }
        let only_variable = names.len() == 1;
        let variables = names
            .iter()
            .map(|variable| {
                let best = Self::best(members, Self::MAX_VARIABLE_MEMBERS, |member| {
                    member.score(variable, resource_type, only_variable, only_resource)
                });
                (variable.to_string(), best)
            })
            .collect();
        let arns = Self::best(members, Self::MAX_ARN_MEMBERS, |member| {
            member.arn_score(resource_type)
        });
        Self(resource_type.to_string(), variables, arns)
    }

    /// The references of the highest-scoring members, best first. Members
    /// that score alike stay in name order.
    fn best(members: &[Member], limit: usize, score: impl Fn(&Member) -> u8) -> Vec<String> {
        let mut scored: Vec<(u8, &Member)> = members
            .iter()
            .map(|member| (score(member), member))
            .filter(|(score, _)| *score > 0)
            .collect();
        scored.sort_by_key(|(score, _)| Reverse(*score));
        scored
            .into_iter()
            .take(limit)
            .map(|(_, member)| member.reference.clone())
            .collect()
    }

    /// Whether a request can name this resource: a member may carry its
    /// ARN, or every variable has a member.
    fn is_bindable(&self) -> bool {
        !self.2.is_empty() || self.1.values().all(|members| !members.is_empty())
    }
}

/// An operation, as the catalog describes it.
#[derive(Debug, Serialize)]
struct OperationEntry {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<Route>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<Vec<Rule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keys: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<Vec<Binding>>,
}

/// A service, as the catalog describes it.
#[derive(Debug, Serialize)]
struct ServiceEntry {
    id: String,
    signing_name: String,
    shape: String,
    protocols: Vec<Protocol>,
    operations: Vec<OperationEntry>,
}

/// How many services and operations ended up in each state.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Counts {
    services: usize,
    services_skipped: usize,
    operations: usize,
    with_action: usize,
    without_action: usize,
    resource_any: usize,
    resource_bindable: usize,
    resource_unbound: usize,
}

/// The catalog being built.
#[derive(Debug)]
pub(crate) struct CatalogBuilder {
    reference: ReferenceSet,
    overrides: Overrides,
    /// ARN formats by IAM prefix and resource type, for the types in use.
    formats: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    services: Vec<ServiceEntry>,
    counts: Counts,
}

impl CatalogBuilder {
    /// Where AWS publishes the Service Reference.
    const REFERENCE_INDEX: &str = "https://servicereference.us-east-1.amazonaws.com/";

    /// Start a catalog from the Service Reference and the overrides.
    pub(crate) fn new(reference: ReferenceSet, overrides: Overrides) -> Self {
        Self {
            reference,
            overrides,
            formats: BTreeMap::new(),
            services: Vec::new(),
            counts: Counts::default(),
        }
    }

    /// Add every model under `<models>/models`, in directory order.
    pub(crate) fn add_models(&mut self, models: &Path) -> Result<(), GenerateError> {
        for directory in Service::sorted_entries(&models.join("models"))? {
            self.add_service(&Service::load(&directory)?)?;
        }
        self.overrides.check_used()
    }

    /// How many services and operations ended up in each state.
    pub(crate) fn counts(&self) -> &Counts {
        &self.counts
    }

    fn add_service(&mut self, service: &Service) -> Result<(), GenerateError> {
        let Some(signing_name) = service
            .signing_name
            .clone()
            .filter(|_| !service.protocols.is_empty())
        else {
            self.counts.services_skipped = self.counts.services_skipped.saturating_add(1);
            return Ok(());
        };
        self.counts.services = self.counts.services.saturating_add(1);
        let operations = service
            .operations()
            .map(|(name, shape)| self.operation(service, name, shape))
            .collect::<Result<_, _>>()?;
        self.services.push(ServiceEntry {
            id: service.id.clone(),
            signing_name,
            shape: service.shape_name.clone(),
            protocols: service.protocols.clone(),
            operations,
        });
        Ok(())
    }

    /// The Service Reference files that may describe a service: by its ARN
    /// namespace, its signing name, then its model directory.
    fn references_for(&self, service: &Service) -> Vec<&Reference> {
        let mut names: Vec<&str> = Vec::new();
        for name in [
            service.arn_namespace.as_deref(),
            service.signing_name.as_deref(),
            Some(service.id.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
            .into_iter()
            .filter_map(|name| self.reference.get(name))
            .collect()
    }

    fn operation(
        &mut self,
        service: &Service,
        name: &str,
        shape: &Shape,
    ) -> Result<OperationEntry, GenerateError> {
        self.counts.operations = self.counts.operations.saturating_add(1);
        let overridden = self.overrides.operation(&service.id, name);
        let mut entry = OperationEntry {
            name: name.to_string(),
            route: service
                .route(shape)
                .filter(|_| overridden.unroutable.is_none()),
            rules: overridden.rules.clone(),
            keys: overridden.keys.clone(),
            action: None,
            resources: None,
        };
        let iam = shape.traits.iam_action();
        let members = service.members(shape);
        let mut formats = Vec::new();
        for reference in self.references_for(service) {
            let action = match overridden
                .action
                .as_deref()
                .map(|action| action.split_once(':'))
            {
                Some(Some((prefix, action))) if prefix == reference.prefix => {
                    Some(action.to_string())
                }
                Some(_) => continue,
                None => reference.action_for(name, iam.and_then(|iam| iam.name.as_deref())),
            };
            let Some(action) = action else {
                continue;
            };
            Self::check_actions(reference, service, name, &action, &overridden)?;
            let types = iam
                .and_then(IamAction::resource_types)
                .unwrap_or_else(|| reference.resource_types(&action));
            let mut resources = Vec::new();
            for resource_type in &types {
                let binding = self
                    .overrides
                    .binding(&service.id, resource_type, &members)
                    .or_else(|| {
                        let format = reference.arn_formats(resource_type)?.first()?;
                        Some(Binding::generate(
                            resource_type,
                            format,
                            &members,
                            types.len() == 1,
                        ))
                    });
                let Some(binding) = binding else {
                    continue;
                };
                let known = reference.arn_formats(resource_type).ok_or_else(|| {
                    GenerateError::Overrides(format!(
                        "{} has no resource type {resource_type}",
                        reference.prefix
                    ))
                })?;
                formats.push((
                    reference.prefix.clone(),
                    resource_type.clone(),
                    known.to_vec(),
                ));
                resources.push(binding);
            }
            entry.action = Some(format!("{}:{action}", reference.prefix));
            entry.resources = Some(overridden.resources.clone().unwrap_or(resources));
            break;
        }
        for (prefix, resource_type, known) in formats {
            self.formats
                .entry(prefix)
                .or_default()
                .insert(resource_type, known);
        }
        match &entry.resources {
            None => self.counts.without_action = self.counts.without_action.saturating_add(1),
            Some(resources) => {
                self.counts.with_action = self.counts.with_action.saturating_add(1);
                if resources.is_empty() {
                    self.counts.resource_any = self.counts.resource_any.saturating_add(1);
                } else if resources.iter().any(Binding::is_bindable) {
                    self.counts.resource_bindable = self.counts.resource_bindable.saturating_add(1);
                } else {
                    self.counts.resource_unbound = self.counts.resource_unbound.saturating_add(1);
                }
            }
        }
        Ok(entry)
    }

    /// Every action an override names must be one the Service Reference
    /// lists for the operation, so a typo cannot invent a permission.
    fn check_actions(
        reference: &Reference,
        service: &Service,
        name: &str,
        action: &str,
        overridden: &OperationOverride,
    ) -> Result<(), GenerateError> {
        let listed = reference.authorized_actions(name);
        let chosen = overridden.action.as_ref().map(|_| action);
        let named = overridden
            .rules
            .iter()
            .flatten()
            .flat_map(Rule::actions)
            .map(|action| action.split_once(':').map_or(action, |(_, name)| name));
        for candidate in chosen.into_iter().chain(named) {
            if !listed.contains(&candidate) {
                return Err(GenerateError::Overrides(format!(
                    "{}:{candidate} is not an authorized action of {} {name}",
                    reference.prefix, service.id
                )));
            }
        }
        Ok(())
    }

    /// The commit a clone of the models is at, or an empty string.
    fn models_commit(models: &Path) -> String {
        Command::new("git")
            .arg("-C")
            .arg(models)
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .map_or_default(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// The catalog as JSON, one resource prefix and one service to a line
    /// so a regenerated file diffs by service.
    pub(crate) fn to_json(&self, models: &Path) -> Result<String, GenerateError> {
        let line = |value: Result<String, serde_json::Error>| {
            value.map_err(GenerateError::json("catalog.json"))
        };
        let resources = self
            .formats
            .iter()
            .map(|(prefix, types)| {
                Ok(format!(
                    "{}:{}",
                    line(serde_json::to_string(prefix))?,
                    line(serde_json::to_string(types))?
                ))
            })
            .collect::<Result<Vec<_>, GenerateError>>()?;
        let services = self
            .services
            .iter()
            .map(|service| line(serde_json::to_string(service)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(format!(
            "{{\n\"sources\": {{\"smithy\": \"https://github.com/aws/api-models-aws/tree/{}\", \"service_reference\": \"{}\"}},\n\
             \"resources\": {{\n{}\n}},\n\
             \"services\": [\n{}\n]\n}}\n",
            Self::models_commit(models),
            Self::REFERENCE_INDEX,
            resources.join(",\n"),
            services.join(",\n")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binding_pairs_each_arn_variable_with_the_member_of_its_name() {
        let binding = Binding::generate(
            "index",
            "arn:${Partition}:dynamodb:${Region}:${Account}:table/${TableName}/index/${IndexName}",
            &[],
            false,
        );
        assert_eq!(binding.0, "index");
        assert_eq!(
            binding.1.keys().collect::<Vec<_>>(),
            ["TableName", "IndexName"]
        );
        assert!(!binding.is_bindable());
    }

    #[test]
    fn a_format_of_standard_variables_alone_needs_no_member() {
        let binding = Binding::generate(
            "account",
            "arn:${Partition}:x:${Region}:${Account}:all",
            &[],
            true,
        );
        assert!(binding.1.is_empty());
        assert!(binding.is_bindable());
    }
}
