//! AWS's Service Reference: which IAM action authorizes each operation,
//! which resource types an action applies to, and each type's ARN format.
//!
//! <https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html>

use std::collections::BTreeMap;
use std::path::Path;

use iam_analyzer::ServiceFetcher;
use iam_analyzer::service::types::{ServiceDefinition, ServiceListEntry};

use crate::error::GenerateError;

/// One service's Service Reference file.
#[derive(Debug)]
pub(crate) struct Reference {
    /// The IAM service prefix, such as `s3`.
    pub prefix: String,
    definition: ServiceDefinition,
}

impl Reference {
    /// Wrap a parsed file. `prefix` is the name AWS's index lists it under.
    pub(crate) fn new(prefix: String, definition: ServiceDefinition) -> Self {
        Self { prefix, definition }
    }

    /// Whether the service has an action of this name.
    pub(crate) fn has_action(&self, action: &str) -> bool {
        self.definition.actions.iter().any(|a| a.name == action)
    }

    /// The names of this service's actions an operation can be authorized
    /// against, and how many actions of any service it lists in all.
    fn authorized(&self, operation: &str) -> Option<(Vec<&str>, usize)> {
        let entry = self
            .definition
            .operations
            .iter()
            .find(|o| o.name == operation)?;
        let own = entry
            .authorized_actions
            .iter()
            .filter(|a| a.service == self.prefix)
            .map(|a| a.name.as_str())
            .collect();
        Some((own, entry.authorized_actions.len()))
    }

    /// This service's actions listed for an operation.
    pub(crate) fn authorized_actions(&self, operation: &str) -> Vec<&str> {
        self.authorized(operation).map_or_default(|(own, _)| own)
    }

    /// The action that authorizes an operation, or `None` when the data
    /// does not single one out: the action the Smithy model names, else
    /// the operation's only authorized action, else the authorized action
    /// with the operation's own name.
    pub(crate) fn action_for(
        &self,
        operation: &str,
        smithy_action: Option<&str>,
    ) -> Option<String> {
        if let Some(action) = smithy_action.filter(|action| self.has_action(action)) {
            return Some(action.to_string());
        }
        let (own, total) = self.authorized(operation)?;
        match own.first() {
            Some(first) if total == 1 => Some(first.to_string()),
            _ => own.contains(&operation).then(|| operation.to_string()),
        }
    }

    /// The resource types an action applies to.
    pub(crate) fn resource_types(&self, action: &str) -> Vec<String> {
        self.definition
            .actions
            .iter()
            .find(|a| a.name == action)
            .map_or_default(|a| a.resources.iter().map(|r| r.name.clone()).collect())
    }

    /// The ARN formats of a resource type.
    pub(crate) fn arn_formats(&self, resource_type: &str) -> Option<&[String]> {
        self.definition
            .resources
            .iter()
            .find(|r| r.name == resource_type)
            .map(|r| r.arn_formats.as_slice())
    }
}

/// Every Service Reference file, by IAM service prefix.
#[derive(Debug)]
pub(crate) struct ReferenceSet {
    by_prefix: BTreeMap<String, Reference>,
}

impl ReferenceSet {
    /// How many files are fetched at once.
    const WORKERS: usize = 16;

    /// Read every `<prefix>.json` in a directory of saved files.
    pub(crate) fn from_directory(directory: &Path) -> Result<Self, GenerateError> {
        let mut by_prefix = BTreeMap::new();
        for entry in std::fs::read_dir(directory).map_err(GenerateError::io(directory))? {
            let path = entry.map_err(GenerateError::io(directory))?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let Some(prefix) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let bytes = std::fs::read(&path).map_err(GenerateError::io(&path))?;
            let definition = serde_json::from_slice(&bytes).map_err(GenerateError::json(&path))?;
            by_prefix.insert(
                prefix.to_string(),
                Reference::new(prefix.to_string(), definition),
            );
        }
        Ok(Self { by_prefix })
    }

    /// Fetch every file AWS's index lists.
    pub(crate) fn fetch() -> Result<Self, GenerateError> {
        let failed = |error: iam_analyzer::Error| GenerateError::Reference(error.to_string());
        let index = ServiceFetcher::new()
            .and_then(|fetcher| fetcher.fetch_service_list())
            .map_err(failed)?;
        let chunk = index.len().div_ceil(Self::WORKERS).max(1);
        let fetched = std::thread::scope(|scope| {
            let workers: Vec<_> = index
                .chunks(chunk)
                .map(|entries| scope.spawn(move || Self::fetch_entries(entries)))
                .collect();
            workers
                .into_iter()
                .map(|worker| {
                    worker
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(failed)?;
        let by_prefix = fetched
            .into_iter()
            .flatten()
            .map(|reference| (reference.prefix.clone(), reference))
            .collect();
        Ok(Self { by_prefix })
    }

    fn fetch_entries(entries: &[ServiceListEntry]) -> Result<Vec<Reference>, iam_analyzer::Error> {
        let fetcher = ServiceFetcher::new()?;
        entries
            .iter()
            .map(|entry| {
                fetcher
                    .fetch_service_from_url(&entry.url)
                    .map(|definition| Reference::new(entry.service.clone(), definition))
            })
            .collect()
    }

    /// The file of one IAM service prefix.
    pub(crate) fn get(&self, prefix: &str) -> Option<&Reference> {
        self.by_prefix.get(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3() -> Reference {
        let definition = serde_json::from_value(serde_json::json!({
            "Name": "s3",
            "Actions": [
                {"Name": "GetObject", "Resources": [{"Name": "object"}]},
                {"Name": "GetObjectVersion", "Resources": [{"Name": "object"}]},
                {"Name": "ListBucket", "Resources": [{"Name": "bucket"}]},
                {"Name": "ListAllMyBuckets"}
            ],
            "Resources": [
                {"Name": "bucket", "ARNFormats": ["arn:${Partition}:s3:::${BucketName}"]}
            ],
            "Operations": [
                {"Name": "GetObject", "AuthorizedActions": [
                    {"Name": "GetObject", "Service": "s3"},
                    {"Name": "GetObjectVersion", "Service": "s3"}
                ]},
                {"Name": "ListBuckets", "AuthorizedActions": [
                    {"Name": "ListAllMyBuckets", "Service": "s3"}
                ]},
                {"Name": "ListObjects", "AuthorizedActions": [
                    {"Name": "ListBucket", "Service": "s3"},
                    {"Name": "GetObjectAcl", "Service": "s3"}
                ]},
                {"Name": "Elsewhere", "AuthorizedActions": [
                    {"Name": "Decrypt", "Service": "kms"}
                ]}
            ]
        }))
        .unwrap();
        Reference::new("s3".to_string(), definition)
    }

    #[test]
    fn a_lone_authorized_action_is_the_action() {
        assert_eq!(
            s3().action_for("ListBuckets", None).as_deref(),
            Some("ListAllMyBuckets")
        );
    }

    #[test]
    fn among_several_the_action_named_after_the_operation_is_taken() {
        assert_eq!(
            s3().action_for("GetObject", None).as_deref(),
            Some("GetObject")
        );
    }

    #[test]
    fn no_action_is_picked_when_none_stands_out() {
        assert_eq!(s3().action_for("ListObjects", None), None);
        assert_eq!(s3().action_for("Elsewhere", None), None);
        assert_eq!(s3().action_for("Unknown", None), None);
    }

    #[test]
    fn the_models_own_action_name_wins_when_the_service_has_it() {
        assert_eq!(
            s3().action_for("ListObjects", Some("ListBucket"))
                .as_deref(),
            Some("ListBucket")
        );
        assert_eq!(s3().action_for("ListObjects", Some("NoSuchAction")), None);
    }

    #[test]
    fn resource_types_and_arn_formats_are_read() {
        assert_eq!(s3().resource_types("ListBucket"), ["bucket"]);
        assert!(s3().resource_types("ListAllMyBuckets").is_empty());
        assert_eq!(
            s3().arn_formats("bucket").unwrap(),
            ["arn:${Partition}:s3:::${BucketName}"]
        );
        assert!(s3().arn_formats("object").is_none());
    }
}
