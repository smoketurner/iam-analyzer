//! Resource-side configuration: resource-based policies and resource
//! context for the resources a request names.

use std::path::Path;

use iam_analyzer::ArnPattern;
use iam_analyzer::NamedPolicy;
use iam_analyzer::config::{ContextFile, PolicyLoader, ResourceContextFile};

use crate::config::{ProxyConfig, ResourceConfig};
use crate::error::ProxyError;

/// The policies and context of the resources matching a set of ARN
/// patterns.
#[derive(Debug)]
pub(crate) struct ResourceEntry {
    patterns: Vec<ArnPattern>,
    policies: Vec<NamedPolicy>,
    context: Option<ResourceContextFile>,
}

impl ResourceEntry {
    /// Load the files an entry of the config names. Paths are relative to
    /// `base_dir`.
    pub(crate) fn load(
        config: &ResourceConfig,
        base_dir: &Path,
        loader: &PolicyLoader<'_>,
    ) -> Result<Self, iam_analyzer::Error> {
        let patterns = config
            .arns
            .iter()
            .map(|arn| ArnPattern::parse(arn))
            .collect::<Result<Vec<_>, _>>()?;
        if patterns.is_empty() {
            return Err(iam_analyzer::Error::Other(
                "a resources entry needs at least one ARN in 'arns'".to_string(),
            ));
        }
        Ok(Self {
            patterns,
            policies: loader.load_all(&config.resource_policies, base_dir)?,
            context: config
                .resource_context
                .as_ref()
                .map(|path| ResourceContextFile::load(base_dir.join(path)))
                .transpose()?,
        })
    }

    /// True if one of the entry's ARN patterns matches `resource`.
    pub(crate) fn matches(&self, resource: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.matches_str(resource))
    }

    /// The resource-based policies attached to the resource.
    pub(crate) fn policies(&self) -> &[NamedPolicy] {
        &self.policies
    }

    /// The resource's context file, if one is configured.
    pub(crate) fn context(&self) -> Option<&ResourceContextFile> {
        self.context.as_ref()
    }
}

/// Everything the proxy knows about resources and the endpoint requests
/// arrive through.
#[derive(Debug, Default)]
pub(crate) struct ResourceStore {
    entries: Vec<ResourceEntry>,
    vpc_endpoint_policies: Vec<NamedPolicy>,
}

impl ResourceStore {
    /// Load the resource entries and VPC endpoint policies of a config.
    pub(crate) fn load(config: &ProxyConfig) -> Result<Self, ProxyError> {
        let loader = PolicyLoader::new();
        let failed = |error: iam_analyzer::Error| ProxyError::Policy {
            path: config.base_dir.clone(),
            message: error.to_string(),
        };
        Ok(Self {
            entries: config
                .resources
                .iter()
                .map(|entry| ResourceEntry::load(entry, &config.base_dir, &loader))
                .collect::<Result<_, _>>()
                .map_err(failed)?,
            vpc_endpoint_policies: loader
                .load_all(&config.vpc_endpoint_policies, &config.base_dir)
                .map_err(failed)?,
        })
    }

    /// The entries whose ARN patterns match `resource`, in config order.
    pub(crate) fn matching<'a>(
        &'a self,
        resource: &'a str,
    ) -> impl Iterator<Item = &'a ResourceEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.matches(resource))
    }

    /// True if the config attaches a resource-based policy to `resource`.
    pub(crate) fn has_policies(&self, resource: &str) -> bool {
        self.matching(resource)
            .any(|entry| !entry.policies().is_empty())
    }

    /// The policies of the VPC endpoint the proxy stands for.
    pub(crate) fn vpc_endpoint_policies(&self) -> &[NamedPolicy] {
        &self.vpc_endpoint_policies
    }
}
