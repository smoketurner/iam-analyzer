//! Organization configuration file parsing.
//!
//! Provides types for loading SCP and RCP hierarchies from a single YAML file
//! instead of multiple CLI flags.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::policy_loader::{HierarchyKind, LoadEvent, PolicyLoader};
use crate::error::{Error, Result};
use crate::eval::{OrganizationHierarchy, OuPolicySet, PolicySet};

/// Configuration for organization policies loaded from YAML.
///
/// The hierarchy represents the path from organization root to the principal's account.
/// AWS SCPs use AND logic between levels (every level must allow) but OR logic
/// within a level (any policy at a level can provide the allow).
#[derive(Debug, Deserialize, Default)]
pub struct OrganizationConfig {
    /// SCP hierarchy configuration
    #[serde(default)]
    pub(crate) scp_hierarchy: Option<HierarchyConfig>,

    /// RCP hierarchy configuration
    #[serde(default)]
    pub(crate) rcp_hierarchy: Option<HierarchyConfig>,
}

/// Hierarchy configuration for SCP or RCP.
#[derive(Debug, Deserialize, Default)]
pub(crate) struct HierarchyConfig {
    /// Policies at organization root level (list of file paths)
    #[serde(default)]
    pub(crate) root: Vec<String>,

    /// OU-level policies (ordered from root to account)
    #[serde(default)]
    pub(crate) ous: Vec<OuConfig>,

    /// Policies at account level (list of file paths)
    #[serde(default)]
    pub(crate) account: Vec<String>,
}

/// Configuration for a single OU in the hierarchy.
#[derive(Debug, Deserialize)]
pub(crate) struct OuConfig {
    /// OU identifier (e.g., "ou-xxxx-xxxxxxxx")
    /// Used for clearer error messages
    pub(crate) id: String,

    /// Human-readable OU name (optional)
    #[serde(default)]
    pub(crate) name: Option<String>,

    /// Policies attached to this OU (list of file paths)
    pub(crate) policies: Vec<String>,
}

impl OrganizationConfig {
    /// Load organization config from a YAML file.
    pub fn load(config_path: impl AsRef<Path>) -> Result<Self> {
        let config_path = config_path.as_ref();
        let content = fs::read_to_string(config_path).map_err(|e| Error::FileRead {
            path: config_path.display().to_string(),
            source: e,
        })?;

        serde_saphyr::from_str(&content).map_err(|e| {
            Error::Other(format!(
                "Failed to parse organization config '{}': {}",
                config_path.display(),
                e
            ))
        })
    }

    /// Build the (SCP hierarchy, RCP hierarchy) this config describes - each
    /// is an Option since it may not be present. Policy paths are relative to
    /// the directory of `config_path`.
    pub fn build_hierarchies(
        &self,
        config_path: impl AsRef<Path>,
        loader: &PolicyLoader<'_>,
    ) -> Result<(Option<OrganizationHierarchy>, Option<OrganizationHierarchy>)> {
        let base_dir = config_path.as_ref().parent().unwrap_or(Path::new("."));

        let scp_hierarchy = match &self.scp_hierarchy {
            Some(config) => {
                loader.emit(LoadEvent::Hierarchy(HierarchyKind::Scp));
                Some(config.build(base_dir, loader)?)
            }
            None => None,
        };

        let rcp_hierarchy = match &self.rcp_hierarchy {
            Some(config) => {
                loader.emit(LoadEvent::Hierarchy(HierarchyKind::Rcp));
                Some(config.build(base_dir, loader)?)
            }
            None => None,
        };

        Ok((scp_hierarchy, rcp_hierarchy))
    }

    /// Load the config at `config_path` and put its hierarchies into
    /// `policies`. A hierarchy with no policies is left unset.
    pub fn load_into(
        config_path: impl AsRef<Path>,
        loader: &PolicyLoader<'_>,
        policies: &mut PolicySet,
    ) -> Result<()> {
        let config_path = config_path.as_ref();
        let (scp_hierarchy, rcp_hierarchy) =
            Self::load(config_path)?.build_hierarchies(config_path, loader)?;
        if let Some(hierarchy) = scp_hierarchy.filter(|h| !h.is_empty()) {
            policies.scp_hierarchy = Some(hierarchy);
        }
        if let Some(hierarchy) = rcp_hierarchy.filter(|h| !h.is_empty()) {
            policies.rcp_hierarchy = Some(hierarchy);
        }
        Ok(())
    }
}

impl HierarchyConfig {
    /// Build the organization hierarchy this config describes.
    pub(crate) fn build(
        &self,
        base_dir: &Path,
        loader: &PolicyLoader<'_>,
    ) -> Result<OrganizationHierarchy> {
        let mut hierarchy = OrganizationHierarchy::default();

        // Load root policies
        for path in &self.root {
            let full_path = Self::resolve_path(path, base_dir);
            loader.emit(LoadEvent::RootPolicy(&full_path));
            hierarchy.root_policies.push(loader.load(&full_path)?);
        }

        // Load OU policies
        for ou in &self.ous {
            loader.emit(LoadEvent::Ou(&ou.id));
            let mut ou_policies = Vec::new();
            for path in &ou.policies {
                let full_path = Self::resolve_path(path, base_dir);
                loader.emit(LoadEvent::OuPolicy(&full_path));
                ou_policies.push(loader.load(&full_path)?);
            }
            hierarchy.ou_policies.push(OuPolicySet {
                ou_id: ou.id.clone(),
                ou_name: ou.name.clone(),
                policies: ou_policies,
            });
        }

        // Load account policies
        for path in &self.account {
            let full_path = Self::resolve_path(path, base_dir);
            loader.emit(LoadEvent::AccountPolicy(&full_path));
            hierarchy.account_policies.push(loader.load(&full_path)?);
        }

        Ok(hierarchy)
    }

    /// Resolve a path relative to a base directory.
    fn resolve_path(path: &str, base_dir: &Path) -> PathBuf {
        let p = Path::new(path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_full_config() {
        let yaml = r#"
scp_hierarchy:
  root:
    - scp/root-policy.json
  ous:
    - id: ou-engineering
      name: Engineering
      policies:
        - scp/engineering.json
    - id: ou-web-tier
      name: Web Tier
      policies:
        - scp/web-tier.json
  account:
    - scp/account-policy.json

rcp_hierarchy:
  root: []
  ous: []
  account:
    - rcp/s3-restrict.json
"#;

        let config: OrganizationConfig = serde_saphyr::from_str(yaml).unwrap();

        // Check SCP hierarchy
        let scp = config.scp_hierarchy.unwrap();
        assert_eq!(scp.root.len(), 1);
        assert_eq!(scp.root[0], "scp/root-policy.json");
        assert_eq!(scp.ous.len(), 2);
        assert_eq!(scp.ous[0].id, "ou-engineering");
        assert_eq!(scp.ous[0].name, Some("Engineering".to_string()));
        assert_eq!(scp.ous[0].policies.len(), 1);
        assert_eq!(scp.ous[1].id, "ou-web-tier");
        assert_eq!(scp.account.len(), 1);

        // Check RCP hierarchy
        let rcp = config.rcp_hierarchy.unwrap();
        assert!(rcp.root.is_empty());
        assert!(rcp.ous.is_empty());
        assert_eq!(rcp.account.len(), 1);
    }

    #[test]
    fn test_parse_minimal_config() {
        let yaml = r#"
scp_hierarchy:
  root:
    - policy.json
"#;

        let config: OrganizationConfig = serde_saphyr::from_str(yaml).unwrap();

        let scp = config.scp_hierarchy.unwrap();
        assert_eq!(scp.root.len(), 1);
        assert!(scp.ous.is_empty());
        assert!(scp.account.is_empty());
        assert!(config.rcp_hierarchy.is_none());
    }

    #[test]
    fn test_parse_empty_config() {
        let yaml = "{}";
        let config: OrganizationConfig = serde_saphyr::from_str(yaml).unwrap();
        assert!(config.scp_hierarchy.is_none());
        assert!(config.rcp_hierarchy.is_none());
    }

    #[test]
    fn test_load_into_builds_hierarchies_from_fixture() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/organization")
            .join("example-org.yaml");
        let mut policies = PolicySet::default();
        OrganizationConfig::load_into(&path, &PolicyLoader::new(), &mut policies).unwrap();
        let scp = policies
            .scp_hierarchy
            .expect("fixture has an SCP hierarchy");
        assert!(scp.policies().count() > 0);
    }
}
