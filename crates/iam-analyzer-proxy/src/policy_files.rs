//! Loading the policy and context files a configuration names.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use iam_analyzer::config::{
    ContextFile, LoadEvent, OrganizationConfig, PolicyLoader, PrincipalContextFile,
};
use iam_analyzer::{NamedPolicy, PolicySet};

use crate::error::ProxyError;

/// The policy files of one principal, as its configuration lists them.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PrincipalFiles<'a> {
    /// Identity-based policy files.
    pub(crate) identity_policies: &'a [PathBuf],
    /// Permission boundary policy files.
    pub(crate) permission_boundaries: &'a [PathBuf],
    /// Session policy files.
    pub(crate) session_policies: &'a [PathBuf],
    /// Organization config (SCP and RCP hierarchies).
    pub(crate) organization_config: Option<&'a PathBuf>,
}

/// Loads policy and context files relative to the configuration's
/// directory, with the same code as the `iam-analyzer` CLI.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PolicyFiles<'a> {
    base_dir: &'a Path,
}

impl<'a> PolicyFiles<'a> {
    /// A loader for paths relative to `base_dir`.
    pub(crate) fn new(base_dir: &'a Path) -> Self {
        Self { base_dir }
    }

    /// Run `load` with a policy loader. Validation issues are kept so a
    /// failed load can say what was wrong.
    fn with_loader<T>(
        &self,
        load: impl FnOnce(&PolicyLoader<'_>) -> Result<T, iam_analyzer::Error>,
    ) -> Result<T, ProxyError> {
        let issues = RefCell::new(Vec::new());
        let loader = PolicyLoader::new().with_observer(|event| {
            if let LoadEvent::Issue { policy, issue } = event {
                issues.borrow_mut().push(format!("{policy}: {issue}"));
            }
        });
        load(&loader).map_err(|error| {
            let details = issues.borrow().join("; ");
            ProxyError::Policy {
                path: self.base_dir.to_path_buf(),
                message: if details.is_empty() {
                    error.to_string()
                } else {
                    format!("{error} ({details})")
                },
            }
        })
    }

    /// Load the policies of one principal.
    pub(crate) fn principal(&self, files: PrincipalFiles<'_>) -> Result<PolicySet, ProxyError> {
        self.with_loader(|loader| {
            let mut policies = PolicySet {
                identity_policies: loader.load_all(files.identity_policies, self.base_dir)?,
                permission_boundaries: loader
                    .load_all(files.permission_boundaries, self.base_dir)?,
                session_policies: files
                    .session_policies
                    .iter()
                    .map(|path| loader.load_session_policy(self.base_dir.join(path)))
                    .collect::<Result<_, _>>()?,
                ..Default::default()
            };
            if let Some(path) = files.organization_config {
                OrganizationConfig::load_into(self.base_dir.join(path), loader, &mut policies)?;
            }
            Ok(policies)
        })
    }

    /// Load one policy file.
    pub(crate) fn policy(&self, path: &Path) -> Result<NamedPolicy, ProxyError> {
        self.with_loader(|loader| loader.load(self.base_dir.join(path)))
    }

    /// Load a principal context file.
    pub(crate) fn principal_context(
        &self,
        path: &Path,
    ) -> Result<PrincipalContextFile, ProxyError> {
        self.with_loader(|_| PrincipalContextFile::load(self.base_dir.join(path)))
    }
}
