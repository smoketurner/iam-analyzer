//! Loading and validating policy files.

use std::fs;
use std::path::Path;

use crate::error::{Error, Result};
use crate::eval::NamedPolicy;
use crate::policy::{Policy, ValidationIssue};

/// Which organization hierarchy is being loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HierarchyKind {
    /// Service control policies.
    Scp,
    /// Resource control policies.
    Rcp,
}

/// Something a [`PolicyLoader`] did, reported to its observer so a caller
/// can log progress and validation issues.
#[derive(Debug, Clone, Copy)]
pub enum LoadEvent<'a> {
    /// An organization hierarchy is about to be loaded.
    Hierarchy(HierarchyKind),
    /// A policy at the organization root is about to be loaded.
    RootPolicy(&'a Path),
    /// The policies of this OU are about to be loaded.
    Ou(&'a str),
    /// A policy attached to an OU is about to be loaded.
    OuPolicy(&'a Path),
    /// A policy attached to the account is about to be loaded.
    AccountPolicy(&'a Path),
    /// A policy file was parsed.
    Parsed {
        /// The policy's name (its file name).
        name: &'a str,
        /// Number of statements in it.
        statements: usize,
    },
    /// Validation found a warning or an error in a policy.
    Issue {
        /// The policy's name (its file name).
        policy: &'a str,
        /// What was found.
        issue: &'a ValidationIssue,
    },
}

/// A callback that receives every [`LoadEvent`].
type Observer<'a> = Box<dyn Fn(LoadEvent<'_>) + 'a>;

/// Loads policies from JSON files and validates them.
///
/// A policy with validation errors is not returned. Warnings do not stop a
/// load; they are reported to the observer, if there is one.
#[derive(Default)]
pub struct PolicyLoader<'a> {
    observer: Option<Observer<'a>>,
}

impl std::fmt::Debug for PolicyLoader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyLoader")
            .field("observer", &self.observer.is_some())
            .finish()
    }
}

impl<'a> PolicyLoader<'a> {
    /// A loader that reports nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Call `observer` for every [`LoadEvent`].
    pub fn with_observer(mut self, observer: impl Fn(LoadEvent<'_>) + 'a) -> Self {
        self.observer = Some(Box::new(observer));
        self
    }

    /// Report an event to the observer.
    pub(crate) fn emit(&self, event: LoadEvent<'_>) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }

    /// Load a policy from a JSON file. The policy is named after the file.
    pub fn load(&self, path: impl AsRef<Path>) -> Result<NamedPolicy> {
        let (name, json) = Self::read(path.as_ref())?;
        self.parse(name, &json)
    }

    /// Load a session policy from a JSON file; see
    /// [`Policy::validate_session_policy`] for the extra rule it must meet.
    pub fn load_session_policy(&self, path: impl AsRef<Path>) -> Result<NamedPolicy> {
        let (name, json) = Self::read(path.as_ref())?;
        self.parse_session_policy(name, &json)
    }

    /// Read a policy file: the policy's name and its JSON.
    fn read(path: &Path) -> Result<(String, String)> {
        let content = fs::read_to_string(path).map_err(|e| Error::FileRead {
            path: path.display().to_string(),
            source: e,
        })?;

        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        Ok((name, content))
    }

    /// Parse and validate policy JSON that did not come from a file, such
    /// as a policy read from a service. `name` identifies it in results.
    pub fn parse(&self, name: impl Into<String>, json: &str) -> Result<NamedPolicy> {
        self.parse_with(name.into(), json, Policy::validate)
    }

    /// Like [`parse`](Self::parse), for a session policy.
    pub fn parse_session_policy(&self, name: impl Into<String>, json: &str) -> Result<NamedPolicy> {
        self.parse_with(name.into(), json, Policy::validate_session_policy)
    }

    fn parse_with(
        &self,
        name: String,
        json: &str,
        validate: impl FnOnce(&Policy) -> Vec<ValidationIssue>,
    ) -> Result<NamedPolicy> {
        let policy: Policy = serde_json::from_str(json)?;
        self.emit(LoadEvent::Parsed {
            name: &name,
            statements: policy.statement.len(),
        });

        let issues = validate(&policy);
        for issue in &issues {
            self.emit(LoadEvent::Issue {
                policy: &name,
                issue,
            });
        }
        if ValidationIssue::has_errors(&issues) {
            return Err(Error::Other(format!(
                "Policy '{}' has validation errors",
                name
            )));
        }

        Ok(NamedPolicy::new(name, policy))
    }

    /// Load several policies, resolving relative paths against `base_dir`.
    pub fn load_all<P: AsRef<Path>>(
        &self,
        paths: &[P],
        base_dir: &Path,
    ) -> Result<Vec<NamedPolicy>> {
        paths
            .iter()
            .map(|path| self.load(base_dir.join(path)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    #[test]
    fn loads_a_policy_named_after_its_file() {
        let events = RefCell::new(Vec::new());
        let loader = PolicyLoader::new().with_observer(|event| {
            if let LoadEvent::Parsed { name, statements } = event {
                events.borrow_mut().push((name.to_string(), statements));
            }
        });
        let policy = loader.load(fixture("identity/allow-s3-full.json")).unwrap();
        assert_eq!(policy.name, "allow-s3-full.json");
        assert_eq!(events.borrow().len(), 1);
        assert_eq!(events.borrow()[0].0, "allow-s3-full.json");
    }

    #[test]
    fn missing_file_is_a_read_error() {
        let error = PolicyLoader::new()
            .load(fixture("no-such.json"))
            .unwrap_err();
        assert!(matches!(error, Error::FileRead { .. }));
    }
}
