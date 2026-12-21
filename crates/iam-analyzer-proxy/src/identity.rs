//! The callers the proxy knows.

use std::collections::HashMap;
use std::path::Path;

use iam_analyzer::policy::ValidationIssue;
use iam_analyzer::{Arn, NamedPolicy, Policy, PolicySet};
use iam_analyzer_resolve::Caller;

use crate::config::{IdentityConfig, ProxyConfig};
use crate::error::ProxyError;

/// One access key with the principal and policies it stands for.
pub struct Identity {
    access_key_id: String,
    secret_access_key: String,
    principal_arn: String,
    caller: Caller,
    policies: PolicySet,
}

impl std::fmt::Debug for Identity {
    /// The secret access key is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("access_key_id", &self.access_key_id)
            .field("principal_arn", &self.principal_arn)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Build an identity from its configuration, loading its policy files.
    pub fn load(config: &IdentityConfig, base_dir: &Path) -> Result<Self, ProxyError> {
        let invalid = |message: String| ProxyError::Config {
            path: base_dir.to_path_buf(),
            message,
        };
        let arn = Arn::parse(&config.principal_arn)
            .map_err(|e| invalid(format!("principal_arn '{}': {e}", config.principal_arn)))?;
        let partition = arn.known_partition().ok_or_else(|| {
            invalid(format!(
                "principal_arn '{}': unknown partition",
                config.principal_arn
            ))
        })?;
        let account = arn.account_id().ok_or_else(|| {
            invalid(format!(
                "principal_arn '{}': no account ID",
                config.principal_arn
            ))
        })?;
        if config.access_key_id.is_empty() || config.secret_access_key.is_empty() {
            return Err(invalid(format!(
                "identity '{}' needs an access_key_id and a secret_access_key",
                config.principal_arn
            )));
        }

        let load_all = |paths: &[std::path::PathBuf]| -> Result<Vec<NamedPolicy>, ProxyError> {
            paths
                .iter()
                .map(|p| Self::load_policy(&base_dir.join(p)))
                .collect()
        };
        Ok(Self {
            access_key_id: config.access_key_id.clone(),
            secret_access_key: config.secret_access_key.clone(),
            principal_arn: config.principal_arn.clone(),
            caller: Caller::new(partition, account),
            policies: PolicySet {
                identity_policies: load_all(&config.identity_policies)?,
                permission_boundaries: load_all(&config.permission_boundaries)?,
                session_policies: load_all(&config.session_policies)?,
                ..Default::default()
            },
        })
    }

    /// Read one policy file and reject it if validation finds errors, as the
    /// `iam-analyzer` CLI does.
    fn load_policy(path: &Path) -> Result<NamedPolicy, ProxyError> {
        let text = std::fs::read_to_string(path).map_err(|source| ProxyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let invalid = |message: String| ProxyError::Policy {
            path: path.to_path_buf(),
            message,
        };
        let policy: Policy = serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?;
        let issues = policy.validate();
        if ValidationIssue::has_errors(&issues) {
            let messages: Vec<String> = issues.iter().map(ToString::to_string).collect();
            return Err(invalid(messages.join("; ")));
        }
        Ok(NamedPolicy::new(path.display().to_string(), policy))
    }

    /// The access key ID.
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The secret access key, for signature verification only.
    pub(crate) fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }

    /// The principal's ARN.
    pub fn principal_arn(&self) -> &str {
        &self.principal_arn
    }

    /// The principal's partition and account.
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    /// The policies that apply to the principal.
    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }
}

/// Every configured identity, by access key ID.
#[derive(Debug, Default)]
pub struct IdentityStore {
    identities: HashMap<String, Identity>,
}

impl IdentityStore {
    /// Load every identity in the configuration.
    pub fn load(config: &ProxyConfig) -> Result<Self, ProxyError> {
        let mut identities = HashMap::new();
        for identity in &config.identities {
            let loaded = Identity::load(identity, &config.base_dir)?;
            if identities
                .insert(identity.access_key_id.clone(), loaded)
                .is_some()
            {
                return Err(ProxyError::Config {
                    path: config.base_dir.clone(),
                    message: format!("access key '{}' is listed twice", identity.access_key_id),
                });
            }
        }
        Ok(Self { identities })
    }

    /// The identity that owns an access key.
    pub fn get(&self, access_key_id: &str) -> Option<&Identity> {
        self.identities.get(access_key_id)
    }

    /// Number of identities.
    pub fn len(&self) -> usize {
        self.identities.len()
    }

    /// True if no identity is configured.
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }
}
