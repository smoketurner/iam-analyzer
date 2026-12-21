//! The callers the proxy knows.

use std::collections::HashMap;
use std::path::Path;

use std::cell::RefCell;

use iam_analyzer::config::{
    ContextFile, LoadEvent, OrganizationConfig, PolicyLoader, PrincipalContextFile,
};
use iam_analyzer::{Arn, PolicySet};
use iam_analyzer_resolve::Caller;
use secrecy::{ExposeSecret, SecretString};

use crate::config::{IdentityConfig, ProxyConfig};
use crate::credentials::UpstreamCredentials;
use crate::error::ProxyError;

/// One access key with the principal and policies it stands for.
#[derive(Debug)]
pub struct Identity {
    access_key_id: String,
    secret_access_key: SecretString,
    principal_arn: String,
    caller: Caller,
    policies: PolicySet,
    principal_context: Option<PrincipalContextFile>,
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
        if config.access_key_id.is_empty() || config.secret_access_key.expose_secret().is_empty() {
            return Err(invalid(format!(
                "identity '{}' needs an access_key_id and a secret_access_key",
                config.principal_arn
            )));
        }

        // Policy and context files are loaded by the same code as the
        // iam-analyzer CLI. Validation issues are kept so a failed load can
        // say what was wrong.
        let issues = RefCell::new(Vec::new());
        let loader = PolicyLoader::new().with_observer(|event| {
            if let LoadEvent::Issue { policy, issue } = event {
                issues.borrow_mut().push(format!("{policy}: {issue}"));
            }
        });
        let failed = |error: iam_analyzer::Error| {
            let details = issues.borrow().join("; ");
            ProxyError::Policy {
                path: base_dir.to_path_buf(),
                message: if details.is_empty() {
                    error.to_string()
                } else {
                    format!("{error} ({details})")
                },
            }
        };

        let mut policies = PolicySet {
            identity_policies: loader
                .load_all(&config.identity_policies, base_dir)
                .map_err(failed)?,
            permission_boundaries: loader
                .load_all(&config.permission_boundaries, base_dir)
                .map_err(failed)?,
            session_policies: loader
                .load_all(&config.session_policies, base_dir)
                .map_err(failed)?,
            ..Default::default()
        };
        if let Some(path) = &config.organization_config {
            OrganizationConfig::load_into(base_dir.join(path), &loader, &mut policies)
                .map_err(failed)?;
        }
        let principal_context = config
            .principal_context
            .as_ref()
            .map(|path| PrincipalContextFile::load(base_dir.join(path)))
            .transpose()
            .map_err(failed)?;

        Ok(Self {
            access_key_id: config.access_key_id.clone(),
            secret_access_key: config.secret_access_key.clone(),
            principal_arn: config.principal_arn.clone(),
            caller: Caller::new(partition, account),
            policies,
            principal_context,
        })
    }

    /// The access key ID.
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The secret access key, for signature verification only.
    pub(crate) fn secret_access_key(&self) -> &str {
        self.secret_access_key.expose_secret()
    }

    /// The identity's own keys as signing credentials, for calls the proxy
    /// makes on its behalf (see [`Upstream::call`](crate::Upstream::call)).
    pub fn signing_credentials(&self) -> UpstreamCredentials {
        UpstreamCredentials::from_keys(&self.access_key_id, self.secret_access_key.clone())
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

    /// The principal context file, if one is configured.
    pub fn principal_context(&self) -> Option<&PrincipalContextFile> {
        self.principal_context.as_ref()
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
