//! IAM roles a caller can assume.
//!
//! A role listed in the configuration is used as listed. Any other role is
//! read from the upstream's IAM service (see [`crate::IamReader`]).

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;
use std::sync::Arc;

use iam_analyzer::{Arn, NamedPolicy, PolicySet};
use iam_analyzer_resolve::Caller;

use crate::config::{ProxyConfig, RoleConfig};
use crate::error::ProxyError;
use crate::policy_files::{PolicyFiles, PrincipalFiles};

/// A role: who may assume it and what its sessions may do.
#[derive(Debug, Clone)]
pub struct Role {
    arn: String,
    name: String,
    id: String,
    caller: Caller,
    max_session_duration: u64,
    trust_policy: NamedPolicy,
    policies: PolicySet,
}

impl Role {
    /// The session duration when a request names none, and the longest
    /// session of a role that sets no maximum, in seconds.
    ///
    /// AssumeRole, `DurationSeconds`:
    ///
    /// > By default, the value is set to 3600 seconds.
    ///
    /// > The maximum session duration setting can have a value from 1 hour
    /// > to 12 hours.
    ///
    /// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
    pub const DEFAULT_SESSION_DURATION: u64 = 3600;

    /// A role from its parts. `arn` must be an IAM role ARN.
    pub fn new(
        arn: &str,
        id: Option<String>,
        max_session_duration: Option<u64>,
        trust_policy: NamedPolicy,
        policies: PolicySet,
    ) -> Result<Self, String> {
        let parsed = Arn::parse(arn).map_err(|e| e.to_string())?;
        let name = Self::name_of(arn).ok_or("not an IAM role ARN")?;
        let partition = parsed.known_partition().ok_or("unknown partition")?;
        let account = parsed.account_id().ok_or("no account ID")?;
        Ok(Self {
            arn: arn.to_string(),
            name: name.to_string(),
            id: id.unwrap_or_else(|| Self::made_up_id(arn)),
            caller: Caller::new(partition, account),
            max_session_duration: max_session_duration.unwrap_or(Self::DEFAULT_SESSION_DURATION),
            trust_policy,
            policies,
        })
    }

    /// Build a role from its configuration, loading its policy files.
    pub fn load(config: &RoleConfig, base_dir: &Path) -> Result<Self, ProxyError> {
        let files = PolicyFiles::new(base_dir);
        let policies = files.principal(PrincipalFiles {
            identity_policies: &config.identity_policies,
            permission_boundaries: &config.permission_boundaries,
            session_policies: &[],
            organization_config: config.organization_config.as_ref(),
        })?;
        let trust_policy = files.policy(&config.trust_policy)?;
        Self::new(
            &config.arn,
            config.role_id.clone(),
            config.max_session_duration,
            trust_policy,
            policies,
        )
        .map_err(|message| ProxyError::Config {
            path: base_dir.to_path_buf(),
            message: format!("role '{}': {message}", config.arn),
        })
    }

    /// The role name in a role ARN: the part after the path.
    /// `arn:aws:iam::123456789012:role/service/app` names the role `app`.
    pub fn name_of(arn: &str) -> Option<&str> {
        let mut parts = arn.splitn(6, ':');
        let resource = match (parts.next(), parts.nth(1), parts.nth(2)) {
            (Some("arn"), Some("iam"), Some(resource)) => resource,
            _ => return None,
        };
        let name = resource.strip_prefix("role/")?.rsplit('/').next()?;
        (!name.is_empty() && !name.contains(['*', '?'])).then_some(name)
    }

    /// ASSUMPTION, not AWS behavior: a role whose configuration gives no
    /// `role_id` gets a made-up one, stable for the role's ARN, because the
    /// proxy does not know the role's real unique ID.
    fn made_up_id(arn: &str) -> String {
        let mut hasher = DefaultHasher::new();
        arn.hash(&mut hasher);
        format!("AROA{:016X}", hasher.finish())
    }

    /// The role's ARN.
    pub fn arn(&self) -> &str {
        &self.arn
    }

    /// The role's name, without its path.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The role's unique ID, the first half of its sessions' `aws:userid`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The role's partition and account.
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    /// The longest session the role allows, in seconds.
    pub fn max_session_duration(&self) -> u64 {
        self.max_session_duration
    }

    /// The trust policy: the role's resource-based policy.
    pub fn trust_policy(&self) -> &NamedPolicy {
        &self.trust_policy
    }

    /// The policies that apply to the role's sessions.
    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }

    /// The ARN of a session of this role.
    ///
    /// AssumeRole's sample response, for the role
    /// `arn:aws:iam::123456789012:role/demo` and the session name `TestAR`:
    ///
    /// > `<Arn>arn:aws:sts::123456789012:assumed-role/demo/TestAR</Arn>`
    ///
    /// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
    pub fn session_arn(&self, session_name: &str) -> String {
        format!(
            "arn:{}:sts::{}:assumed-role/{}/{session_name}",
            self.caller.partition(),
            self.caller.account_id(),
            self.name
        )
    }
}

/// The roles listed in the configuration, by ARN.
#[derive(Debug, Default)]
pub struct RoleStore {
    roles: HashMap<String, Arc<Role>>,
}

impl RoleStore {
    /// Load every role in the configuration.
    pub fn load(config: &ProxyConfig) -> Result<Self, ProxyError> {
        let mut roles = HashMap::new();
        for role in &config.roles {
            let loaded = Arc::new(Role::load(role, &config.base_dir)?);
            if roles.insert(role.arn.clone(), loaded).is_some() {
                return Err(ProxyError::Config {
                    path: config.base_dir.clone(),
                    message: format!("role '{}' is listed twice", role.arn),
                });
            }
        }
        Ok(Self { roles })
    }

    /// The configured role with this ARN.
    pub fn get(&self, arn: &str) -> Option<Arc<Role>> {
        self.roles.get(arn).cloned()
    }

    /// Number of configured roles.
    pub fn len(&self) -> usize {
        self.roles.len()
    }

    /// True if no role is configured.
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_role_name_is_the_part_after_the_path() {
        assert_eq!(
            Role::name_of("arn:aws:iam::123456789012:role/app"),
            Some("app")
        );
        assert_eq!(
            Role::name_of("arn:aws:iam::123456789012:role/service/team/app"),
            Some("app")
        );
        assert_eq!(Role::name_of("arn:aws:iam::123456789012:user/app"), None);
        assert_eq!(Role::name_of("arn:aws:iam::123456789012:role/*"), None);
        assert_eq!(Role::name_of("arn:aws:s3:::role/app"), None);
        assert_eq!(Role::name_of("*"), None);
    }
}
