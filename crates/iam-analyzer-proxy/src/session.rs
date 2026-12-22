//! Role sessions: the temporary credentials the proxy issues for
//! `AssumeRole`, and who they stand for.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use iam_analyzer::NamedPolicy;
use iam_analyzer_resolve::Caller;
use secrecy::{ExposeSecret, SecretString};

use crate::credentials::UpstreamCredentials;
use crate::role::Role;

/// One role session and its temporary credentials.
///
/// > These temporary credentials consist of an access key ID, a secret
/// > access key, and a security token.
///
/// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
#[derive(Debug)]
pub(crate) struct RoleSession {
    access_key_id: String,
    secret_access_key: SecretString,
    session_token: SecretString,
    expiration: SystemTime,
    arn: String,
    user_id: String,
    role_arn: String,
    caller: Caller,
    inline_policy: Option<NamedPolicy>,
    policy_arns: Vec<String>,
}

impl RoleSession {
    const BASE32: &'static [u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const BASE64: &'static [u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// Start a session of `role` that ends `duration` after `now`, with new
    /// random credentials. `inline_policy` and `policy_arns` are the
    /// session policies passed to `AssumeRole`.
    pub(crate) fn start(
        role: &Role,
        session_name: &str,
        duration: Duration,
        now: SystemTime,
        inline_policy: Option<NamedPolicy>,
        policy_arns: Vec<String>,
    ) -> Result<Self, String> {
        Ok(Self {
            // The proxy's own format, shaped like AWS's examples
            // (`ASIAIOSFODNN7EXAMPLE`); AWS documents no format for them.
            access_key_id: format!("ASIA{}", Self::random_text(16, Self::BASE32)?),
            secret_access_key: Self::random_text(40, Self::BASE64)?.into(),
            session_token: Self::random_text(256, Self::BASE64)?.into(),
            expiration: now
                .checked_add(duration)
                .ok_or("the session would end too far in the future")?,
            arn: role.session_arn(session_name),
            // The Policy Variables reference gives `aws:userid` of an
            // assumed role as:
            //
            // > role-id:caller-specified-role-name
            //
            // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html
            user_id: format!("{}:{session_name}", role.id()),
            role_arn: role.arn().to_string(),
            caller: role.caller().clone(),
            inline_policy,
            policy_arns,
        })
    }

    /// `length` random characters of an alphabet whose size divides 256,
    /// so every character is equally likely.
    fn random_text(length: usize, alphabet: &[u8]) -> Result<String, String> {
        let mut bytes = vec![0u8; length];
        getrandom::fill(&mut bytes).map_err(|e| format!("no random bytes: {e}"))?;
        bytes
            .iter()
            .map(|byte| {
                let character = alphabet.iter().cycle().nth(usize::from(*byte))?;
                Some(char::from(*character))
            })
            .collect::<Option<String>>()
            .ok_or_else(|| "no characters to choose from".to_string())
    }

    /// The temporary access key ID.
    pub(crate) fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The temporary secret access key.
    pub(crate) fn secret_access_key(&self) -> &str {
        self.secret_access_key.expose_secret()
    }

    /// The session token.
    pub(crate) fn session_token(&self) -> &str {
        self.session_token.expose_secret()
    }

    /// Whether `token` is this session's token.
    pub(crate) fn has_token(&self, token: &str) -> bool {
        let (ours, theirs) = (self.session_token().as_bytes(), token.as_bytes());
        // Compared without stopping at the first difference.
        ours.len() == theirs.len()
            && ours
                .iter()
                .zip(theirs)
                .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                == 0
    }

    /// When the credentials stop working.
    pub(crate) fn expiration(&self) -> SystemTime {
        self.expiration
    }

    /// Whether the credentials have stopped working at `now`.
    pub(crate) fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.expiration
    }

    /// The session's ARN: `arn:aws:sts::account:assumed-role/role/session`.
    pub(crate) fn arn(&self) -> &str {
        &self.arn
    }

    /// The session's `aws:userid`: `role-id:session-name`.
    pub(crate) fn user_id(&self) -> &str {
        &self.user_id
    }

    /// The ARN of the role that was assumed.
    pub(crate) fn role_arn(&self) -> &str {
        &self.role_arn
    }

    /// The role's partition and account.
    pub(crate) fn caller(&self) -> &Caller {
        &self.caller
    }

    /// The inline session policy passed to `AssumeRole`, if any.
    pub(crate) fn inline_policy(&self) -> Option<&NamedPolicy> {
        self.inline_policy.as_ref()
    }

    /// The managed session policies passed to `AssumeRole`.
    pub(crate) fn policy_arns(&self) -> &[String] {
        &self.policy_arns
    }

    /// The session's keys as signing credentials, for calls the proxy
    /// makes on its behalf (see [`Upstream::call`](crate::Upstream::call)).
    pub(crate) fn signing_credentials(&self) -> UpstreamCredentials {
        UpstreamCredentials::from_keys(&self.access_key_id, self.secret_access_key.clone())
    }
}

/// The sessions the proxy has issued credentials for, by access key ID.
/// They live in memory: a restart of the proxy ends every session.
#[derive(Debug, Default)]
pub(crate) struct SessionStore {
    sessions: Mutex<HashMap<String, Arc<RoleSession>>>,
}

impl SessionStore {
    /// How long an expired session is remembered, so its credentials are
    /// answered with "expired" and not "unknown".
    const REMEMBER_EXPIRED: Duration = Duration::from_secs(3600);

    /// Remember a session, and forget those that expired long ago.
    pub(crate) fn insert(&self, session: RoleSession, now: SystemTime) -> Arc<RoleSession> {
        let session = Arc::new(session);
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, known| {
            !known.is_expired(now.checked_sub(Self::REMEMBER_EXPIRED).unwrap_or(now))
        });
        sessions.insert(session.access_key_id.clone(), Arc::clone(&session));
        session
    }

    /// The session that owns an access key.
    pub(crate) fn get(&self, access_key_id: &str) -> Option<Arc<RoleSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(access_key_id)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iam_analyzer::PolicySet;
    use iam_analyzer::config::PolicyLoader;

    fn role() -> Role {
        let trust = PolicyLoader::new()
            .parse(
                "trust",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                    "Principal":{"AWS":"arn:aws:iam::123456789012:root"},
                    "Action":"sts:AssumeRole"}]}"#,
            )
            .unwrap();
        Role::new(
            "arn:aws:iam::123456789012:role/service/app",
            Some("AROAEXAMPLE".to_string()),
            None,
            trust,
            PolicySet::default(),
        )
        .unwrap()
    }

    fn session(now: SystemTime) -> RoleSession {
        RoleSession::start(
            &role(),
            "ci",
            Duration::from_secs(900),
            now,
            None,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn a_session_is_named_after_the_role_without_its_path() {
        let session = session(SystemTime::now());
        assert_eq!(
            session.arn(),
            "arn:aws:sts::123456789012:assumed-role/app/ci"
        );
        assert_eq!(session.user_id(), "AROAEXAMPLE:ci");
        assert_eq!(
            session.role_arn(),
            "arn:aws:iam::123456789012:role/service/app"
        );
    }

    #[test]
    fn credentials_are_random_and_well_formed() {
        let (a, b) = (session(SystemTime::now()), session(SystemTime::now()));
        assert!(a.access_key_id().starts_with("ASIA"));
        assert_eq!(a.access_key_id().len(), 20);
        assert_eq!(a.secret_access_key().len(), 40);
        assert_ne!(a.access_key_id(), b.access_key_id());
        assert_ne!(a.secret_access_key(), b.secret_access_key());
        assert!(a.has_token(a.session_token()));
        assert!(!a.has_token(b.session_token()));
        assert!(!a.has_token(""));
    }

    #[test]
    fn debug_output_has_no_secret() {
        let session = session(SystemTime::now());
        let debug = format!("{session:?}");
        assert!(!debug.contains(session.secret_access_key()));
        assert!(!debug.contains(session.session_token()));
    }

    #[test]
    fn a_session_expires_after_its_duration() {
        let start = SystemTime::now();
        let session = session(start);
        assert!(!session.is_expired(start + Duration::from_secs(899)));
        assert!(session.is_expired(start + Duration::from_secs(900)));
    }

    #[test]
    fn the_store_forgets_sessions_long_after_they_expire() {
        let start = SystemTime::now();
        let store = SessionStore::default();
        let first = store.insert(session(start), start);
        assert!(store.get(first.access_key_id()).is_some());
        // Still known just after it expired, so it can be told it expired.
        let later = start + Duration::from_secs(1000);
        store.insert(session(later), later);
        assert!(store.get(first.access_key_id()).is_some());
        let much_later = start + Duration::from_secs(900 + 3601);
        store.insert(session(much_later), much_later);
        assert!(store.get(first.access_key_id()).is_none());
    }
}
