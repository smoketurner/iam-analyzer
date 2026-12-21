//! Credentials the proxy signs upstream requests with.

use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::ProxyError;

/// Where the upstream credentials come from.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum UpstreamCredentialsConfig {
    /// A shared credentials file.
    File(CredentialsFileConfig),
    /// Keys written in the proxy config.
    Static(StaticCredentialsConfig),
}

/// A shared credentials file, in the format the AWS CLI and SDKs read:
///
/// > \[default\]
/// > aws_access_key_id=AKIAIOSFODNN7EXAMPLE
/// > aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
///
/// <https://docs.aws.amazon.com/sdkref/latest/guide/file-format.html>
///
/// AWS Emulator writes one, with new keys, each time it starts. The file is
/// read once, when the proxy starts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialsFileConfig {
    /// Path of the file, relative to the proxy config.
    pub file: PathBuf,
    /// Profile to read. Defaults to `default`.
    #[serde(default)]
    pub profile: Option<String>,
}

/// Keys written in the proxy config.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticCredentialsConfig {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    #[serde(default)]
    pub session_token: Option<SecretString>,
}

/// The key pair upstream requests are signed with.
///
/// The secret key and session token are held as [`SecretString`]s: redacted
/// in debug output and zeroized when dropped.
#[derive(Debug, Clone)]
pub struct UpstreamCredentials {
    access_key_id: String,
    secret_access_key: SecretString,
    session_token: Option<SecretString>,
}

impl UpstreamCredentials {
    /// Load the credentials a config describes. File paths are relative to
    /// `base_dir`.
    pub fn load(config: &UpstreamCredentialsConfig, base_dir: &Path) -> Result<Self, ProxyError> {
        match config {
            UpstreamCredentialsConfig::Static(keys) => Ok(Self {
                access_key_id: keys.access_key_id.clone(),
                secret_access_key: keys.secret_access_key.clone(),
                session_token: keys.session_token.clone(),
            }),
            UpstreamCredentialsConfig::File(file) => {
                Self::from_file(&base_dir.join(&file.file), file.profile.as_deref())
            }
        }
    }

    /// Credentials made of an access key ID and its secret key.
    pub fn from_keys(access_key_id: &str, secret_access_key: SecretString) -> Self {
        Self {
            access_key_id: access_key_id.to_string(),
            secret_access_key,
            session_token: None,
        }
    }

    /// Read `profile` (`default` when `None`) from the shared credentials
    /// file at `path`.
    pub fn from_file(path: &Path, profile: Option<&str>) -> Result<Self, ProxyError> {
        let text =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| ProxyError::Read {
                    path: path.to_path_buf(),
                    source,
                })?,
            );
        Self::from_shared_file(&text, profile.unwrap_or("default")).map_err(|message| {
            ProxyError::Config {
                path: path.to_path_buf(),
                message,
            }
        })
    }

    /// Read one profile of a shared credentials file.
    fn from_shared_file(text: &str, profile: &str) -> Result<Self, String> {
        let mut in_profile = false;
        let mut access_key_id = None;
        let mut secret_access_key = None;
        let mut session_token = None;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                in_profile = name.trim() == profile;
                continue;
            }
            if !in_profile {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim();
                match key.trim() {
                    "aws_access_key_id" => access_key_id = Some(value.to_string()),
                    "aws_secret_access_key" => secret_access_key = Some(SecretString::from(value)),
                    "aws_session_token" => session_token = Some(SecretString::from(value)),
                    _ => {}
                }
            }
        }
        match (access_key_id, secret_access_key) {
            (Some(access_key_id), Some(secret_access_key)) => Ok(Self {
                access_key_id,
                secret_access_key,
                session_token,
            }),
            _ => Err(format!(
                "profile '{profile}' has no aws_access_key_id and aws_secret_access_key"
            )),
        }
    }

    /// The access key ID.
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The identity `aws-sigv4` signs with.
    pub(crate) fn signing_identity(&self) -> aws_credential_types::Credentials {
        aws_credential_types::Credentials::new(
            &self.access_key_id,
            self.secret_access_key.expose_secret(),
            self.session_token
                .as_ref()
                .map(|token| token.expose_secret().to_string()),
            None,
            "iam-analyzer-proxy",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "# written by a tool\n\
        [other]\n\
        aws_access_key_id = OTHER\n\
        aws_secret_access_key = other-secret\n\
        \n\
        [default]\n\
        aws_access_key_id = EMULATORKEY\n\
        aws_secret_access_key=secret/with=equals\n";

    #[test]
    fn reads_the_default_profile() {
        let credentials = UpstreamCredentials::from_shared_file(FILE, "default").unwrap();
        assert_eq!(credentials.access_key_id, "EMULATORKEY");
        assert_eq!(
            credentials.secret_access_key.expose_secret(),
            "secret/with=equals"
        );
        assert!(credentials.session_token.is_none());
    }

    #[test]
    fn reads_a_named_profile() {
        let credentials = UpstreamCredentials::from_shared_file(FILE, "other").unwrap();
        assert_eq!(credentials.access_key_id, "OTHER");
    }

    #[test]
    fn missing_profile_is_an_error() {
        assert!(UpstreamCredentials::from_shared_file(FILE, "nope").is_err());
    }

    #[test]
    fn debug_output_has_no_secret() {
        let credentials = UpstreamCredentials::from_shared_file(FILE, "default").unwrap();
        assert!(!format!("{credentials:?}").contains("secret/with"));
    }

    #[test]
    fn config_accepts_a_file_or_keys() {
        let file: UpstreamCredentialsConfig =
            serde_saphyr::from_str("file: emulator_credentials\n").unwrap();
        assert!(matches!(file, UpstreamCredentialsConfig::File(_)));
        let keys: UpstreamCredentialsConfig =
            serde_saphyr::from_str("access_key_id: a\nsecret_access_key: b\n").unwrap();
        assert!(matches!(keys, UpstreamCredentialsConfig::Static(_)));
    }
}
