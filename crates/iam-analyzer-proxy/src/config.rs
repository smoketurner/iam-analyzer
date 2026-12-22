//! The proxy's configuration file.

use std::path::{Path, PathBuf};

use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::credentials::UpstreamCredentialsConfig;
use crate::error::ProxyError;

/// The YAML configuration file.
///
/// ```yaml
/// upstream: http://localhost:4566
/// identities:
///   - access_key_id: AKIAIOSFODNN7EXAMPLE
///     secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
///     principal_arn: arn:aws:iam::123456789012:user/alice
///     identity_policies:
///       - policies/alice.json
/// ```
///
/// Policy paths are relative to the configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// Base URL of the AWS-compatible endpoint that allowed requests are
    /// forwarded to.
    pub upstream: String,

    /// PEM file of extra root certificates to trust when the upstream is
    /// HTTPS. Defaults to the `ca.pem` of a detected AWS Emulator (see
    /// `EmulatorFiles`).
    #[serde(default)]
    pub(crate) upstream_ca_bundle: Option<PathBuf>,

    /// Credentials to sign forwarded requests with, for an upstream that
    /// checks signatures against its own keys. Defaults to the credentials
    /// of a detected AWS Emulator; otherwise the client's signature is
    /// forwarded unchanged.
    #[serde(default)]
    pub(crate) upstream_credentials: Option<UpstreamCredentialsConfig>,

    /// The host clients use for path-style S3 requests, if S3
    /// virtual-hosted-style addressing (`<bucket>.<host>`) should be
    /// recognised. When unset, every S3 request is read as path-style.
    #[serde(default)]
    pub(crate) s3_endpoint_host: Option<String>,

    /// The value of `aws:SecureTransport` for every request. Defaults to
    /// `true`.
    ///
    /// ASSUMPTION, not AWS behavior: the proxy listens on plain HTTP but
    /// stands in for an AWS endpoint that clients reach over TLS, so policies
    /// that require TLS are not tripped by the local hop.
    #[serde(default = "ProxyConfig::default_secure_transport")]
    pub(crate) secure_transport: bool,

    /// Largest request body the proxy will buffer, in bytes.
    #[serde(default = "ProxyConfig::default_max_body_bytes")]
    pub(crate) max_body_bytes: usize,

    /// The callers the proxy knows, one per access key.
    pub(crate) identities: Vec<IdentityConfig>,

    /// Roles a caller can assume with `sts:AssumeRole`. A role that is not
    /// listed is read from the upstream's IAM service (see `fetch_roles`).
    #[serde(default)]
    pub(crate) roles: Vec<RoleConfig>,

    /// Read roles that are not listed under `roles`, and the managed
    /// session policies passed to `AssumeRole`, from the upstream's IAM
    /// service. On by default; turn it off for an upstream without IAM.
    #[serde(default = "ProxyConfig::default_fetch_roles")]
    pub(crate) fetch_roles: bool,

    /// Resource-based policies and resource context, by resource ARN.
    #[serde(default)]
    pub(crate) resources: Vec<ResourceConfig>,

    /// Read each resource's policy from the upstream before evaluating a
    /// request for it: the bucket policy of an S3 bucket, the `Policy`
    /// attribute of an SQS queue and the resource-based policy of a
    /// DynamoDB table or stream (see
    /// `PolicyFetcher`). A resource whose `resources`
    /// entry lists `resource_policies` uses those instead. Defaults to
    /// `true`; set it to `false` for an upstream that does not implement
    /// these operations, because a read that fails rejects the request.
    #[serde(default = "ProxyConfig::default_fetch_resource_policies")]
    pub(crate) fetch_resource_policies: bool,

    /// Policies of the VPC endpoint the proxy stands for. When set, every
    /// request is evaluated as arriving through that endpoint.
    #[serde(default)]
    pub(crate) vpc_endpoint_policies: Vec<PathBuf>,

    /// Directory that relative policy paths are resolved against.
    #[serde(skip)]
    pub(crate) base_dir: PathBuf,
}

/// One access key and the principal and policies it stands for.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityConfig {
    /// The access key ID clients sign with.
    pub(crate) access_key_id: String,
    /// The matching secret access key. Use test values, never real ones.
    /// Held as a secret: redacted in debug output and zeroized when dropped.
    pub(crate) secret_access_key: SecretString,
    /// The IAM principal the key belongs to.
    pub(crate) principal_arn: String,
    /// Identity-based policy files.
    #[serde(default)]
    pub(crate) identity_policies: Vec<PathBuf>,
    /// Permission boundary policy files.
    #[serde(default)]
    pub(crate) permission_boundaries: Vec<PathBuf>,
    /// Session policy files.
    #[serde(default)]
    pub(crate) session_policies: Vec<PathBuf>,
    /// Organization config (SCP and RCP hierarchies) for the principal's
    /// account, in the format of the CLI's `--organization-config`.
    #[serde(default)]
    pub(crate) organization_config: Option<PathBuf>,
    /// Principal context file (organization, tags and other principal
    /// condition keys), in the format of the CLI's `--principal-context`.
    /// `principal_arn` above takes precedence over the file's `arn`.
    #[serde(default)]
    pub(crate) principal_context: Option<PathBuf>,
}

/// A role, who may assume it and what its sessions may do.
///
/// ```yaml
/// roles:
///   - arn: arn:aws:iam::123456789012:role/deployer
///     trust_policy: policies/deployer-trust.json
///     identity_policies: [policies/deployer.json]
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleConfig {
    /// The role's ARN.
    pub(crate) arn: String,
    /// The role's trust policy file: who may assume it.
    pub(crate) trust_policy: PathBuf,
    /// Identity-based policy files of the role.
    #[serde(default)]
    pub(crate) identity_policies: Vec<PathBuf>,
    /// Permission boundary policy files of the role.
    #[serde(default)]
    pub(crate) permission_boundaries: Vec<PathBuf>,
    /// Organization config (SCP and RCP hierarchies) for the role's
    /// account, in the format of the CLI's `--organization-config`.
    #[serde(default)]
    pub(crate) organization_config: Option<PathBuf>,
    /// The role's unique ID (`AROA...`), the first half of its sessions'
    /// `aws:userid`. A made-up one is used when it is left out.
    #[serde(default)]
    pub(crate) role_id: Option<String>,
    /// The longest session the role allows, in seconds. 3600 when left out.
    #[serde(default)]
    pub(crate) max_session_duration: Option<u64>,
}

/// What is attached to the resources matching some ARN patterns.
///
/// ```yaml
/// resources:
///   - arns: ["arn:aws:s3:::reports", "arn:aws:s3:::reports/*"]
///     resource_policies: [policies/reports-bucket.json]
///     resource_context: contexts/reports-bucket.json
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourceConfig {
    /// ARNs or ARN patterns (`*` and `?` wildcards) of the resources. A
    /// request's resource has to match one of them.
    pub(crate) arns: Vec<String>,
    /// Resource-based policies attached to those resources.
    #[serde(default)]
    pub(crate) resource_policies: Vec<PathBuf>,
    /// Resource context file (account, organization, tags), in the format
    /// of the CLI's `--resource-context`.
    #[serde(default)]
    pub(crate) resource_context: Option<PathBuf>,
}

impl ProxyConfig {
    fn default_fetch_resource_policies() -> bool {
        true
    }

    fn default_fetch_roles() -> bool {
        true
    }

    fn default_secure_transport() -> bool {
        true
    }

    fn default_max_body_bytes() -> usize {
        64 * 1024 * 1024
    }

    /// Read and parse a configuration file.
    pub fn load(path: &Path) -> Result<Self, ProxyError> {
        // The file holds secret keys, so the copy read here is zeroized
        // once it has been parsed.
        let text =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| ProxyError::Read {
                    path: path.to_path_buf(),
                    source,
                })?,
            );
        let base_dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        Self::parse(&text, base_dir).map_err(|message| ProxyError::Config {
            path: path.to_path_buf(),
            message,
        })
    }

    /// Parse configuration text. Relative policy paths are resolved against
    /// `base_dir`.
    pub fn parse(text: &str, base_dir: PathBuf) -> Result<Self, String> {
        let mut config: Self = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        config.base_dir = base_dir;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_secret_keys() {
        let config = ProxyConfig::parse(
            "upstream: http://localhost:4566\n\
             upstream_credentials:\n\
             \x20 access_key_id: EMULATORKEY\n\
             \x20 secret_access_key: upstream-secret-value\n\
             identities:\n\
             \x20 - access_key_id: AKIAIOSFODNN7EXAMPLE\n\
             \x20   secret_access_key: identity-secret-value\n\
             \x20   principal_arn: arn:aws:iam::123456789012:user/alice\n",
            PathBuf::new(),
        )
        .unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!debug.contains("identity-secret-value"), "{debug}");
        assert!(!debug.contains("upstream-secret-value"), "{debug}");
    }
}
