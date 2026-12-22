//! The proxy's request handling: verify, resolve, authorize, forward.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::{Request, Response};
use iam_analyzer::PolicySet;
use iam_analyzer::config::PolicyLoader;
use iam_analyzer::policy::ValidationIssue;
use iam_analyzer_resolve::{Caller, CredentialScope, HttpRequest, ResolveError, Resolver};

use crate::authorize::{Authorizer, ConnectionFacts};
use crate::config::ProxyConfig;
use crate::credentials::UpstreamCredentials;
use crate::emulator::EmulatorFiles;
use crate::error::ProxyError;
use crate::iam::IamReader;
use crate::identity::{Identity, IdentityStore};
use crate::policy_fetch::{FetchError, FetchedPolicies, PolicyFetcher};
use crate::principal::Principal;
use crate::rejection::{ErrorFormat, Rejection, RejectionKind};
use crate::resources::ResourceStore;
use crate::role::{Role, RoleStore};
use crate::session::{RoleSession, SessionStore};
use crate::signature::{SignatureError, SignedRequest};
use crate::sts::{AssumeRoleError, AssumeRoleRequest, StsOperation, StsResponse};
use crate::upstream::Upstream;

/// What the proxy did with a request, for logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Forwarded to the upstream endpoint.
    Forwarded {
        principal_arn: String,
        operation: String,
    },
    /// Allowed, and answered by the proxy itself: an STS operation.
    Answered {
        principal_arn: String,
        operation: String,
    },
    /// Answered by the proxy with an error.
    Rejected { code: &'static str, message: String },
}

/// What a request that passed every check gets.
#[derive(Debug)]
enum Checked {
    /// It is sent on to the upstream.
    Forward(Outcome, CredentialScope),
    /// The proxy's own response is returned.
    Answer(Response<Vec<u8>>, Outcome),
}

/// The credentials a request was signed with.
#[derive(Debug)]
enum Credential<'a> {
    /// The long-term access key of a configured identity.
    Identity(&'a Identity),
    /// The temporary credentials of a role session.
    Session(Arc<RoleSession>),
}

impl Credential<'_> {
    fn secret_access_key(&self) -> &str {
        match self {
            Self::Identity(identity) => identity.secret_access_key(),
            Self::Session(session) => session.secret_access_key(),
        }
    }

    /// The keys as signing credentials, for calls the proxy makes on the
    /// caller's behalf.
    fn signing_credentials(&self) -> UpstreamCredentials {
        match self {
            Self::Identity(identity) => identity.signing_credentials(),
            Self::Session(session) => session.signing_credentials(),
        }
    }

    fn caller(&self) -> &Caller {
        match self {
            Self::Identity(identity) => identity.caller(),
            Self::Session(session) => session.caller(),
        }
    }

    /// The principal's ARN: a role session's is its session ARN.
    fn principal_arn(&self) -> &str {
        match self {
            Self::Identity(identity) => identity.principal_arn(),
            Self::Session(session) => session.arn(),
        }
    }

    /// The principal's unique ID, as `GetCallerIdentity` reports it.
    fn user_id(&self) -> &str {
        match self {
            Self::Identity(identity) => identity.user_id(),
            Self::Session(session) => session.user_id(),
        }
    }
}

/// Enforces IAM policies on requests before they reach the upstream.
#[derive(Debug)]
pub struct Proxy {
    identities: IdentityStore,
    resources: ResourceStore,
    roles: RoleStore,
    sessions: SessionStore,
    fetch_roles: bool,
    authorizer: Authorizer,
    upstream: Upstream,
    fetch_resource_policies: bool,
    s3_endpoint_host: Option<String>,
    secure_transport: bool,
    max_body_bytes: usize,
}

impl Proxy {
    /// Build a proxy from its configuration, loading every policy file.
    pub fn new(config: &ProxyConfig) -> Result<Self, ProxyError> {
        Ok(Self {
            identities: IdentityStore::load(config)?,
            resources: ResourceStore::load(config)?,
            roles: RoleStore::load(config)?,
            sessions: SessionStore::default(),
            fetch_roles: config.fetch_roles,
            authorizer: Authorizer::new(),
            upstream: Self::upstream(config)?,
            fetch_resource_policies: config.fetch_resource_policies,
            s3_endpoint_host: config.s3_endpoint_host.clone(),
            secure_transport: config.secure_transport,
            max_body_bytes: config.max_body_bytes,
        })
    }

    /// The upstream a configuration describes.
    fn upstream(config: &ProxyConfig) -> Result<Upstream, ProxyError> {
        // For an emulator, whatever the config leaves out comes from the
        // files the emulator wrote at startup.
        let emulator = EmulatorFiles::detect(&config.upstream);
        let ca_bundle = config
            .upstream_ca_bundle
            .as_ref()
            .map(|path| config.base_dir.join(path))
            .or_else(|| emulator.as_ref().map(EmulatorFiles::ca_bundle));
        let credentials = match (&config.upstream_credentials, &emulator) {
            (Some(credentials), _) => {
                Some(UpstreamCredentials::load(credentials, &config.base_dir)?)
            }
            (None, Some(files)) => files
                .credentials()
                .map(|path| UpstreamCredentials::from_file(&path, None))
                .transpose()?,
            (None, None) => None,
        };
        let upstream = Upstream::with_ca_bundle(&config.upstream, ca_bundle.as_deref())?;
        Ok(match credentials {
            Some(credentials) => upstream.with_credentials(credentials),
            None => upstream,
        })
    }

    /// Whether forwarded requests are signed again for the upstream.
    pub fn signs_upstream_requests(&self) -> bool {
        self.upstream.signs_requests()
    }

    /// Largest request body the proxy will buffer.
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Number of configured identities.
    pub fn identity_count(&self) -> usize {
        self.identities.len()
    }

    /// Handle one request from a client at `source_ip`.
    pub async fn handle(
        &self,
        request: Request<Vec<u8>>,
        source_ip: IpAddr,
    ) -> (Response<Vec<u8>>, Outcome) {
        let request = HttpRequest::from(request);
        match self.check(&request, source_ip).await {
            Ok(Checked::Forward(outcome, scope)) => {
                let response = self.upstream.forward(request.into_http(), &scope).await;
                (response, outcome)
            }
            Ok(Checked::Answer(response, outcome)) => (response, outcome),
            Err(rejection) => {
                let outcome = Outcome::Rejected {
                    code: rejection.code(),
                    message: rejection.message().to_string(),
                };
                (rejection.into_response(), outcome)
            }
        }
    }

    /// The credentials an access key belongs to: a configured identity's,
    /// or those of a role session the proxy issued.
    ///
    /// > When you make a call using temporary security credentials, the
    /// > call must include a session token, which is returned along with
    /// > those temporary credentials. AWS uses the session token to
    /// > validate the temporary security credentials.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_use-resources.html>
    ///
    /// > if you are using temporary security credentials, you need to
    /// > include x-amz-security-token in your request.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>
    fn credential(
        &self,
        request: &HttpRequest,
        access_key_id: &str,
        now: SystemTime,
    ) -> Result<Credential<'_>, (RejectionKind, String)> {
        if let Some(identity) = self.identities.get(access_key_id) {
            return Ok(Credential::Identity(identity));
        }
        let session = self.sessions.get(access_key_id).ok_or_else(|| {
            (
                RejectionKind::UnknownAccessKey,
                format!(
                    "access key '{access_key_id}' is not in the iam-analyzer-proxy \
                     configuration and is not one it issued"
                ),
            )
        })?;
        let token = request.header("x-amz-security-token").unwrap_or_default();
        if !session.has_token(token) {
            return Err((
                RejectionKind::UnknownAccessKey,
                "the security token included in the request is invalid".to_string(),
            ));
        }
        if session.is_expired(now) {
            return Err((
                RejectionKind::ExpiredToken,
                "the security token included in the request is expired".to_string(),
            ));
        }
        Ok(Credential::Session(session))
    }

    /// The role with this ARN: the configured one, or else the upstream's.
    async fn role(
        &self,
        role_arn: &str,
        reader: &IamReader<'_>,
    ) -> Result<Option<Arc<Role>>, FetchError> {
        match self.roles.get(role_arn) {
            Some(role) => Ok(Some(role)),
            None if self.fetch_roles => Ok(reader.role(role_arn).await?.map(Arc::new)),
            None => Ok(None),
        }
    }

    /// The policies that apply to a role session: the role's, read again
    /// for every request so a change takes effect at once, plus the
    /// session policies passed to `AssumeRole`.
    ///
    /// > The resulting session's permissions are the intersection of the
    /// > role's identity-based policy and the session policies.
    ///
    /// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
    async fn session_policies(
        &self,
        session: &RoleSession,
        reader: &IamReader<'_>,
    ) -> Result<PolicySet, String> {
        let failed = |e: FetchError| format!("reading the session's role failed: {e}");
        let role = self
            .role(session.role_arn(), reader)
            .await
            .map_err(failed)?
            .ok_or_else(|| format!("the role {} no longer exists", session.role_arn()))?;
        let mut policies = role.policies().clone();
        policies
            .session_policies
            .extend(session.inline_policy().cloned());
        for policy_arn in session.policy_arns() {
            let policy = reader
                .managed_policy(policy_arn)
                .await
                .map_err(failed)?
                .ok_or_else(|| format!("the session policy {policy_arn} no longer exists"))?;
            policies.session_policies.push(policy);
        }
        Ok(policies)
    }

    /// Start the session an allowed `AssumeRole` request asks for.
    async fn assume_role(
        &self,
        assume: AssumeRoleRequest,
        role: &Role,
        credential: &Credential<'_>,
        reader: &IamReader<'_>,
        now: SystemTime,
    ) -> Result<Arc<RoleSession>, (RejectionKind, String)> {
        let chained = matches!(credential, Credential::Session(_));
        let duration = assume
            .duration(role.max_session_duration(), chained)
            .map_err(|e| (RejectionKind::InvalidParameter, e.to_string()))?;
        let inline_policy = assume
            .policy
            .as_deref()
            .map(|json| {
                PolicyLoader::new()
                    .parse_session_policy("session policy passed to AssumeRole", json)
            })
            .transpose()
            .map_err(|e| (RejectionKind::MalformedPolicyDocument, e.to_string()))?;
        // A managed session policy has to be readable now, and is read
        // again for every request of the session.
        for policy_arn in &assume.policy_arns {
            if !self.fetch_roles {
                return Err((
                    RejectionKind::CannotAuthorize,
                    "iam-analyzer-proxy cannot read managed session policies (PolicyArns) \
                     with fetch_roles off"
                        .to_string(),
                ));
            }
            let found = reader.managed_policy(policy_arn).await.map_err(|e| {
                (
                    RejectionKind::CannotAuthorize,
                    format!("reading the session policy {policy_arn} failed: {e}"),
                )
            })?;
            let Some(found) = found else {
                return Err((
                    RejectionKind::InvalidParameter,
                    format!("the session policy {policy_arn} does not exist"),
                ));
            };
            // A policy that is valid for an identity may not be for a session.
            if ValidationIssue::has_errors(&found.policy.validate_session_policy()) {
                return Err((
                    RejectionKind::MalformedPolicyDocument,
                    format!("the policy {policy_arn} is not valid as a session policy"),
                ));
            }
        }
        let session = RoleSession::start(
            role,
            &assume.role_session_name,
            Duration::from_secs(duration),
            now,
            inline_policy,
            assume.policy_arns,
        )
        .map_err(|e| (RejectionKind::CannotAuthorize, e))?;
        Ok(self.sessions.insert(session, now))
    }

    /// Decide whether a request may be forwarded, or answer it.
    #[expect(
        clippy::too_many_lines,
        reason = "the checks read as one sequence, in the order they apply"
    )]
    async fn check(&self, request: &HttpRequest, source_ip: IpAddr) -> Result<Checked, Rejection> {
        let scope = CredentialScope::from_request(request).map_err(|e| {
            let format = ErrorFormat::for_request(request, None);
            Rejection::new(RejectionKind::InvalidSignature, format, e.to_string())
        })?;
        let format = ErrorFormat::for_request(request, Some(scope.service()));
        let reject = |kind, message: String| Rejection::new(kind, format, message);
        let cannot_authorize = |what: &str, error: &dyn std::fmt::Display| {
            reject(
                RejectionKind::CannotAuthorize,
                format!("iam-analyzer-proxy cannot authorize this request: {what}: {error}"),
            )
        };
        let now = SystemTime::now();

        let credential = self
            .credential(request, scope.access_key_id(), now)
            .map_err(|(kind, message)| reject(kind, message))?;
        let scope = SignedRequest::parse(request, scope)
            .and_then(|signed| {
                signed.verify(request, credential.secret_access_key())?;
                Ok(signed.into_scope())
            })
            .map_err(|e: SignatureError| reject(RejectionKind::InvalidSignature, e.to_string()))?;
        self.upstream
            .check_forwardable(request)
            .map_err(|message| reject(RejectionKind::CannotAuthorize, message))?;

        // ASSUMPTION, not AWS behavior: unless an S3 endpoint host is
        // configured, whatever host the client used is taken as the S3
        // endpoint, so every S3 request is read as path-style.
        let s3_host = self.s3_endpoint_host.as_deref().unwrap_or(request.host());
        let resolved = Resolver::new()
            .with_s3_endpoint_host(s3_host)
            .resolve(request, credential.caller())
            .map_err(|e: ResolveError| {
                reject(
                    RejectionKind::CannotAuthorize,
                    format!("iam-analyzer-proxy cannot authorize this request: {e}"),
                )
            })?;
        let answered = || Outcome::Answered {
            principal_arn: credential.principal_arn().to_string(),
            operation: format!(
                "{}:{}",
                resolved.operation().signing_name(),
                resolved.operation().name()
            ),
        };

        // STS is answered by the proxy: an upstream knows neither the
        // caller nor the sessions the proxy issued.
        let sts = match StsOperation::is_sts(&resolved) {
            true => Some(StsOperation::of(&resolved).ok_or_else(|| {
                reject(
                    RejectionKind::CannotAuthorize,
                    format!(
                        "iam-analyzer-proxy answers the STS operations AssumeRole and \
                         GetCallerIdentity, not {}",
                        resolved.operation().name()
                    ),
                )
            })?),
            false => None,
        };
        // GetCallerIdentity:
        //
        // > No permissions are required to perform this operation. If an
        // > administrator attaches a policy to your identity that
        // > explicitly denies access to the sts:GetCallerIdentity action,
        // > you can still perform this operation.
        //
        // https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
        if sts == Some(StsOperation::GetCallerIdentity) {
            let response = StsResponse::caller_identity(
                credential.principal_arn(),
                credential.user_id(),
                credential.caller().account_id(),
            );
            return Ok(Checked::Answer(response, answered()));
        }
        let assume = match sts {
            Some(StsOperation::AssumeRole) => {
                Some(AssumeRoleRequest::parse(request).map_err(|e| match e {
                    AssumeRoleError::Unsupported(message) => {
                        reject(RejectionKind::CannotAuthorize, message)
                    }
                    AssumeRoleError::Invalid(message) => {
                        reject(RejectionKind::InvalidParameter, message)
                    }
                })?)
            }
            _ => None,
        };

        let reader = IamReader::new(
            &self.upstream,
            credential.signing_credentials(),
            scope.region(),
        );
        let session_policies;
        let principal = match &credential {
            Credential::Identity(identity) => identity.principal(),
            Credential::Session(session) => {
                session_policies = self
                    .session_policies(session, &reader)
                    .await
                    .map_err(|message| reject(RejectionKind::CannotAuthorize, message))?;
                Principal {
                    arn: session.arn(),
                    caller: session.caller(),
                    policies: &session_policies,
                    context: None,
                    userid: Some(session.user_id()),
                    role_arn: Some(session.role_arn()),
                }
            }
        };

        let facts = ConnectionFacts {
            source_ip,
            secure_transport: self.secure_transport,
        };
        // A resource the config attaches a policy to keeps that policy;
        // for the others, the upstream is asked.
        let mut fetched = match self.fetch_resource_policies {
            true => {
                let mut to_read = Vec::new();
                for permission in resolved.permissions() {
                    let resource = permission.resource().as_str();
                    if !self.resources.has_policies(resource) {
                        to_read.push(resource);
                    }
                }
                PolicyFetcher::new(
                    &self.upstream,
                    credential.signing_credentials(),
                    scope.region(),
                )
                .fetch_all(&to_read)
                .await
                .map_err(|e| cannot_authorize("reading a resource policy failed", &e))?
            }
            false => FetchedPolicies::default(),
        };
        // A role's trust policy is its resource-based policy:
        //
        // > the role's trust policy acts as an IAM resource-based policy.
        //
        // https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
        let mut target_role = None;
        for permission in resolved.permissions() {
            let resource = permission.resource().as_str();
            if !permission.action().to_ascii_lowercase().starts_with("sts:") {
                continue;
            }
            let role = self
                .role(resource, &reader)
                .await
                .map_err(|e| cannot_authorize("reading the role failed", &e))?;
            if let Some(role) = role {
                fetched.insert(resource, role.trust_policy().clone());
                target_role = Some(role);
            }
        }
        self.authorizer
            .authorize(principal, &self.resources, &fetched, &resolved, facts)
            .map_err(|denial| reject(RejectionKind::AccessDenied, denial.message()))?;

        if let Some(assume) = assume {
            // Without the role there is no trust policy, and the request
            // was denied above.
            let role = target_role.ok_or_else(|| {
                reject(
                    RejectionKind::AccessDenied,
                    format!("the role {} does not exist", assume.role_arn),
                )
            })?;
            let session = self
                .assume_role(assume, &role, &credential, &reader, now)
                .await
                .map_err(|(kind, message)| reject(kind, message))?;
            return Ok(Checked::Answer(
                StsResponse::assume_role(&session),
                answered(),
            ));
        }

        let outcome = Outcome::Forwarded {
            principal_arn: credential.principal_arn().to_string(),
            operation: format!(
                "{}:{}",
                resolved.operation().signing_name(),
                resolved.operation().name()
            ),
        };
        Ok(Checked::Forward(outcome, scope))
    }
}
