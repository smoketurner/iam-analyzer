//! The proxy's request handling: verify, resolve, authorize, forward.

use std::net::IpAddr;

use http::{Request, Response};
use iam_analyzer_resolve::{CredentialScope, HttpRequest, Mapping, ResolveError, Resolver};

use crate::authorize::{Authorizer, ConnectionFacts};
use crate::config::ProxyConfig;
use crate::credentials::UpstreamCredentials;
use crate::emulator::EmulatorFiles;
use crate::error::ProxyError;
use crate::identity::IdentityStore;
use crate::policy_fetch::{FetchedPolicies, PolicyFetcher};
use crate::rejection::{ErrorFormat, Rejection, RejectionKind};
use crate::resources::ResourceStore;
use crate::signature::{SignatureError, SignedRequest};
use crate::upstream::Upstream;

/// What the proxy did with a request, for logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Forwarded to the upstream endpoint.
    Forwarded {
        principal_arn: String,
        operation: String,
        /// Whether the request's actions and resources came from a
        /// hand-written mapping or a derived one.
        mapping: Mapping,
    },
    /// Answered by the proxy with an error.
    Rejected { code: &'static str, message: String },
}

/// Enforces IAM policies on requests before they reach the upstream.
#[derive(Debug)]
pub struct Proxy {
    identities: IdentityStore,
    resources: ResourceStore,
    authorizer: Authorizer,
    upstream: Upstream,
    fetch_resource_policies: bool,
    derived_mappings: bool,
    s3_endpoint_host: Option<String>,
    secure_transport: bool,
    max_body_bytes: usize,
}

impl Proxy {
    /// The header on every forwarded response that says how the request
    /// was mapped to IAM actions and resources: `verified` or `derived`.
    pub const MAPPING_HEADER: &'static str = "x-iam-analyzer-proxy-mapping";

    /// Build a proxy from its configuration, loading every policy file.
    pub fn new(config: &ProxyConfig) -> Result<Self, ProxyError> {
        Ok(Self {
            identities: IdentityStore::load(config)?,
            resources: ResourceStore::load(config)?,
            authorizer: Authorizer::new(),
            upstream: Self::upstream(config)?,
            fetch_resource_policies: config.fetch_resource_policies,
            derived_mappings: config.derived_mappings,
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
            Ok((outcome, scope)) => {
                let mut response = self.upstream.forward(request.into_http(), &scope).await;
                if let Outcome::Forwarded { mapping, .. } = &outcome {
                    response.headers_mut().insert(
                        Self::MAPPING_HEADER,
                        http::HeaderValue::from_static(mapping.as_str()),
                    );
                }
                (response, outcome)
            }
            Err(rejection) => {
                let outcome = Outcome::Rejected {
                    code: rejection.code(),
                    message: rejection.message().to_string(),
                };
                (rejection.into_response(), outcome)
            }
        }
    }

    /// Decide whether a request may be forwarded.
    async fn check(
        &self,
        request: &HttpRequest,
        source_ip: IpAddr,
    ) -> Result<(Outcome, CredentialScope), Rejection> {
        let scope = CredentialScope::from_request(request).map_err(|e| {
            let format = ErrorFormat::for_request(request, None);
            Rejection::new(RejectionKind::InvalidSignature, format, e.to_string())
        })?;
        let format = ErrorFormat::for_request(request, Some(scope.service()));
        let reject = |kind, message: String| Rejection::new(kind, format, message);

        let identity = self.identities.get(scope.access_key_id()).ok_or_else(|| {
            reject(
                RejectionKind::UnknownAccessKey,
                format!(
                    "access key '{}' is not in the iam-analyzer-proxy configuration",
                    scope.access_key_id()
                ),
            )
        })?;

        let scope = SignedRequest::parse(request, scope)
            .and_then(|signed| {
                signed.verify(request, identity.secret_access_key())?;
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
            .with_derived_mappings(self.derived_mappings)
            .resolve(request, identity.caller())
            .map_err(|e: ResolveError| {
                reject(
                    RejectionKind::CannotAuthorize,
                    format!("iam-analyzer-proxy cannot authorize this request: {e}"),
                )
            })?;

        let facts = ConnectionFacts {
            source_ip,
            secure_transport: self.secure_transport,
        };
        // A resource the config attaches a policy to keeps that policy;
        // for the others, the upstream is asked.
        let fetched = match self.fetch_resource_policies {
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
                    identity.signing_credentials(),
                    scope.region(),
                )
                .fetch_all(&to_read)
                .await
                .map_err(|e| {
                    reject(
                        RejectionKind::CannotAuthorize,
                        format!(
                            "iam-analyzer-proxy cannot authorize this request: \
                             reading a resource policy failed: {e}"
                        ),
                    )
                })?
            }
            false => FetchedPolicies::default(),
        };
        self.authorizer
            .authorize(identity, &self.resources, &fetched, &resolved, facts)
            .map_err(|denial| reject(RejectionKind::AccessDenied, denial.message()))?;

        let outcome = Outcome::Forwarded {
            principal_arn: identity.principal_arn().to_string(),
            operation: format!(
                "{}:{}",
                resolved.operation().signing_name(),
                resolved.operation().name()
            ),
            mapping: resolved.mapping(),
        };
        Ok((outcome, scope))
    }
}
