//! Forwarding allowed requests to the upstream endpoint.

use std::path::Path;
use std::time::SystemTime;

use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, HOST, HeaderMap, HeaderName, TRANSFER_ENCODING,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use iam_analyzer_resolve::{CredentialScope, HttpRequest};

use crate::credentials::UpstreamCredentials;
use crate::error::ProxyError;

/// The region and service a request is signed for.
#[derive(Debug, Clone, Copy)]
struct SigningScope<'a> {
    region: &'a str,
    service: &'a str,
}

impl<'a> From<&'a CredentialScope> for SigningScope<'a> {
    fn from(scope: &'a CredentialScope) -> Self {
        Self {
            region: scope.region(),
            service: scope.service(),
        }
    }
}

/// The AWS-compatible endpoint that allowed requests are sent to.
#[derive(Debug, Clone)]
pub struct Upstream {
    base_url: String,
    client: reqwest::Client,
    credentials: Option<UpstreamCredentials>,
}

impl Upstream {
    /// An upstream at `base_url`, such as `http://localhost:4566`.
    pub fn new(base_url: &str) -> Result<Self, ProxyError> {
        Self::with_ca_bundle(base_url, None)
    }

    /// An upstream at `base_url` whose HTTPS certificate may be issued by a
    /// root in `ca_bundle`, a PEM file with one or more certificates.
    pub fn with_ca_bundle(base_url: &str, ca_bundle: Option<&Path>) -> Result<Self, ProxyError> {
        let parsed = reqwest::Url::parse(base_url)
            .map_err(|e| ProxyError::Setup(format!("upstream '{base_url}': {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(ProxyError::Setup(format!(
                "upstream '{base_url}' must be an http or https URL"
            )));
        }
        // The request is passed through as it is: no redirects followed and
        // no system proxy, so a local upstream is reached directly.
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if let Some(path) = ca_bundle {
            let pem = std::fs::read(path).map_err(|source| ProxyError::Read {
                path: path.to_path_buf(),
                source,
            })?;
            let certificates = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
                ProxyError::Setup(format!("upstream_ca_bundle '{}': {e}", path.display()))
            })?;
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let client = builder
            .build()
            .map_err(|e| ProxyError::Setup(format!("upstream client: {e}")))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            credentials: None,
        })
    }

    /// Sign forwarded requests with these credentials instead of passing
    /// on the client's signature.
    pub fn with_credentials(mut self, credentials: UpstreamCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Whether forwarded requests are signed again with the upstream's
    /// credentials.
    pub fn signs_requests(&self) -> bool {
        self.credentials.is_some()
    }

    /// Headers that describe one connection and must not be copied to the
    /// next one. The body is re-framed with its own length.
    fn is_hop_by_hop(name: &HeaderName) -> bool {
        name == CONNECTION
            || name == TRANSFER_ENCODING
            || name == CONTENT_LENGTH
            || name.as_str() == "keep-alive"
    }

    /// Headers that belong to the client's signature and are replaced when
    /// the proxy signs the request itself. `Host` is one of them because the
    /// signature covers it and the upstream has a different host.
    fn is_client_signature(name: &HeaderName) -> bool {
        name == AUTHORIZATION
            || name == HOST
            || matches!(
                name.as_str(),
                "x-amz-date" | "x-amz-security-token" | "x-amz-content-sha256"
            )
    }

    /// Whether this request can be forwarded.
    ///
    /// When the proxy signs for the upstream, an upload whose chunks each
    /// carry a signature chained from the client's (`x-amz-content-sha256`
    /// of `STREAMING-AWS4-...`) cannot be forwarded: the chunk signatures
    /// would not match the new request signature.
    pub fn check_forwardable(&self, request: &HttpRequest) -> Result<(), String> {
        match request.header("x-amz-content-sha256") {
            Some(payload)
                if self.credentials.is_some() && payload.starts_with("STREAMING-AWS4-") =>
            {
                Err(format!(
                    "iam-analyzer-proxy cannot sign a '{payload}' upload for the upstream; \
                     send the payload unsigned or in one piece"
                ))
            }
            _ => Ok(()),
        }
    }

    /// Send the request upstream and return its response.
    ///
    /// Without upstream credentials the original `Host` and `Authorization`
    /// headers are kept, so the upstream sees what the client sent. With
    /// them, the request is signed again for the upstream, in the region and
    /// service of the client's credential `scope`.
    pub async fn forward(
        &self,
        request: Request<Vec<u8>>,
        scope: &CredentialScope,
    ) -> Response<Vec<u8>> {
        match self.send(request, scope).await {
            Ok(response) => response,
            Err(message) => {
                let body = format!("iam-analyzer-proxy: upstream request failed: {message}\n");
                let mut response = Response::new(body.into_bytes());
                *response.status_mut() = StatusCode::BAD_GATEWAY;
                response.headers_mut().insert(
                    "x-iam-analyzer-proxy",
                    HeaderValue::from_static("upstream-error"),
                );
                response
            }
        }
    }

    /// The headers that sign a request for the upstream.
    fn sign(
        credentials: &UpstreamCredentials,
        scope: SigningScope<'_>,
        method: &Method,
        url: &str,
        headers: &HeaderMap,
        declared_payload: Option<&str>,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        let is_s3 = scope.service == "s3";
        let mut signable_headers = Vec::new();
        for (name, value) in headers {
            signable_headers.push((name.as_str(), value.to_str().map_err(|e| e.to_string())?));
        }

        // Keep what the client said about the payload: a hash is calculated
        // again from the body, a marker is signed as it is.
        let is_hash =
            |value: &str| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit());
        let payload = match declared_payload {
            Some("UNSIGNED-PAYLOAD") => SignableBody::UnsignedPayload,
            Some(marker) if !is_hash(marker) => SignableBody::Precomputed(marker.to_string()),
            _ => SignableBody::Bytes(body),
        };

        // The same settings as signature verification: S3 signs the path as
        // sent and sends the payload hash in x-amz-content-sha256.
        let mut settings = SigningSettings::default();
        if is_s3 {
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        }
        if is_s3 || declared_payload.is_some() {
            settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        }

        let identity = credentials.signing_identity().into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(scope.region)
            .name(scope.service)
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| e.to_string())?
            .into();
        let signable =
            SignableRequest::new(method.as_str(), url, signable_headers.into_iter(), payload)
                .map_err(|e| e.to_string())?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|e| e.to_string())?
            .into_parts();
        Ok(instructions
            .headers()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect())
    }

    async fn send(
        &self,
        request: Request<Vec<u8>>,
        scope: &CredentialScope,
    ) -> Result<Response<Vec<u8>>, String> {
        let (mut parts, body) = request.into_parts();
        let target = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let url = format!("{}{target}", self.base_url);

        let declared_payload = parts
            .headers
            .get("x-amz-content-sha256")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let mut headers = std::mem::take(&mut parts.headers);
        let mut signature = Vec::new();
        if let Some(credentials) = &self.credentials {
            let kept: Vec<HeaderName> = headers.keys().cloned().collect();
            for name in kept {
                if Self::is_hop_by_hop(&name) || Self::is_client_signature(&name) {
                    headers.remove(&name);
                }
            }
            signature = Self::sign(
                credentials,
                scope.into(),
                &parts.method,
                &url,
                &headers,
                declared_payload.as_deref(),
                &body,
            )?;
        }

        self.dispatch(parts.method, url, &headers, &signature, body)
            .await
    }

    /// Send a request of the proxy's own, such as one that reads a
    /// resource's policy, and return the upstream's response.
    ///
    /// It is signed for `service` in `region` with the upstream credentials
    /// when there are any. Without them it is signed with `caller`, the
    /// credentials of the client the proxy is acting for.
    ///
    /// ASSUMPTION, not AWS behavior: an upstream without credentials of its
    /// own does not check signatures, but may still read the service from
    /// the credential scope, so the request carries a well-formed signature.
    pub async fn call(
        &self,
        request: Request<Vec<u8>>,
        region: &str,
        service: &str,
        caller: &UpstreamCredentials,
    ) -> Result<Response<Vec<u8>>, String> {
        let (parts, body) = request.into_parts();
        let target = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let url = format!("{}{target}", self.base_url);
        let credentials = self.credentials.as_ref().unwrap_or(caller);
        let signature = Self::sign(
            credentials,
            SigningScope { region, service },
            &parts.method,
            &url,
            &parts.headers,
            None,
            &body,
        )?;
        self.dispatch(parts.method, url, &parts.headers, &signature, body)
            .await
    }

    /// Send a request with its headers and signature headers, and read the
    /// whole response.
    async fn dispatch(
        &self,
        method: Method,
        url: String,
        headers: &HeaderMap,
        signature: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Response<Vec<u8>>, String> {
        let mut outgoing = self.client.request(method, url);
        for (name, value) in headers {
            if !Self::is_hop_by_hop(name) {
                outgoing = outgoing.header(name, value);
            }
        }
        for (name, value) in signature {
            outgoing = outgoing.header(name, value);
        }
        let reply = outgoing
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?;

        let mut response = Response::builder().status(reply.status());
        for (name, value) in reply.headers() {
            if name != CONNECTION && name != TRANSFER_ENCODING && name.as_str() != "keep-alive" {
                response = response.header(name, value);
            }
        }
        let body = reply.bytes().await.map_err(|e| e.to_string())?;
        response.body(body.to_vec()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{StaticCredentialsConfig, UpstreamCredentialsConfig};

    fn signing_upstream() -> Upstream {
        let config = UpstreamCredentialsConfig::Static(StaticCredentialsConfig {
            access_key_id: "EMULATORKEY".to_string(),
            secret_access_key: "secret".into(),
            session_token: None,
        });
        let credentials = UpstreamCredentials::load(&config, Path::new("")).unwrap();
        Upstream::new("http://localhost:4566")
            .unwrap()
            .with_credentials(credentials)
    }

    fn upload(payload: &str) -> HttpRequest {
        HttpRequest::new(Method::PUT, "localhost", "/bucket/key")
            .unwrap()
            .with_header("x-amz-content-sha256", payload)
            .unwrap()
    }

    #[test]
    fn chunk_signed_uploads_cannot_be_signed_again() {
        let upstream = signing_upstream();
        assert!(
            upstream
                .check_forwardable(&upload("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"))
                .is_err()
        );
        assert!(
            upstream
                .check_forwardable(&upload("STREAMING-UNSIGNED-PAYLOAD-TRAILER"))
                .is_ok()
        );
        assert!(
            upstream
                .check_forwardable(&upload("UNSIGNED-PAYLOAD"))
                .is_ok()
        );
    }

    #[test]
    fn without_credentials_everything_is_forwarded_as_sent() {
        let upstream = Upstream::new("http://localhost:4566").unwrap();
        assert!(
            upstream
                .check_forwardable(&upload("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"))
                .is_ok()
        );
    }

    #[test]
    fn rejects_an_upstream_that_is_not_http() {
        assert!(Upstream::new("ftp://localhost").is_err());
        assert!(Upstream::new("not a url").is_err());
    }
}
