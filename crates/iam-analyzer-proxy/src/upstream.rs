//! Forwarding allowed requests to the upstream endpoint.

use std::path::Path;

use http::header::{CONNECTION, CONTENT_LENGTH, HeaderName, TRANSFER_ENCODING};
use http::{Request, Response, StatusCode};

use crate::error::ProxyError;

/// The AWS-compatible endpoint that allowed requests are sent to.
#[derive(Debug, Clone)]
pub struct Upstream {
    base_url: String,
    client: reqwest::Client,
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
        })
    }

    /// Headers that describe one connection and must not be copied to the
    /// next one. The body is re-framed with its own length.
    fn is_hop_by_hop(name: &HeaderName) -> bool {
        name == CONNECTION
            || name == TRANSFER_ENCODING
            || name == CONTENT_LENGTH
            || name.as_str() == "keep-alive"
    }

    /// Send the request upstream and return its response. The original
    /// `Host` and `Authorization` headers are kept, so the upstream sees
    /// what the client sent.
    pub async fn forward(&self, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
        match self.send(request).await {
            Ok(response) => response,
            Err(message) => Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("x-iam-analyzer-proxy", "upstream-error")
                .body(
                    format!("iam-analyzer-proxy: upstream request failed: {message}\n")
                        .into_bytes(),
                )
                .expect("static header and status are valid"),
        }
    }

    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
        let (parts, body) = request.into_parts();
        let target = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let mut outgoing = self
            .client
            .request(parts.method, format!("{}{target}", self.base_url));
        for (name, value) in &parts.headers {
            if !Self::is_hop_by_hop(name) {
                outgoing = outgoing.header(name, value);
            }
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
