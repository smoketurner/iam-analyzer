//! The HTTP listener.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::error::ProxyError;
use crate::proxy::{Outcome, Proxy};

/// An HTTP/1.1 server that passes every request to a [`Proxy`].
#[derive(Debug)]
pub struct Server {
    listener: TcpListener,
    proxy: Arc<Proxy>,
    log: bool,
}

impl Server {
    /// Bind to `address`. Port 0 picks a free port; see
    /// [`local_addr`](Self::local_addr).
    pub async fn bind(address: SocketAddr, proxy: Proxy) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| ProxyError::Setup(format!("cannot listen on {address}: {e}")))?;
        Ok(Self {
            listener,
            proxy: Arc::new(proxy),
            log: false,
        })
    }

    /// Print one line per request to standard error.
    pub fn with_logging(mut self, log: bool) -> Self {
        self.log = log;
        self
    }

    /// The address the server is listening on.
    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        self.listener
            .local_addr()
            .map_err(|e| ProxyError::Setup(e.to_string()))
    }

    /// Accept connections until the task is cancelled.
    pub async fn serve(self) -> Result<(), ProxyError> {
        loop {
            let (stream, peer) = self
                .listener
                .accept()
                .await
                .map_err(|e| ProxyError::Setup(format!("accept failed: {e}")))?;
            let proxy = Arc::clone(&self.proxy);
            let log = self.log;
            tokio::spawn(async move {
                let service = service_fn(move |request| {
                    let proxy = Arc::clone(&proxy);
                    async move { Ok::<_, Infallible>(Self::respond(&proxy, request, peer, log).await) }
                });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a failed connection only affects that client"
                )]
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    }

    /// Buffer the request body, hand the request to the proxy and log the
    /// outcome.
    #[expect(clippy::print_stderr, reason = "the request log, see `with_logging`")]
    async fn respond(
        proxy: &Proxy,
        request: Request<Incoming>,
        peer: SocketAddr,
        log: bool,
    ) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        let line = format!("{} {}", parts.method, parts.uri.path());
        let body = match Limited::new(body, proxy.max_body_bytes()).collect().await {
            Ok(collected) => collected.to_bytes().to_vec(),
            Err(_) => {
                let mut response = Response::new(Full::new(Bytes::from_static(
                    b"iam-analyzer-proxy: request body exceeds max_body_bytes\n",
                )));
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                response
                    .headers_mut()
                    .insert("x-iam-analyzer-proxy", HeaderValue::from_static("rejected"));
                return response;
            }
        };
        let (response, outcome) = proxy
            .handle(Request::from_parts(parts, body), peer.ip())
            .await;
        if log {
            match outcome {
                Outcome::Forwarded {
                    principal_arn,
                    operation,
                } => {
                    eprintln!(
                        "ALLOW {operation} {line} as {principal_arn} -> {}",
                        response.status()
                    );
                }
                Outcome::Answered {
                    principal_arn,
                    operation,
                } => eprintln!(
                    "ALLOW {operation} {line} as {principal_arn} -> answered by the proxy"
                ),
                Outcome::Rejected { code, message } => eprintln!("DENY  {line} {code}: {message}"),
            }
        }
        response.map(|body| Full::new(Bytes::from(body)))
    }
}
