//! End-to-end tests: real AWS SDK clients send requests through the proxy to
//! a fake upstream. The SDKs sign the requests, so these tests also check
//! that signature verification accepts what real clients put on the wire.

mod support;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aws_sdk_dynamodb::types::AttributeValue;
use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::primitives::ByteStream;
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use iam_analyzer_proxy::{Proxy, ProxyConfig, Server, SignedRequest};
use iam_analyzer_resolve::{CredentialScope, HttpRequest};
use support::{ACCESS_KEY, SECRET_KEY, SdkClients};
use tokio::net::TcpListener;

/// One request the fake upstream received.
#[derive(Debug, Clone)]
struct Received {
    method: String,
    target: String,
    host: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// An upstream that records requests and answers like an emulator would.
#[derive(Debug, Clone)]
struct FakeUpstream {
    address: SocketAddr,
    received: Arc<Mutex<Vec<Received>>>,
}

impl FakeUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Self {
            address: listener.local_addr().unwrap(),
            received: Arc::default(),
        };
        let received = Arc::clone(&upstream.received);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let received = Arc::clone(&received);
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let received = Arc::clone(&received);
                        async move { Ok::<_, Infallible>(Self::answer(&received, request).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        upstream
    }

    async fn answer(
        received: &Mutex<Vec<Received>>,
        request: Request<Incoming>,
    ) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let is_json = parts.headers.contains_key("x-amz-target");
        received.lock().unwrap().push(Received {
            method: parts.method.to_string(),
            target: parts.uri.to_string(),
            host: header("host"),
            headers: parts
                .headers
                .iter()
                .map(|(name, value)| {
                    (
                        name.to_string(),
                        value.to_str().unwrap_or_default().to_string(),
                    )
                })
                .collect(),
            body,
        });
        let (content_type, body) = if is_json {
            ("application/x-amz-json-1.0", r#"{"MessageId":"m-1"}"#)
        } else {
            ("application/octet-stream", "hello from upstream")
        };
        Response::builder()
            .header("content-type", content_type)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// A proxy in front of a fake upstream.
struct Harness {
    upstream: FakeUpstream,
    endpoint: String,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with("").await
    }

    /// `identity_extra` is appended to the identity's YAML.
    async fn start_with(identity_extra: &str) -> Self {
        Self::start_full("", identity_extra).await
    }

    /// `settings` are top-level YAML lines; `identity_extra` is appended to
    /// the identity's YAML.
    async fn start_full(settings: &str, identity_extra: &str) -> Self {
        let upstream = FakeUpstream::start().await;
        let yaml = format!(
            "upstream: http://{}\n\
             {settings}\
             identities:\n\
             \x20 - access_key_id: {ACCESS_KEY}\n\
             \x20   secret_access_key: {SECRET_KEY}\n\
             \x20   principal_arn: arn:aws:iam::123456789012:user/alice\n\
             \x20   identity_policies: [alice.json]\n{identity_extra}",
            upstream.address
        );
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let config = ProxyConfig::parse(&yaml, fixtures).unwrap();
        let proxy = Proxy::new(&config).unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), proxy)
            .await
            .unwrap();
        let endpoint = format!("http://{}", server.local_addr().unwrap());
        tokio::spawn(server.serve());
        Self { upstream, endpoint }
    }

    fn s3_as(&self, access_key: &str, secret: &str) -> aws_sdk_s3::Client {
        SdkClients::new(&self.endpoint).s3_as(access_key, secret)
    }

    fn s3(&self) -> aws_sdk_s3::Client {
        SdkClients::new(&self.endpoint).s3()
    }

    fn dynamodb(&self) -> aws_sdk_dynamodb::Client {
        SdkClients::new(&self.endpoint).dynamodb()
    }

    fn sqs(&self) -> aws_sdk_sqs::Client {
        SdkClients::new(&self.endpoint).sqs()
    }
}

#[tokio::test]
async fn s3_get_object_allowed_is_forwarded_unchanged() {
    let harness = Harness::start().await;
    let output = harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("reports/2026 q4.txt")
        .send()
        .await
        .expect("allowed request succeeds");
    let body = output.body.collect().await.unwrap().into_bytes();
    assert_eq!(&body[..], b"hello from upstream");

    let received = harness.upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].method, "GET");
    assert!(
        received[0]
            .target
            .starts_with("/allowed-bucket/reports/2026%20q4.txt")
    );
    // The client's Host header is passed on, so a signature-checking
    // upstream would still accept the request.
    assert_eq!(format!("http://{}", received[0].host), harness.endpoint);
}

#[tokio::test]
async fn s3_put_object_body_reaches_upstream() {
    let harness = Harness::start().await;
    harness
        .s3()
        .put_object()
        .bucket("allowed-bucket")
        .key("upload.txt")
        .body(ByteStream::from_static(b"payload bytes"))
        .send()
        .await
        .expect("allowed request succeeds");
    let received = harness.upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].method, "PUT");
    let body = String::from_utf8_lossy(&received[0].body);
    assert!(body.contains("payload bytes"), "body was: {body}");
}

#[tokio::test]
async fn s3_implicit_deny_is_access_denied_and_not_forwarded() {
    let harness = Harness::start().await;
    let error = harness
        .s3()
        .get_object()
        .bucket("other-bucket")
        .key("file.txt")
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert_eq!(
        error.message(),
        Some(
            "User: arn:aws:iam::123456789012:user/alice is not authorized to perform: \
             s3:GetObject on resource: arn:aws:s3:::other-bucket/file.txt because no \
             identity-based policy allows the s3:GetObject action"
        )
    );
    assert_eq!(error.raw_response().unwrap().status().as_u16(), 403);
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn s3_explicit_deny_names_the_policy_type() {
    let harness = Harness::start().await;
    let error = harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("secret/key.pem")
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("with an explicit deny in an identity-based policy"),
        "{:?}",
        error.message()
    );
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn s3_wrong_secret_is_signature_does_not_match() {
    let harness = Harness::start().await;
    let error = harness
        .s3_as(ACCESS_KEY, "not-the-secret")
        .get_object()
        .bucket("allowed-bucket")
        .key("file.txt")
        .send()
        .await
        .expect_err("rejected");
    assert_eq!(error.code(), Some("SignatureDoesNotMatch"));
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn s3_unknown_access_key_is_invalid_access_key_id() {
    let harness = Harness::start().await;
    let error = harness
        .s3_as("AKIAUNKNOWNEXAMPLE00", SECRET_KEY)
        .get_object()
        .bucket("allowed-bucket")
        .key("file.txt")
        .send()
        .await
        .expect_err("rejected");
    assert_eq!(error.code(), Some("InvalidAccessKeyId"));
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn s3_unsupported_operation_fails_closed() {
    let harness = Harness::start().await;
    // GetObjectAcl is not resolved, so it must not be forwarded even though
    // the policy allows s3:GetObject on this key.
    let error = harness
        .s3()
        .get_object_acl()
        .bucket("allowed-bucket")
        .key("file.txt")
        .send()
        .await
        .expect_err("rejected");
    assert_eq!(error.code(), Some("NotImplemented"));
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn permission_boundary_limits_the_identity_policy() {
    let harness =
        Harness::start_with("\x20   permission_boundaries: [s3-only-boundary.json]\n").await;
    harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("file.txt")
        .send()
        .await
        .expect("inside the boundary");
    let error = harness
        .dynamodb()
        .get_item()
        .table_name("orders")
        .key("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect_err("outside the boundary");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("because no permissions boundary allows the dynamodb:GetItem action"),
        "{:?}",
        error.message()
    );
}

#[tokio::test]
async fn dynamodb_allowed_and_denied() {
    let harness = Harness::start().await;
    harness
        .dynamodb()
        .get_item()
        .table_name("orders")
        .key("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect("allowed request succeeds");
    assert_eq!(harness.upstream.received().len(), 1);

    let error = harness
        .dynamodb()
        .put_item()
        .table_name("orders")
        .item("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(
        error.message(),
        Some(
            "User: arn:aws:iam::123456789012:user/alice is not authorized to perform: \
             dynamodb:PutItem on resource: arn:aws:dynamodb:us-east-1:123456789012:table/orders \
             because no identity-based policy allows the dynamodb:PutItem action"
        )
    );
    assert_eq!(error.raw_response().unwrap().status().as_u16(), 400);
    assert_eq!(harness.upstream.received().len(), 1);
}

#[tokio::test]
async fn sqs_allowed_and_denied() {
    let harness = Harness::start().await;
    let queue = |name: &str| format!("{}/123456789012/{name}", harness.endpoint);
    harness
        .sqs()
        .send_message()
        .queue_url(queue("jobs"))
        .message_body("work")
        .send()
        .await
        .expect("allowed request succeeds");
    assert_eq!(harness.upstream.received().len(), 1);

    let error = harness
        .sqs()
        .send_message()
        .queue_url(queue("other"))
        .message_body("work")
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(harness.upstream.received().len(), 1);
}

#[tokio::test]
async fn scp_hierarchy_and_principal_context_are_enforced() {
    let harness = Harness::start_with(
        "\x20   organization_config: org/organization.yaml\n\
         \x20   principal_context: alice-context.json\n",
    )
    .await;

    // The SCPs do not restrict S3.
    harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("file.txt")
        .send()
        .await
        .expect("allowed by the SCPs and the identity policy");

    // The account SCP denies DynamoDB even though the identity policy allows it.
    let error = harness
        .dynamodb()
        .get_item()
        .table_name("orders")
        .key("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect_err("denied by the SCP");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("with an explicit deny in a service control policy"),
        "{:?}",
        error.message()
    );

    // The SCP denies SQS unless aws:PrincipalTag/team is "data", which the
    // principal context file supplies.
    harness
        .sqs()
        .send_message()
        .queue_url(format!("{}/123456789012/jobs", harness.endpoint))
        .message_body("work")
        .send()
        .await
        .expect("the principal tag from the context file satisfies the SCP");
}

#[tokio::test]
async fn scp_condition_denies_without_the_principal_context() {
    let harness = Harness::start_with("\x20   organization_config: org/organization.yaml\n").await;
    let error = harness
        .sqs()
        .send_message()
        .queue_url(format!("{}/123456789012/jobs", harness.endpoint))
        .message_body("work")
        .send()
        .await
        .expect_err("no team tag, so the SCP denies");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn upstream_credentials_sign_the_forwarded_request() {
    const UPSTREAM_KEY: &str = "EMULATORUPSTREAMKEY0";
    const UPSTREAM_SECRET: &str = "upstream-secret";
    let harness = Harness::start_full(
        &format!(
            "upstream_credentials:\n\
             \x20 access_key_id: {UPSTREAM_KEY}\n\
             \x20 secret_access_key: {UPSTREAM_SECRET}\n"
        ),
        "",
    )
    .await;

    harness
        .s3()
        .put_object()
        .bucket("allowed-bucket")
        .key("signed/upload.txt")
        .body(ByteStream::from_static(b"payload bytes"))
        .send()
        .await
        .expect("allowed request succeeds");
    harness
        .dynamodb()
        .get_item()
        .table_name("orders")
        .key("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect("allowed request succeeds");

    // Check each forwarded request the way a signature-checking upstream
    // would: with the upstream's secret, against what actually arrived.
    let received = harness.upstream.received();
    assert_eq!(received.len(), 2);
    for forwarded in &received {
        let upstream_host = harness.upstream.address.to_string();
        assert_eq!(forwarded.host, upstream_host, "Host is the upstream's");
        let method = Method::from_bytes(forwarded.method.as_bytes()).unwrap();
        let mut request = HttpRequest::new(method, &upstream_host, &forwarded.target)
            .with_body(forwarded.body.clone());
        for (name, value) in forwarded.headers.iter().filter(|(name, _)| name != "host") {
            request = request.with_header(name, value);
        }
        let scope = CredentialScope::from_request(&request).unwrap();
        assert_eq!(scope.access_key_id(), UPSTREAM_KEY);
        let signed = SignedRequest::parse(&request, scope).unwrap();
        assert_eq!(signed.verify(&request, UPSTREAM_SECRET), Ok(()));
        assert!(signed.verify(&request, SECRET_KEY).is_err());
    }
}

/// Top-level settings that attach policies and context to resources.
const RESOURCES: &str = "resources:\n\
    \x20 - arns: ['arn:aws:s3:::allowed-bucket', 'arn:aws:s3:::allowed-bucket/*']\n\
    \x20   resource_policies: [resources/bucket-policy.json]\n\
    \x20 - arns: ['arn:aws:sqs:us-east-1:123456789012:shared']\n\
    \x20   resource_policies: [resources/queue-policy.json]\n\
    \x20 - arns: ['arn:aws:dynamodb:*:123456789012:table/orders']\n\
    \x20   resource_policies: [resources/table-policy.json]\n\
    \x20   resource_context: resources/table-context.json\n";

#[tokio::test]
async fn resource_policy_deny_overrides_the_identity_policy() {
    let harness = Harness::start_full(RESOURCES, "").await;
    let get = |key: &'static str| {
        harness
            .s3()
            .get_object()
            .bucket("allowed-bucket")
            .key(key)
            .send()
    };
    get("reports/q4.txt")
        .await
        .expect("the bucket policy does not cover this key");
    let error = get("archive/2019.txt")
        .await
        .expect_err("denied by the bucket policy");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("with an explicit deny in a resource-based policy"),
        "{:?}",
        error.message()
    );
    assert_eq!(harness.upstream.received().len(), 1);
}

#[tokio::test]
async fn resource_policy_allow_grants_same_account_access() {
    let queue = |harness: &Harness| format!("{}/123456789012/shared", harness.endpoint);

    // Without the queue policy, nothing allows alice to send to "shared".
    let harness = Harness::start().await;
    let error = harness
        .sqs()
        .send_message()
        .queue_url(queue(&harness))
        .message_body("work")
        .send()
        .await
        .expect_err("no policy allows it");
    assert_eq!(error.code(), Some("AccessDeniedException"));

    let harness = Harness::start_full(RESOURCES, "").await;
    harness
        .sqs()
        .send_message()
        .queue_url(queue(&harness))
        .message_body("work")
        .send()
        .await
        .expect("the queue policy allows alice");
    assert_eq!(harness.upstream.received().len(), 1);
}

#[tokio::test]
async fn resource_context_supplies_resource_tags() {
    let harness = Harness::start_full(RESOURCES, "").await;
    let error = harness
        .dynamodb()
        .get_item()
        .table_name("orders")
        .key("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect_err("the table is tagged restricted");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("with an explicit deny in a resource-based policy"),
        "{:?}",
        error.message()
    );
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn vpc_endpoint_policy_limits_every_request() {
    let harness = Harness::start_full(
        "vpc_endpoint_policies: [resources/s3-only-endpoint.json]\n",
        "",
    )
    .await;
    harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("file.txt")
        .send()
        .await
        .expect("the endpoint policy allows S3");
    let error = harness
        .dynamodb()
        .get_item()
        .table_name("orders")
        .key("id", AttributeValue::S("1".into()))
        .send()
        .await
        .expect_err("the endpoint policy allows only S3");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("because no VPC endpoint policy allows the dynamodb:GetItem action"),
        "{:?}",
        error.message()
    );
}
