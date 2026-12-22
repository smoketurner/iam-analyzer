//! End-to-end tests: real AWS SDK clients send requests through the proxy to
//! a fake upstream. The SDKs sign the requests, so these tests also check
//! that signature verification accepts what real clients put on the wire.

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_in_result,
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

mod support;

use std::collections::HashMap;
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

impl Received {
    /// The request as the upstream saw it, to check its signature.
    fn as_request(&self) -> HttpRequest {
        let method = Method::from_bytes(self.method.as_bytes()).unwrap();
        let mut request = HttpRequest::new(method, &self.host, &self.target)
            .unwrap()
            .with_body(self.body.clone());
        for (name, value) in self.headers.iter().filter(|(name, _)| name != "host") {
            request = request.with_header(name, value).unwrap();
        }
        request
    }
}

/// An upstream that records requests and answers like an emulator would.
#[derive(Debug, Clone)]
struct FakeUpstream {
    address: SocketAddr,
    received: Arc<Mutex<Vec<Received>>>,
    /// Resource-based policies by bucket name, queue name or table ARN.
    policies: Arc<Mutex<HashMap<String, String>>>,
}

impl FakeUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Self {
            address: listener.local_addr().unwrap(),
            received: Arc::default(),
            policies: Arc::default(),
        };
        let shared = upstream.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let shared = shared.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let shared = shared.clone();
                        async move { Ok::<_, Infallible>(shared.answer(request).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        upstream
    }

    /// Attach a resource-based policy to a bucket (by name), a queue (by
    /// name) or a table (by ARN).
    fn attach(&self, resource: &str, policy: &str) {
        self.policies
            .lock()
            .unwrap()
            .insert(resource.to_string(), policy.to_string());
    }

    /// The answer to a request that reads a resource's policy, in the
    /// service's documented shape, or `None` for any other request.
    fn policy_read(&self, received: &Received) -> Option<Response<Full<Bytes>>> {
        let policies = self.policies.lock().unwrap();
        let body: serde_json::Value = serde_json::from_slice(&received.body).unwrap_or_default();
        let target = received
            .headers
            .iter()
            .find(|(name, _)| name == "x-amz-target")
            .map(|(_, value)| value.as_str());
        let reply = |status: u16, body: String| {
            Response::builder()
                .status(status)
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        };
        let json_error = |name: &str| reply(400, format!(r#"{{"__type":"com.amazonaws#{name}"}}"#));
        match target {
            None if received.method == "GET" && received.target.ends_with("?policy") => {
                let bucket = received
                    .target
                    .trim_start_matches('/')
                    .trim_end_matches("?policy");
                Some(match policies.get(bucket) {
                    Some(policy) if policy == "BROKEN" => reply(500, "<Error/>".to_string()),
                    Some(policy) => reply(200, policy.clone()),
                    None => reply(
                        404,
                        "<Error><Code>NoSuchBucketPolicy</Code></Error>".to_string(),
                    ),
                })
            }
            Some("AmazonSQS.GetQueueUrl") => {
                let name = body["QueueName"].as_str().unwrap();
                let account = body["QueueOwnerAWSAccountId"].as_str().unwrap();
                Some(match name {
                    "missing" => json_error("QueueDoesNotExist"),
                    _ => reply(
                        200,
                        serde_json::json!({ "QueueUrl": format!("http://fake/{account}/{name}") })
                            .to_string(),
                    ),
                })
            }
            Some("AmazonSQS.GetQueueAttributes") if body["AttributeNames"][0] == "Policy" => {
                let url = body["QueueUrl"].as_str().unwrap();
                let name = url.rsplit('/').next().unwrap();
                Some(match policies.get(name) {
                    Some(policy) => reply(
                        200,
                        serde_json::json!({ "Attributes": { "Policy": policy } }).to_string(),
                    ),
                    None => reply(200, "{}".to_string()),
                })
            }
            Some("TrentService.GetKeyPolicy") => {
                Some(match policies.get(body["KeyId"].as_str().unwrap()) {
                    Some(policy) => reply(200, serde_json::json!({ "Policy": policy }).to_string()),
                    None => json_error("NotFoundException"),
                })
            }
            // IAM: this upstream has no roles.
            None if received.body.starts_with(b"Action=GetRole&") => Some(reply(
                404,
                "<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>"
                    .to_string(),
            )),
            Some("DynamoDB_20120810.GetResourcePolicy") => {
                Some(match policies.get(body["ResourceArn"].as_str().unwrap()) {
                    Some(policy) => reply(200, serde_json::json!({ "Policy": policy }).to_string()),
                    None => json_error("PolicyNotFoundException"),
                })
            }
            _ => None,
        }
    }

    async fn answer(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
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
        let received = Received {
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
        };
        let policy_read = self.policy_read(&received);
        self.received.lock().unwrap().push(received);
        if let Some(response) = policy_read {
            return response;
        }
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

    /// The requests that read a resource's policy.
    fn policy_reads(&self) -> Vec<Received> {
        let is_read = |received: &Received| self.policy_read(received).is_some();
        self.received().into_iter().filter(is_read).collect()
    }

    /// The client requests the proxy forwarded.
    fn forwarded(&self) -> Vec<Received> {
        let is_read = |received: &Received| self.policy_read(received).is_some();
        self.received()
            .into_iter()
            .filter(|received| !is_read(received))
            .collect()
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

    fn kms(&self) -> aws_sdk_kms::Client {
        SdkClients::new(&self.endpoint).kms()
    }

    fn lambda(&self) -> aws_sdk_lambda::Client {
        SdkClients::new(&self.endpoint).lambda()
    }

    fn sts(&self) -> aws_sdk_sts::Client {
        SdkClients::new(&self.endpoint).sts()
    }

    /// A proxy whose config declares the roles the STS tests assume.
    async fn start_with_roles() -> Self {
        Self::start_full(ROLES, "").await
    }

    /// Assume `role/reader` as alice and return the session's credentials.
    async fn reader_session(&self) -> aws_sdk_sts::types::Credentials {
        self.sts()
            .assume_role()
            .role_arn("arn:aws:iam::123456789012:role/reader")
            .role_session_name("ci-run")
            .send()
            .await
            .expect("alice may assume the role")
            .credentials
            .expect("AssumeRole returns credentials")
    }
}

/// The `roles` section of the config the STS tests use.
const ROLES: &str = "roles:\n\
    \x20 - arn: arn:aws:iam::123456789012:role/reader\n\
    \x20   trust_policy: roles/reader-trust.json\n\
    \x20   identity_policies: [roles/reader.json]\n\
    \x20 - arn: arn:aws:iam::123456789012:role/partner\n\
    \x20   trust_policy: roles/partner-trust.json\n\
    \x20   identity_policies: [roles/reader.json]\n\
    \x20 - arn: arn:aws:iam::123456789012:role/bob-only\n\
    \x20   trust_policy: roles/bob-only-trust.json\n\
    \x20   identity_policies: [roles/reader.json]\n\
    \x20 - arn: arn:aws:iam::123456789012:role/team/data/pathed\n\
    \x20   trust_policy: roles/reader-trust.json\n\
    \x20   identity_policies: [roles/pathed.json]\n";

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

    let received = harness.upstream.forwarded();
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
    let received = harness.upstream.forwarded();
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
    assert!(harness.upstream.forwarded().is_empty());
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
    assert!(harness.upstream.forwarded().is_empty());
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
    assert!(harness.upstream.forwarded().is_empty());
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
    assert!(harness.upstream.forwarded().is_empty());
}

#[tokio::test]
async fn s3_unsupported_variant_fails_closed() {
    let harness = Harness::start().await;
    // GetObject with a versionId needs another action than GetObject, and
    // the resolver has no mapping for it, so it must not be forwarded even
    // though the policy allows s3:GetObject on this key.
    let error = harness
        .s3()
        .head_object()
        .bucket("allowed-bucket")
        .key("file.txt")
        .version_id("3")
        .send()
        .await
        .expect_err("rejected");
    assert_eq!(error.raw_response().unwrap().status().as_u16(), 501);
    assert!(harness.upstream.forwarded().is_empty());
}

const KEY_ID: &str = "11111111-2222-3333-4444-555555555555";
const KEY_ARN: &str = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555";

/// The default key policy, which lets IAM policies in the account grant
/// access to the key.
const KEY_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
    "Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*","Resource":"*"}]}"#;

/// KMS speaks awsJson1_1; the key policy is read from the upstream.
#[tokio::test]
async fn kms_allowed_and_denied() {
    let harness = Harness::start().await;
    harness.upstream.attach(KEY_ARN, KEY_POLICY);
    harness
        .kms()
        .encrypt()
        .key_id(KEY_ID)
        .plaintext(aws_sdk_kms::primitives::Blob::new("secret"))
        .send()
        .await
        .expect("allowed request succeeds");
    assert_eq!(harness.upstream.forwarded().len(), 1);

    let error = harness
        .kms()
        .encrypt()
        .key_id("99999999-2222-3333-4444-555555555555")
        .plaintext(aws_sdk_kms::primitives::Blob::new("secret"))
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(
        error.message(),
        Some(
            "User: arn:aws:iam::123456789012:user/alice is not authorized to perform: \
             kms:Encrypt on resource: \
             arn:aws:kms:us-east-1:123456789012:key/99999999-2222-3333-4444-555555555555 \
             because no resource-based policy allows the kms:Encrypt action"
        )
    );
    assert_eq!(harness.upstream.forwarded().len(), 1);
}

/// Lambda speaks restJson1: the operation is found by method and path, and
/// a denial is named in the `X-Amzn-Errortype` header.
#[tokio::test]
async fn lambda_is_routed_by_path_and_denied_in_rest_json() {
    let harness = Harness::start().await;
    harness
        .lambda()
        .invoke()
        .function_name("reports")
        .send()
        .await
        .expect("allowed request succeeds");
    assert_eq!(harness.upstream.forwarded().len(), 1);

    let error = harness
        .lambda()
        .invoke()
        .function_name("billing")
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    let response = error.raw_response().unwrap();
    assert_eq!(response.status().as_u16(), 403);
    assert_eq!(
        response.headers().get("x-amzn-errortype"),
        Some("AccessDeniedException")
    );
    assert!(error.message().unwrap().contains(
        "lambda:InvokeFunction on resource: arn:aws:lambda:us-east-1:123456789012:function:billing"
    ));
    assert_eq!(harness.upstream.forwarded().len(), 1);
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
    assert_eq!(harness.upstream.forwarded().len(), 1);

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
    assert_eq!(harness.upstream.forwarded().len(), 1);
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
    assert_eq!(harness.upstream.forwarded().len(), 1);

    let error = harness
        .sqs()
        .send_message()
        .queue_url(queue("other"))
        .message_body("work")
        .send()
        .await
        .expect_err("denied");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(harness.upstream.forwarded().len(), 1);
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
    assert!(harness.upstream.forwarded().is_empty());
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

    // Check each request the way a signature-checking upstream would: with
    // the upstream's secret, against what actually arrived. That covers the
    // two forwarded requests and the policy read before each.
    assert_eq!(harness.upstream.forwarded().len(), 2);
    assert_eq!(harness.upstream.policy_reads().len(), 2);
    let received = harness.upstream.received();
    for forwarded in &received {
        let upstream_host = harness.upstream.address.to_string();
        assert_eq!(forwarded.host, upstream_host, "Host is the upstream's");
        let request = forwarded.as_request();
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
    assert_eq!(harness.upstream.forwarded().len(), 1);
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
    assert_eq!(harness.upstream.forwarded().len(), 1);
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
    assert!(harness.upstream.forwarded().is_empty());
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

/// Like `resources/bucket-policy.json`, as a test would attach it at run
/// time.
const ARCHIVE_DENY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny",
    "Principal":{"AWS":"arn:aws:iam::123456789012:user/alice"},"Action":"s3:GetObject",
    "Resource":"arn:aws:s3:::allowed-bucket/archive/*"}]}"#;

#[tokio::test]
async fn fetched_bucket_policy_is_evaluated_for_the_caller() {
    let harness = Harness::start().await;
    let get = |key: &'static str| {
        harness
            .s3()
            .get_object()
            .bucket("allowed-bucket")
            .key(key)
            .send()
    };

    // No bucket policy yet: the upstream answers NoSuchBucketPolicy.
    get("archive/2019.txt")
        .await
        .expect("only the identity policy applies");

    harness.upstream.attach("allowed-bucket", ARCHIVE_DENY);
    get("reports/q4.txt")
        .await
        .expect("the bucket policy does not cover this key");
    let error = get("archive/2019.txt")
        .await
        .expect_err("denied by the bucket policy read from the upstream");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("with an explicit deny in a resource-based policy"),
        "{:?}",
        error.message()
    );
    assert_eq!(harness.upstream.forwarded().len(), 2);

    // The policy is read once per request, path-style, with a signature
    // made with the caller's keys because the upstream has none of its own.
    let reads = harness.upstream.policy_reads();
    assert_eq!(reads.len(), 3);
    for read in &reads {
        assert_eq!(read.target, "/allowed-bucket?policy");
        let request = read.as_request();
        let scope = CredentialScope::from_request(&request).unwrap();
        assert_eq!(scope.access_key_id(), ACCESS_KEY);
        assert_eq!(scope.service(), "s3");
        SignedRequest::parse(&request, scope)
            .unwrap()
            .verify(&request, SECRET_KEY)
            .expect("the policy read is signed");
    }
}

#[tokio::test]
async fn fetched_queue_policy_grants_same_account_access() {
    let harness = Harness::start().await;
    let send = || {
        harness
            .sqs()
            .send_message()
            .queue_url(format!("{}/123456789012/shared", harness.endpoint))
            .message_body("work")
            .send()
    };
    let error = send().await.expect_err("no policy allows it yet");
    assert_eq!(error.code(), Some("AccessDeniedException"));

    harness.upstream.attach(
        "shared",
        include_str!("fixtures/resources/queue-policy.json"),
    );
    send().await.expect("the queue policy allows alice");
    assert_eq!(harness.upstream.forwarded().len(), 1);
}

#[tokio::test]
async fn fetched_table_policy_denies() {
    let harness = Harness::start().await;
    let get = || {
        harness
            .dynamodb()
            .get_item()
            .table_name("orders")
            .key("id", AttributeValue::S("1".into()))
            .send()
    };
    get().await.expect("the identity policy allows GetItem");

    harness.upstream.attach(
        "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",
            "Action":"dynamodb:GetItem","Resource":"*"}]}"#,
    );
    let error = get().await.expect_err("denied by the table policy");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(harness.upstream.forwarded().len(), 1);
}

#[tokio::test]
async fn a_policy_that_cannot_be_read_fails_closed() {
    let harness = Harness::start().await;
    harness.upstream.attach("allowed-bucket", "BROKEN");
    let error = harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("reports/q4.txt")
        .send()
        .await
        .expect_err("the bucket policy could not be read");
    assert!(
        error
            .message()
            .unwrap()
            .contains("reading a resource policy failed"),
        "{:?}",
        error.message()
    );
    assert!(harness.upstream.forwarded().is_empty());

    // So does a policy the analyzer does not accept.
    harness.upstream.attach("allowed-bucket", "not a policy");
    harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("reports/q4.txt")
        .send()
        .await
        .expect_err("the bucket policy is not valid");
    assert!(harness.upstream.forwarded().is_empty());
}

#[tokio::test]
async fn configured_resource_policies_are_not_fetched() {
    let harness = Harness::start_full(RESOURCES, "").await;
    harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("reports/q4.txt")
        .send()
        .await
        .expect("allowed");
    assert!(
        harness.upstream.policy_reads().is_empty(),
        "the config attaches a policy to this bucket"
    );

    // With the setting off nothing is read either.
    let harness = Harness::start_full("fetch_resource_policies: false\n", "").await;
    harness
        .s3()
        .get_object()
        .bucket("allowed-bucket")
        .key("reports/q4.txt")
        .send()
        .await
        .expect("allowed");
    assert!(harness.upstream.policy_reads().is_empty());
}

#[tokio::test]
async fn get_caller_identity_reports_the_configured_principal() {
    let harness = Harness::start().await;
    let identity = harness.sts().get_caller_identity().send().await.unwrap();
    assert_eq!(identity.arn(), Some("arn:aws:iam::123456789012:user/alice"));
    assert_eq!(identity.account(), Some("123456789012"));
    // The proxy answers; the upstream would report its own user.
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn assume_role_issues_credentials_that_carry_the_roles_permissions() {
    let harness = Harness::start_with_roles().await;
    let output = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/reader")
        .role_session_name("ci-run")
        .send()
        .await
        .expect("alice may assume the role");
    let user = output.assumed_role_user().unwrap();
    assert_eq!(
        user.arn(),
        "arn:aws:sts::123456789012:assumed-role/reader/ci-run"
    );
    assert!(user.assumed_role_id().ends_with(":ci-run"));
    let credentials = output.credentials().unwrap();
    assert!(credentials.access_key_id().starts_with("ASIA"));
    // AssumeRole is answered by the proxy and never reaches the upstream.
    assert!(harness.upstream.forwarded().is_empty());

    let clients = SdkClients::new(&harness.endpoint);
    let s3 = clients.s3_with_session(
        credentials.access_key_id(),
        credentials.secret_access_key(),
        credentials.session_token(),
    );
    // The role may read role-bucket...
    s3.get_object()
        .bucket("role-bucket")
        .key("report.txt")
        .send()
        .await
        .expect("the role allows this");
    // ...and the session has the role's permissions, not alice's.
    let error = s3
        .get_object()
        .bucket("allowed-bucket")
        .key("report.txt")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some("AccessDenied"));
    assert!(
        error
            .message()
            .unwrap()
            .contains("arn:aws:sts::123456789012:assumed-role/reader/ci-run"),
        "{:?}",
        error.message()
    );
    assert_eq!(harness.upstream.forwarded().len(), 1);

    // The session reports itself as the caller.
    let identity = clients
        .sts_with_session(
            credentials.access_key_id(),
            credentials.secret_access_key(),
            credentials.session_token(),
        )
        .get_caller_identity()
        .send()
        .await
        .unwrap();
    assert_eq!(
        identity.arn(),
        Some("arn:aws:sts::123456789012:assumed-role/reader/ci-run")
    );
    assert_eq!(identity.user_id(), Some(user.assumed_role_id()));
}

#[tokio::test]
async fn assume_role_is_denied_when_the_trust_policy_names_someone_else() {
    let harness = Harness::start_with_roles().await;
    let error = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/bob-only")
        .role_session_name("ci-run")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some("AccessDeniedException"));
}

#[tokio::test]
async fn assume_role_of_an_unknown_role_is_denied() {
    let harness = Harness::start_with_roles().await;
    let error = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/missing")
        .role_session_name("ci-run")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(harness.upstream.forwarded().is_empty());
}

#[tokio::test]
async fn assume_role_checks_the_external_id_condition() {
    let harness = Harness::start_with_roles().await;
    let assume = |external_id: Option<&str>| {
        harness
            .sts()
            .assume_role()
            .role_arn("arn:aws:iam::123456789012:role/partner")
            .role_session_name("ci-run")
            .set_external_id(external_id.map(str::to_string))
            .send()
    };
    assert_eq!(
        assume(None).await.unwrap_err().code(),
        Some("AccessDeniedException")
    );
    assert_eq!(
        assume(Some("wrong")).await.unwrap_err().code(),
        Some("AccessDeniedException")
    );
    assume(Some("partner-42"))
        .await
        .expect("the right external ID");
}

#[tokio::test]
async fn a_session_policy_narrows_the_session() {
    let harness = Harness::start_with_roles().await;
    let credentials = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/reader")
        .role_session_name("ci-run")
        .policy(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject",
                "Resource":"arn:aws:s3:::role-bucket/public/*"}]}"#,
        )
        .send()
        .await
        .unwrap()
        .credentials
        .unwrap();
    let s3 = SdkClients::new(&harness.endpoint).s3_with_session(
        credentials.access_key_id(),
        credentials.secret_access_key(),
        credentials.session_token(),
    );
    s3.get_object()
        .bucket("role-bucket")
        .key("public/a.txt")
        .send()
        .await
        .expect("inside the session policy");
    let error = s3
        .get_object()
        .bucket("role-bucket")
        .key("private/a.txt")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some("AccessDenied"));
}

#[tokio::test]
async fn a_malformed_session_policy_is_rejected() {
    let harness = Harness::start_with_roles().await;
    // AWS: "Using an incomplete ARN in a session policy will result in a
    // MalformedPolicyDocumentException error."
    // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
    let incomplete_arn = r#"{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3"}]}"#;
    for policy in ["{not a policy", incomplete_arn] {
        let error = harness
            .sts()
            .assume_role()
            .role_arn("arn:aws:iam::123456789012:role/reader")
            .role_session_name("ci-run")
            .policy(policy)
            .send()
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some("MalformedPolicyDocument"), "{policy}");
    }
}

#[tokio::test]
async fn assume_role_parameters_the_proxy_does_not_model_are_refused() {
    let harness = Harness::start_with_roles().await;
    let tag = aws_sdk_sts::types::Tag::builder()
        .key("team")
        .value("data")
        .build()
        .unwrap();
    let error = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/reader")
        .role_session_name("ci-run")
        .tags(tag)
        .send()
        .await
        .unwrap_err();
    assert!(
        error.message().unwrap().contains("not supported"),
        "{:?}",
        error.message()
    );
}

#[tokio::test]
async fn a_duration_outside_the_roles_range_is_rejected() {
    let harness = Harness::start_with_roles().await;
    let error = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/reader")
        .role_session_name("ci-run")
        .duration_seconds(7200)
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some("ValidationError"));
}

#[tokio::test]
async fn session_credentials_need_their_session_token() {
    let harness = Harness::start_with_roles().await;
    let credentials = harness.reader_session().await;
    let clients = SdkClients::new(&harness.endpoint);
    let get = |s3: aws_sdk_s3::Client| async move {
        s3.get_object()
            .bucket("role-bucket")
            .key("report.txt")
            .send()
            .await
    };
    // Without the token, and with another token, the keys are not accepted.
    let without = clients.s3_as(credentials.access_key_id(), credentials.secret_access_key());
    assert!(get(without).await.is_err());
    let wrong = clients.s3_with_session(
        credentials.access_key_id(),
        credentials.secret_access_key(),
        "not-the-token",
    );
    assert!(get(wrong).await.is_err());
    assert!(harness.upstream.forwarded().is_empty());
}

#[tokio::test]
async fn other_sts_operations_are_refused() {
    let harness = Harness::start_with_roles().await;
    let error = harness.sts().get_session_token().send().await.unwrap_err();
    assert!(
        error.message().unwrap().contains("GetSessionToken"),
        "{:?}",
        error.message()
    );
    assert!(harness.upstream.received().is_empty());
}

#[tokio::test]
async fn a_role_with_a_path_is_assumed_and_keeps_its_path_in_principal_arn() {
    let harness = Harness::start_with_roles().await;
    let output = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/team/data/pathed")
        .role_session_name("ci-run")
        .send()
        .await
        .expect("alice may assume the role");
    // The session ARN has the role's name without its path.
    assert_eq!(
        output.assumed_role_user().unwrap().arn(),
        "arn:aws:sts::123456789012:assumed-role/pathed/ci-run"
    );
    let credentials = output.credentials().unwrap();
    // The role's policy allows only when aws:PrincipalArn is the role's
    // ARN with its path.
    SdkClients::new(&harness.endpoint)
        .s3_with_session(
            credentials.access_key_id(),
            credentials.secret_access_key(),
            credentials.session_token(),
        )
        .get_object()
        .bucket("role-bucket")
        .key("report.txt")
        .send()
        .await
        .expect("aws:PrincipalArn carries the path");

    // The same role name under another path is another role.
    let error = harness
        .sts()
        .assume_role()
        .role_arn("arn:aws:iam::123456789012:role/pathed")
        .role_session_name("ci-run")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some("AccessDeniedException"));
}
