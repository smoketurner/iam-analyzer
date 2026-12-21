//! Tests against AWS Emulator: SDK clients send requests through the proxy
//! to a running emulator, so an allowed request does real work and a denied
//! one provably changes nothing.
//!
//! They are ignored by default. To run them, start the emulator with
//! authentication off (the proxy is the authentication layer and forwards
//! the client's own signature):
//!
//! ```bash
//! aws-emulator --telemetry off --auth off
//! AWS_EMULATOR_ENDPOINT=https://127.0.0.1:9297 \
//! AWS_EMULATOR_CA_BUNDLE=~/.aws/emulator/9297/ca.pem \
//!   cargo test -p iam-analyzer-proxy --test emulator_tests -- --ignored
//! ```
//!
//! The emulator's account ID is always `000000000000`, so the test identity
//! is a user in that account.

mod support;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_sdk_dynamodb::types::AttributeValue;
use aws_sdk_s3::config::Credentials;
use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::primitives::ByteStream;
use aws_sigv4::http_request::{
    PayloadChecksumKind, SignableBody, SignableRequest, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use iam_analyzer_proxy::{Proxy, ProxyConfig, Server};
use support::{ACCESS_KEY, SECRET_KEY, SdkClients};

/// A running AWS Emulator, reached directly (not through the proxy) to set
/// up resources and to check what a test left behind.
struct Emulator {
    endpoint: String,
    ca_bundle: PathBuf,
    client: reqwest::Client,
    /// Makes resource names unique, since the emulator's state is shared by
    /// every test and every run.
    run_id: String,
}

impl Emulator {
    fn from_env() -> Self {
        let variable = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| {
                panic!(
                    "{name} is not set; see the top of emulator_tests.rs for how to run these tests"
                )
            })
        };
        let endpoint = variable("AWS_EMULATOR_ENDPOINT")
            .trim_end_matches('/')
            .to_string();
        let ca_bundle = PathBuf::from(variable("AWS_EMULATOR_CA_BUNDLE"));
        let pem = std::fs::read(&ca_bundle).expect("AWS_EMULATOR_CA_BUNDLE is readable");
        let mut builder = reqwest::Client::builder().no_proxy();
        for certificate in reqwest::Certificate::from_pem_bundle(&pem).expect("a PEM bundle") {
            builder = builder.add_root_certificate(certificate);
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self {
            endpoint,
            ca_bundle,
            client: builder.build().unwrap(),
            run_id: format!("{}-{nanos}", std::process::id()),
        }
    }

    /// A resource name unique to this test.
    fn name(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.run_id)
    }

    /// Send a request straight to the emulator. It is signed because the
    /// emulator picks the service from the signature's credential scope;
    /// with `--auth off` it accepts any key.
    async fn send(
        &self,
        service: &str,
        method: reqwest::Method,
        path: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> reqwest::Response {
        let url = format!("{}{path}", self.endpoint);
        let identity = Credentials::new(ACCESS_KEY, SECRET_KEY, None, None, "test").into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region("us-east-1")
            .name(service)
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .unwrap()
            .into();
        let signable = SignableRequest::new(
            method.as_str(),
            &url,
            headers.iter().copied(),
            SignableBody::Bytes(body.as_bytes()),
        )
        .unwrap();
        let (instructions, _) = sign(signable, &params).unwrap().into_parts();

        let mut request = self.client.request(method, &url);
        for (name, value) in headers.iter().copied().chain(instructions.headers()) {
            request = request.header(name, value);
        }
        request
            .body(body)
            .send()
            .await
            .expect("the emulator is reachable")
    }

    /// Call an awsJson operation directly. Panics unless it succeeds.
    async fn json(
        &self,
        service: &str,
        target: &str,
        body: serde_json::Value,
    ) -> serde_json::Value {
        let headers = [
            ("content-type", "application/x-amz-json-1.0"),
            ("x-amz-target", target),
        ];
        let response = self
            .send(
                service,
                reqwest::Method::POST,
                "/",
                &headers,
                body.to_string(),
            )
            .await;
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{target} failed with {status}: {text}");
        serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
    }

    async fn create_bucket(&self, bucket: &str) {
        let response = self
            .send(
                "s3",
                reqwest::Method::PUT,
                &format!("/{bucket}"),
                &[],
                String::new(),
            )
            .await;
        assert!(
            response.status().is_success(),
            "CreateBucket: {}",
            response.status()
        );
    }

    async fn put_object(&self, bucket: &str, key: &str, body: &str) {
        let path = format!("/{bucket}/{key}");
        let response = self
            .send("s3", reqwest::Method::PUT, &path, &[], body.to_string())
            .await;
        assert!(
            response.status().is_success(),
            "PutObject: {}",
            response.status()
        );
    }

    /// The object's body, or `None` if it does not exist.
    async fn get_object(&self, bucket: &str, key: &str) -> Option<String> {
        let path = format!("/{bucket}/{key}");
        let response = self
            .send("s3", reqwest::Method::GET, &path, &[], String::new())
            .await;
        match response.status().as_u16() {
            200 => Some(response.text().await.unwrap()),
            404 => None,
            status => panic!("GetObject returned {status}"),
        }
    }

    /// Create a table and wait until it is active.
    async fn create_table(&self, table: &str) {
        self.json(
            "dynamodb",
            "DynamoDB_20120810.CreateTable",
            serde_json::json!({
                "TableName": table,
                "AttributeDefinitions": [{ "AttributeName": "id", "AttributeType": "S" }],
                "KeySchema": [{ "AttributeName": "id", "KeyType": "HASH" }],
                "BillingMode": "PAY_PER_REQUEST"
            }),
        )
        .await;
        for _ in 0..100 {
            let described = self
                .json(
                    "dynamodb",
                    "DynamoDB_20120810.DescribeTable",
                    serde_json::json!({ "TableName": table }),
                )
                .await;
            if described["Table"]["TableStatus"] == "ACTIVE" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("table {table} did not become active");
    }

    /// The item with this `id`, as DynamoDB JSON, or null.
    async fn get_item(&self, table: &str, id: &str) -> serde_json::Value {
        self.json(
            "dynamodb",
            "DynamoDB_20120810.GetItem",
            serde_json::json!({ "TableName": table, "Key": { "id": { "S": id } }, "ConsistentRead": true }),
        )
        .await["Item"]
            .clone()
    }

    /// Create a queue and return its URL.
    async fn create_queue(&self, queue: &str) -> String {
        self.json(
            "sqs",
            "AmazonSQS.CreateQueue",
            serde_json::json!({ "QueueName": queue }),
        )
        .await["QueueUrl"]
            .as_str()
            .expect("CreateQueue returns a QueueUrl")
            .to_string()
    }

    /// Number of messages visible in the queue.
    async fn message_count(&self, queue_url: &str) -> String {
        self.json(
            "sqs",
            "AmazonSQS.GetQueueAttributes",
            serde_json::json!({ "QueueUrl": queue_url, "AttributeNames": ["ApproximateNumberOfMessages"] }),
        )
        .await["Attributes"]["ApproximateNumberOfMessages"]
            .as_str()
            .expect("the attribute is returned")
            .to_string()
    }

    /// Start a proxy in front of the emulator and return clients for it.
    async fn proxy(&self) -> SdkClients {
        let yaml = format!(
            "upstream: {}\n\
             upstream_ca_bundle: {}\n\
             identities:\n\
             \x20 - access_key_id: {ACCESS_KEY}\n\
             \x20   secret_access_key: {SECRET_KEY}\n\
             \x20   principal_arn: arn:aws:iam::000000000000:user/alice\n\
             \x20   identity_policies: [emulator-alice.json]\n",
            self.endpoint,
            self.ca_bundle.display()
        );
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let config = ProxyConfig::parse(&yaml, fixtures).unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), Proxy::new(&config).unwrap())
            .await
            .unwrap();
        let clients = SdkClients::new(&format!("http://{}", server.local_addr().unwrap()));
        tokio::spawn(server.serve());
        clients
    }
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn s3_allowed_requests_round_trip_through_the_emulator() {
    let emulator = Emulator::from_env();
    let bucket = emulator.name("iam-proxy-allowed");
    emulator.create_bucket(&bucket).await;
    let s3 = emulator.proxy().await.s3();

    s3.put_object()
        .bucket(&bucket)
        .key("reports/q4.txt")
        .body(ByteStream::from_static(b"written through the proxy"))
        .send()
        .await
        .expect("PutObject is allowed");
    assert_eq!(
        emulator
            .get_object(&bucket, "reports/q4.txt")
            .await
            .as_deref(),
        Some("written through the proxy"),
        "the emulator stored what the client sent"
    );

    let output = s3
        .get_object()
        .bucket(&bucket)
        .key("reports/q4.txt")
        .send()
        .await
        .expect("GetObject is allowed");
    let body = output.body.collect().await.unwrap().into_bytes();
    assert_eq!(&body[..], b"written through the proxy");
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn s3_denied_requests_never_reach_the_emulator() {
    let emulator = Emulator::from_env();
    let bucket = emulator.name("iam-proxy-denied");
    emulator.create_bucket(&bucket).await;
    emulator.put_object(&bucket, "existing.txt", "secret").await;
    let s3 = emulator.proxy().await.s3();

    let error = s3
        .get_object()
        .bucket(&bucket)
        .key("existing.txt")
        .send()
        .await
        .expect_err("the policy does not cover this bucket");
    assert_eq!(error.code(), Some("AccessDenied"));

    let error = s3
        .put_object()
        .bucket(&bucket)
        .key("new.txt")
        .body(ByteStream::from_static(b"should not land"))
        .send()
        .await
        .expect_err("the policy does not cover this bucket");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert_eq!(
        emulator.get_object(&bucket, "new.txt").await,
        None,
        "the denied write did not reach the emulator"
    );
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn s3_wrong_secret_is_rejected_before_the_emulator() {
    let emulator = Emulator::from_env();
    let bucket = emulator.name("iam-proxy-allowed");
    emulator.create_bucket(&bucket).await;
    let clients = emulator.proxy().await;

    let error = clients
        .s3_as(ACCESS_KEY, "not-the-secret")
        .put_object()
        .bucket(&bucket)
        .key("forged.txt")
        .body(ByteStream::from_static(b"forged"))
        .send()
        .await
        .expect_err("the signature does not match");
    assert_eq!(error.code(), Some("SignatureDoesNotMatch"));
    assert_eq!(emulator.get_object(&bucket, "forged.txt").await, None);
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn dynamodb_allows_writes_and_reads_but_not_deletes() {
    let emulator = Emulator::from_env();
    let table = emulator.name("iam-proxy");
    emulator.create_table(&table).await;
    let dynamodb = emulator.proxy().await.dynamodb();

    dynamodb
        .put_item()
        .table_name(&table)
        .item("id", AttributeValue::S("order-1".into()))
        .item("status", AttributeValue::S("paid".into()))
        .send()
        .await
        .expect("PutItem is allowed");
    let output = dynamodb
        .get_item()
        .table_name(&table)
        .key("id", AttributeValue::S("order-1".into()))
        .consistent_read(true)
        .send()
        .await
        .expect("GetItem is allowed");
    assert_eq!(
        output.item().and_then(|item| item.get("status")),
        Some(&AttributeValue::S("paid".into()))
    );

    let error = dynamodb
        .delete_item()
        .table_name(&table)
        .key("id", AttributeValue::S("order-1".into()))
        .send()
        .await
        .expect_err("DeleteItem is not in the policy");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(
        emulator.get_item(&table, "order-1").await["status"]["S"],
        "paid",
        "the item is still there"
    );
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn sqs_sends_only_to_allowed_queues() {
    let emulator = Emulator::from_env();
    let allowed = emulator
        .create_queue(&emulator.name("iam-proxy-allowed"))
        .await;
    let denied = emulator
        .create_queue(&emulator.name("iam-proxy-denied"))
        .await;
    let sqs = emulator.proxy().await.sqs();

    sqs.send_message()
        .queue_url(&allowed)
        .message_body("work")
        .send()
        .await
        .expect("SendMessage to the allowed queue");
    let received = sqs
        .receive_message()
        .queue_url(&allowed)
        .send()
        .await
        .expect("ReceiveMessage from the allowed queue");
    assert_eq!(received.messages()[0].body(), Some("work"));

    let error = sqs
        .send_message()
        .queue_url(&denied)
        .message_body("work")
        .send()
        .await
        .expect_err("the policy does not cover this queue");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert_eq!(emulator.message_count(&denied).await, "0");
}
