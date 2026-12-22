//! Tests against AWS Emulator: SDK clients send requests through the proxy
//! to a running emulator, so an allowed request does real work and a denied
//! one provably changes nothing.
//!
//! They are ignored by default. `tests/run-emulator-tests.sh` starts the
//! emulator and runs them. To run them against an emulator you started:
//!
//! ```bash
//! AWS_EMULATOR_ENDPOINT=https://127.0.0.1:9297 \
//! AWS_EMULATOR_CA_BUNDLE=~/.aws/emulator/9297/ca.pem \
//! AWS_EMULATOR_CREDENTIALS_FILE=~/.aws/emulator/9297/emulator_credentials \
//!   cargo test -p iam-analyzer-proxy --test emulator_tests -- --ignored
//! ```
//!
//! With the credentials file set, the proxy signs each forwarded request
//! with the emulator's own keys. Leave it unset only for an emulator started
//! with `--auth off`.
//!
//! The emulator's account ID is always `000000000000`, so the test identity
//! is a user in that account.

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

mod support;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_sdk_dynamodb::types::AttributeValue;
use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::primitives::ByteStream;
use http::{Method, Request, Response, StatusCode};
use iam_analyzer_proxy::credentials::CredentialsFileConfig;
use iam_analyzer_proxy::{
    Proxy, ProxyConfig, Server, Upstream, UpstreamCredentials, UpstreamCredentialsConfig,
};
use iam_analyzer_resolve::{CredentialScope, HttpRequest};
use support::{ACCESS_KEY, SECRET_KEY, SdkClients};

/// A running AWS Emulator, reached directly (not through the proxy under
/// test) to set up resources and to check what a test left behind.
struct Emulator {
    endpoint: String,
    ca_bundle: PathBuf,
    /// The emulator's credentials file. `None` when the emulator runs with
    /// `--auth off`.
    credentials_file: Option<PathBuf>,
    /// Signs and sends the direct requests.
    direct: Upstream,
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
        let credentials_file = std::env::var_os("AWS_EMULATOR_CREDENTIALS_FILE").map(PathBuf::from);

        let mut direct = Upstream::with_ca_bundle(&endpoint, Some(&ca_bundle)).unwrap();
        if let Some(file) = &credentials_file {
            let config = UpstreamCredentialsConfig::File(CredentialsFileConfig {
                file: file.clone(),
                profile: None,
            });
            direct =
                direct.with_credentials(UpstreamCredentials::load(&config, Path::new("")).unwrap());
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self {
            endpoint,
            ca_bundle,
            credentials_file,
            direct,
            run_id: format!("{}-{nanos}", std::process::id()),
        }
    }

    /// A resource name unique to this test.
    fn name(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.run_id)
    }

    /// Send a request straight to the emulator, signed with its own keys
    /// when it has authentication on. The emulator picks the service from
    /// the signature's credential scope, so a request always carries one.
    async fn send(
        &self,
        service: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> Response<Vec<u8>> {
        let placeholder = format!(
            "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/20260101/us-east-1/{service}/aws4_request, \
             SignedHeaders=host, Signature=0"
        );
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", placeholder);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(body.into_bytes()).unwrap();
        let scope = CredentialScope::from_request(&HttpRequest::from(request.clone())).unwrap();
        let response = self.direct.forward(request, &scope).await;
        assert_ne!(
            response.status(),
            StatusCode::BAD_GATEWAY,
            "the emulator is not reachable: {}",
            String::from_utf8_lossy(response.body())
        );
        response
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
            .send(service, Method::POST, "/", &headers, body.to_string())
            .await;
        let status = response.status();
        let text = String::from_utf8_lossy(response.body());
        assert!(status.is_success(), "{target} failed with {status}: {text}");
        serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
    }

    async fn create_bucket(&self, bucket: &str) {
        let response = self
            .send("s3", Method::PUT, &format!("/{bucket}"), &[], String::new())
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
            .send("s3", Method::PUT, &path, &[], body.to_string())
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
            .send("s3", Method::GET, &path, &[], String::new())
            .await;
        match response.status().as_u16() {
            200 => Some(String::from_utf8_lossy(response.body()).into_owned()),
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

    /// Upstream settings that tell the proxy where the emulator's files are.
    fn upstream_settings(&self) -> String {
        let credentials = match &self.credentials_file {
            Some(file) => format!("upstream_credentials:\n  file: {}\n", file.display()),
            None => String::new(),
        };
        format!(
            "upstream_ca_bundle: {}\n{credentials}",
            self.ca_bundle.display()
        )
    }

    /// Start a proxy in front of the emulator, told where the emulator's
    /// files are, and return clients for it.
    async fn proxy(&self) -> SdkClients {
        self.proxy_with(&self.upstream_settings()).await
    }

    /// Make sure the IAM user the test identity stands for exists in the
    /// emulator, which only stores a policy whose principals it knows.
    async fn create_alice(&self) {
        let headers = [("content-type", "application/x-www-form-urlencoded")];
        let body = "Action=CreateUser&UserName=alice&Version=2010-05-08".to_string();
        let response = self.send("iam", Method::POST, "/", &headers, body).await;
        let text = String::from_utf8_lossy(response.body());
        assert!(
            response.status().is_success() || text.contains("EntityAlreadyExists"),
            "CreateUser: {} {text}",
            response.status()
        );
    }

    /// Call an IAM operation directly and return the response body.
    /// Panics unless it succeeds.
    async fn iam(&self, action: &str, parameters: &[(&str, &str)]) -> String {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("Action", action)
            .append_pair("Version", "2010-05-08");
        for (name, value) in parameters {
            form.append_pair(name, value);
        }
        let headers = [("content-type", "application/x-www-form-urlencoded")];
        let response = self
            .send("iam", Method::POST, "/", &headers, form.finish())
            .await;
        let text = String::from_utf8_lossy(response.body()).into_owned();
        assert!(
            response.status().is_success(),
            "{action}: {} {text}",
            response.status()
        );
        text
    }

    /// Create a role in the emulator's IAM that `principal_arn` may assume,
    /// with one inline policy, and return its ARN.
    async fn create_role(
        &self,
        name: &str,
        principal_arn: &str,
        policy: serde_json::Value,
    ) -> String {
        let trust = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": { "AWS": principal_arn },
                "Action": "sts:AssumeRole"
            }]
        })
        .to_string();
        self.iam(
            "CreateRole",
            &[("RoleName", name), ("AssumeRolePolicyDocument", &trust)],
        )
        .await;
        self.iam(
            "PutRolePolicy",
            &[
                ("RoleName", name),
                ("PolicyName", "inline"),
                ("PolicyDocument", &policy.to_string()),
            ],
        )
        .await;
        format!("arn:aws:iam::000000000000:role/{name}")
    }

    /// Create a managed policy in the emulator's IAM and return its ARN.
    async fn create_managed_policy(&self, name: &str, policy: serde_json::Value) -> String {
        self.iam(
            "CreatePolicy",
            &[
                ("PolicyName", name),
                ("PolicyDocument", &policy.to_string()),
            ],
        )
        .await;
        format!("arn:aws:iam::000000000000:policy/{name}")
    }

    /// A policy with one statement about alice.
    fn alice_policy(effect: &str, action: &str, resource: &str) -> String {
        serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": effect,
                "Principal": { "AWS": "arn:aws:iam::000000000000:user/alice" },
                "Action": action,
                "Resource": resource
            }]
        })
        .to_string()
    }

    async fn put_bucket_policy(&self, bucket: &str, policy: String) {
        let path = format!("/{bucket}?policy");
        let response = self.send("s3", Method::PUT, &path, &[], policy).await;
        assert!(
            response.status().is_success(),
            "PutBucketPolicy: {} {}",
            response.status(),
            String::from_utf8_lossy(response.body())
        );
    }

    /// Attach a policy to a table and wait until it can be read back:
    /// `GetResourcePolicy` is eventually consistent.
    async fn put_table_policy(&self, table_arn: &str, policy: String) {
        self.json(
            "dynamodb",
            "DynamoDB_20120810.PutResourcePolicy",
            serde_json::json!({ "ResourceArn": table_arn, "Policy": policy }),
        )
        .await;
        let headers = [
            ("content-type", "application/x-amz-json-1.0"),
            ("x-amz-target", "DynamoDB_20120810.GetResourcePolicy"),
        ];
        for _ in 0..100 {
            let body = serde_json::json!({ "ResourceArn": table_arn }).to_string();
            let response = self
                .send("dynamodb", Method::POST, "/", &headers, body)
                .await;
            if response.status().is_success() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the policy of {table_arn} did not become readable");
    }

    /// Start a proxy in front of the emulator with these upstream settings
    /// and return clients for it.
    async fn proxy_with(&self, upstream_settings: &str) -> SdkClients {
        let yaml = format!(
            "upstream: {}\n\
             {upstream_settings}\
             identities:\n\
             \x20 - access_key_id: {ACCESS_KEY}\n\
             \x20   secret_access_key: {SECRET_KEY}\n\
             \x20   principal_arn: arn:aws:iam::000000000000:user/alice\n\
             \x20   identity_policies: [emulator-alice.json]\n",
            self.endpoint,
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

/// With no upstream settings at all, the proxy detects the emulator and
/// finds the CA bundle and the credentials it wrote under
/// `~/.aws/emulator/<port>/`, so this needs the emulator to run as the same
/// user as the tests.
#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn the_emulator_is_detected_from_the_upstream_url() {
    let emulator = Emulator::from_env();
    let bucket = emulator.name("iam-proxy-allowed-located");
    emulator.create_bucket(&bucket).await;
    let s3 = emulator.proxy_with("").await.s3();

    s3.put_object()
        .bucket(&bucket)
        .key("reports/q4.txt")
        .body(ByteStream::from_static(b"signed with the located keys"))
        .send()
        .await
        .expect("PutObject is allowed and accepted by the emulator");
    assert_eq!(
        emulator
            .get_object(&bucket, "reports/q4.txt")
            .await
            .as_deref(),
        Some("signed with the located keys"),
    );
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn s3_bucket_policy_in_the_emulator_is_enforced_for_the_caller() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    let bucket = emulator.name("iam-proxy-allowed-policy");
    emulator.create_bucket(&bucket).await;
    emulator
        .put_bucket_policy(
            &bucket,
            Emulator::alice_policy(
                "Deny",
                "s3:PutObject",
                &format!("arn:aws:s3:::{bucket}/secret/*"),
            ),
        )
        .await;
    let s3 = emulator.proxy().await.s3();
    let put = |key: &'static str| {
        s3.put_object()
            .bucket(&bucket)
            .key(key)
            .body(ByteStream::from_static(b"data"))
            .send()
    };

    put("reports/q4.txt")
        .await
        .expect("the bucket policy does not cover this key");
    let error = put("secret/plan.txt")
        .await
        .expect_err("the bucket policy denies alice");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert!(
        error
            .message()
            .unwrap()
            .ends_with("with an explicit deny in a resource-based policy"),
        "{:?}",
        error.message()
    );
    assert_eq!(emulator.get_object(&bucket, "secret/plan.txt").await, None);
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn sqs_queue_policy_in_the_emulator_grants_access() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    // Not a queue the identity policy allows.
    let name = emulator.name("iam-proxy-shared");
    let queue_url = emulator.create_queue(&name).await;
    let sqs = emulator.proxy().await.sqs();
    let send = || {
        sqs.send_message()
            .queue_url(&queue_url)
            .message_body("work")
            .send()
    };

    let error = send().await.expect_err("no policy allows it yet");
    assert_eq!(error.code(), Some("AccessDeniedException"));

    let policy = Emulator::alice_policy(
        "Allow",
        "sqs:SendMessage",
        &format!("arn:aws:sqs:us-east-1:000000000000:{name}"),
    );
    emulator
        .json(
            "sqs",
            "AmazonSQS.SetQueueAttributes",
            serde_json::json!({ "QueueUrl": queue_url, "Attributes": { "Policy": policy } }),
        )
        .await;
    send().await.expect("the queue policy allows alice");
    assert_eq!(emulator.message_count(&queue_url).await, "1");
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn dynamodb_table_policy_in_the_emulator_is_enforced_for_the_caller() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    let table = emulator.name("iam-proxy-policy");
    emulator.create_table(&table).await;
    let table_arn = format!("arn:aws:dynamodb:us-east-1:000000000000:table/{table}");
    let dynamodb = emulator.proxy().await.dynamodb();
    let put = |id: &'static str| {
        dynamodb
            .put_item()
            .table_name(&table)
            .item("id", AttributeValue::S(id.into()))
            .send()
    };

    put("before").await.expect("the identity policy allows it");
    emulator
        .put_table_policy(
            &table_arn,
            Emulator::alice_policy("Deny", "dynamodb:PutItem", &table_arn),
        )
        .await;
    let error = put("after")
        .await
        .expect_err("the table policy denies alice");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(emulator.get_item(&table, "after").await.is_null());
}

/// The proxy reads the key policy from the emulator; the default key policy
/// lets the account's IAM policies decide.
#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn kms_encrypt_is_allowed_and_decrypt_denied() {
    let emulator = Emulator::from_env();
    let created = emulator
        .json("kms", "TrentService.CreateKey", serde_json::json!({}))
        .await;
    let key_id = created["KeyMetadata"]["KeyId"].as_str().unwrap();
    let kms = emulator.proxy().await.kms();

    let encrypted = kms
        .encrypt()
        .key_id(key_id)
        .plaintext(aws_sdk_kms::primitives::Blob::new("secret"))
        .send()
        .await
        .expect("the identity policy allows kms:Encrypt");
    let ciphertext = encrypted.ciphertext_blob().unwrap().clone();

    let error = kms
        .decrypt()
        .key_id(key_id)
        .ciphertext_blob(ciphertext)
        .send()
        .await
        .expect_err("kms:Decrypt is not allowed");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(error.message().unwrap().contains("kms:Decrypt"));
}

/// Lambda speaks restJson1, so the operation is found by method and path.
#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn lambda_is_routed_by_path() {
    let emulator = Emulator::from_env();
    let lambda = emulator.proxy().await.lambda();

    lambda
        .list_functions()
        .send()
        .await
        .expect("the identity policy allows lambda:ListFunctions");

    let error = lambda
        .get_function()
        .function_name("iam-proxy-reports")
        .send()
        .await
        .expect_err("lambda:GetFunction is not allowed");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    assert!(error.message().unwrap().contains(
        "lambda:GetFunction on resource: \
         arn:aws:lambda:us-east-1:000000000000:function:iam-proxy-reports"
    ));
}

/// An identity policy with one Allow statement.
fn allow(actions: &[&str], resource: &str) -> serde_json::Value {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{ "Effect": "Allow", "Action": actions, "Resource": resource }]
    })
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn a_role_in_the_emulator_is_assumed_through_the_proxy() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    // Not one of the buckets alice's own policy allows.
    let bucket = emulator.name("iam-proxy-role");
    emulator.create_bucket(&bucket).await;
    emulator.put_object(&bucket, "report.txt", "q4").await;
    let objects = format!("arn:aws:s3:::{bucket}/*");
    let role_name = emulator.name("iam-proxy-reader");
    let role_arn = emulator
        .create_role(
            &role_name,
            "arn:aws:iam::000000000000:user/alice",
            allow(&["s3:GetObject"], &objects),
        )
        .await;
    // A managed policy attached to the role is read too.
    let writer = emulator
        .create_managed_policy(
            &emulator.name("iam-proxy-writer"),
            allow(&["s3:PutObject"], &objects),
        )
        .await;
    emulator
        .iam(
            "AttachRolePolicy",
            &[("RoleName", &role_name), ("PolicyArn", &writer)],
        )
        .await;

    let clients = emulator.proxy().await;
    let alice = clients.s3();
    let error = alice
        .get_object()
        .bucket(&bucket)
        .key("report.txt")
        .send()
        .await
        .expect_err("alice herself has no access to this bucket");
    assert_eq!(error.code(), Some("AccessDenied"));

    let output = clients
        .sts()
        .assume_role()
        .role_arn(&role_arn)
        .role_session_name("ci-run")
        .send()
        .await
        .expect("the role's trust policy names alice");
    assert_eq!(
        output.assumed_role_user().unwrap().arn(),
        format!("arn:aws:sts::000000000000:assumed-role/{role_name}/ci-run")
    );
    let credentials = output.credentials().unwrap();
    let session = clients.s3_with_session(
        credentials.access_key_id(),
        credentials.secret_access_key(),
        credentials.session_token(),
    );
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
        Some(format!("arn:aws:sts::000000000000:assumed-role/{role_name}/ci-run").as_str())
    );
    let body = session
        .get_object()
        .bucket(&bucket)
        .key("report.txt")
        .send()
        .await
        .expect("the role's inline policy allows this")
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(&body[..], b"q4");
    session
        .put_object()
        .bucket(&bucket)
        .key("new.txt")
        .body(ByteStream::from_static(b"data"))
        .send()
        .await
        .expect("the role's managed policy allows this");
    assert_eq!(
        emulator.get_object(&bucket, "new.txt").await.as_deref(),
        Some("data")
    );
    let error = session
        .delete_object()
        .bucket(&bucket)
        .key("report.txt")
        .send()
        .await
        .expect_err("no policy of the role allows this");
    assert_eq!(error.code(), Some("AccessDenied"));
    assert_eq!(
        emulator.get_object(&bucket, "report.txt").await.as_deref(),
        Some("q4")
    );

    // A change to the role in the emulator applies to the running session.
    emulator
        .iam(
            "DeleteRolePolicy",
            &[("RoleName", &role_name), ("PolicyName", "inline")],
        )
        .await;
    let error = session
        .get_object()
        .bucket(&bucket)
        .key("report.txt")
        .send()
        .await
        .expect_err("the inline policy is gone");
    assert_eq!(error.code(), Some("AccessDenied"));
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn a_managed_session_policy_narrows_the_session() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    let bucket = emulator.name("iam-proxy-scoped");
    emulator.create_bucket(&bucket).await;
    emulator.put_object(&bucket, "public/a.txt", "a").await;
    emulator.put_object(&bucket, "private/a.txt", "a").await;
    let role_arn = emulator
        .create_role(
            &emulator.name("iam-proxy-scoped"),
            "arn:aws:iam::000000000000:user/alice",
            allow(&["s3:GetObject"], &format!("arn:aws:s3:::{bucket}/*")),
        )
        .await;
    let public_only = emulator
        .create_managed_policy(
            &emulator.name("iam-proxy-public-only"),
            allow(
                &["s3:GetObject"],
                &format!("arn:aws:s3:::{bucket}/public/*"),
            ),
        )
        .await;

    let clients = emulator.proxy().await;
    let credentials = clients
        .sts()
        .assume_role()
        .role_arn(&role_arn)
        .role_session_name("ci-run")
        .policy_arns(
            aws_sdk_sts::types::PolicyDescriptorType::builder()
                .arn(&public_only)
                .build(),
        )
        .send()
        .await
        .expect("alice may assume the role")
        .credentials
        .unwrap();
    let session = clients.s3_with_session(
        credentials.access_key_id(),
        credentials.secret_access_key(),
        credentials.session_token(),
    );
    let get = |key: &'static str| session.get_object().bucket(&bucket).key(key).send();
    get("public/a.txt")
        .await
        .expect("inside the session policy");
    let error = get("private/a.txt")
        .await
        .expect_err("outside the session policy");
    assert_eq!(error.code(), Some("AccessDenied"));
}

/// AWS: "Using an incomplete ARN in a session policy will result in a
/// MalformedPolicyDocumentException error."
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html>
#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn a_managed_session_policy_with_an_incomplete_arn_is_rejected() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    let role_arn = emulator
        .create_role(
            &emulator.name("iam-proxy-incomplete"),
            "arn:aws:iam::000000000000:user/alice",
            allow(&["s3:GetObject"], "*"),
        )
        .await;
    let incomplete = emulator
        .create_managed_policy(
            &emulator.name("iam-proxy-incomplete"),
            allow(&["s3:GetObject"], "arn:aws:s3"),
        )
        .await;

    let error = emulator
        .proxy()
        .await
        .sts()
        .assume_role()
        .role_arn(&role_arn)
        .role_session_name("ci-run")
        .policy_arns(
            aws_sdk_sts::types::PolicyDescriptorType::builder()
                .arn(&incomplete)
                .build(),
        )
        .send()
        .await
        .expect_err("an incomplete ARN is not allowed in a session policy");
    assert_eq!(error.code(), Some("MalformedPolicyDocument"));
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn a_role_that_trusts_someone_else_cannot_be_assumed() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    let role_arn = emulator
        .create_role(
            &emulator.name("iam-proxy-not-alice"),
            // The emulator's own user: forwarded to the emulator, this
            // AssumeRole would succeed.
            "arn:aws:iam::000000000000:user/emulator",
            allow(&["s3:GetObject"], "*"),
        )
        .await;
    let clients = emulator.proxy().await;
    let assume = |role_arn: String| {
        clients
            .sts()
            .assume_role()
            .role_arn(role_arn)
            .role_session_name("ci-run")
            .send()
    };
    let error = assume(role_arn)
        .await
        .expect_err("the trust policy does not name alice");
    assert_eq!(error.code(), Some("AccessDeniedException"));
    let error = assume("arn:aws:iam::000000000000:role/iam-proxy-no-such-role".to_string())
        .await
        .expect_err("the role does not exist");
    assert_eq!(error.code(), Some("AccessDeniedException"));

    // The proxy reports the caller, not the emulator's user.
    let identity = clients.sts().get_caller_identity().send().await.unwrap();
    assert_eq!(identity.arn(), Some("arn:aws:iam::000000000000:user/alice"));
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator; see the top of this file"]
async fn a_role_with_a_path_in_the_emulator_is_assumed_through_the_proxy() {
    let emulator = Emulator::from_env();
    emulator.create_alice().await;
    let bucket = emulator.name("iam-proxy-pathed");
    emulator.create_bucket(&bucket).await;
    emulator.put_object(&bucket, "report.txt", "q4").await;
    let role_name = emulator.name("iam-proxy-pathed");
    let role_arn = format!("arn:aws:iam::000000000000:role/team/data/{role_name}");
    let trust = Emulator::alice_policy("Allow", "sts:AssumeRole", "*");
    let trust = trust.replace(r#","Resource":"*""#, "");
    emulator
        .iam(
            "CreateRole",
            &[
                ("RoleName", &role_name),
                ("Path", "/team/data/"),
                ("AssumeRolePolicyDocument", &trust),
            ],
        )
        .await;
    // Allowed only when aws:PrincipalArn is the role's ARN with its path.
    let policy = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": format!("arn:aws:s3:::{bucket}/*"),
            "Condition": { "ArnEquals": { "aws:PrincipalArn": role_arn } }
        }]
    });
    emulator
        .iam(
            "PutRolePolicy",
            &[
                ("RoleName", &role_name),
                ("PolicyName", "inline"),
                ("PolicyDocument", &policy.to_string()),
            ],
        )
        .await;

    let clients = emulator.proxy().await;
    let output = clients
        .sts()
        .assume_role()
        .role_arn(&role_arn)
        .role_session_name("ci-run")
        .send()
        .await
        .expect("the role's trust policy names alice");
    assert_eq!(
        output.assumed_role_user().unwrap().arn(),
        format!("arn:aws:sts::000000000000:assumed-role/{role_name}/ci-run")
    );
    let credentials = output.credentials().unwrap();
    clients
        .s3_with_session(
            credentials.access_key_id(),
            credentials.secret_access_key(),
            credentials.session_token(),
        )
        .get_object()
        .bucket(&bucket)
        .key("report.txt")
        .send()
        .await
        .expect("aws:PrincipalArn carries the path");

    // The role's ARN without its path names no role.
    let error = clients
        .sts()
        .assume_role()
        .role_arn(format!("arn:aws:iam::000000000000:role/{role_name}"))
        .role_session_name("ci-run")
        .send()
        .await
        .expect_err("no role has this ARN");
    assert_eq!(error.code(), Some("AccessDeniedException"));
}
