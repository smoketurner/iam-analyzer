//! Checks the resolver's hand-written tables against data AWS publishes.
//!
//! The fixtures in `tests/fixtures/aws/` are extracts of:
//!
//! - the Service Reference
//!   (<https://servicereference.us-east-1.amazonaws.com/v1/s3/s3.json> and the
//!   same for `dynamodb` and `sqs`), documented at
//!   <https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html>
//! - the Smithy API models (<https://github.com/aws/api-models-aws>)
//!
//! `tests/fixtures/aws/refresh.py` regenerates them. If a test here fails
//! after a refresh, AWS changed something the resolver encodes: read the
//! governing AWS page before changing the table.

use std::collections::BTreeSet;

use iam_analyzer::Partition;
use iam_analyzer_resolve::{
    BucketName, Caller, DynamoDbOperation, HttpRequest, Method, Protocol, Queue, QueueTarget,
    ResolveError, ResolvedRequest, Resolver, S3Operation, Service, SqsOperation, TableName,
};
use serde_json::Value;

/// The two fixture documents.
struct AwsData {
    reference: Value,
    smithy: Value,
}

impl AwsData {
    fn load() -> Self {
        let read = |name: &str| -> Value {
            let path = format!("{}/tests/fixtures/aws/{name}", env!("CARGO_MANIFEST_DIR"));
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
        };
        Self {
            reference: read("service-reference.json"),
            smithy: read("smithy.json"),
        }
    }

    fn smithy(&self, service: Service) -> &Value {
        &self.smithy["services"][service.signing_name()]
    }

    /// `AuthorizedActions` of an operation, as `service:Action`.
    fn authorized_actions(&self, service: Service, operation: &str) -> BTreeSet<String> {
        self.reference["services"][service.signing_name()]["operations"][operation]
            .as_array()
            .unwrap_or_else(|| panic!("{operation} is not in the Service Reference"))
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect()
    }

    /// Resource type names of an action given as `service:Action`.
    fn resource_types(&self, service: Service, action: &str) -> Vec<String> {
        let name = action.split_once(':').unwrap().1;
        self.reference["services"][service.signing_name()]["action_resources"][name]
            .as_array()
            .unwrap_or_else(|| panic!("{action} is not in the Service Reference"))
            .iter()
            .map(|r| r.as_str().unwrap().to_string())
            .collect()
    }

    fn arn_formats(&self, service: Service, resource: &str) -> Vec<&str> {
        self.reference["services"][service.signing_name()]["resource_arn_formats"][resource]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect()
    }
}

/// Builds signed-looking requests and resolves them.
struct Harness {
    resolver: Resolver,
    caller: Caller,
}

impl Harness {
    const REGION: &'static str = "us-east-1";
    const S3_HOST: &'static str = "s3.us-east-1.amazonaws.com";

    fn new() -> Self {
        Self {
            // These tests pin the hand-written mappings; derived mappings
            // are covered in `derived_tests.rs`.
            resolver: Resolver::new().with_derived_mappings(false),
            caller: Caller::new(Partition::Aws, "123456789012"),
        }
    }

    fn sign(request: HttpRequest, service: Service) -> HttpRequest {
        request.with_header(
            "Authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/{}/{}/aws4_request, \
                 SignedHeaders=host, Signature=00",
                Self::REGION,
                service.signing_name()
            ),
        )
    }

    fn s3(
        &self,
        method: Method,
        target: &str,
        headers: &[(&str, &str)],
    ) -> Result<ResolvedRequest, ResolveError> {
        let mut request = HttpRequest::new(method, Self::S3_HOST, target);
        for (name, value) in headers {
            request = request.with_header(name, *value);
        }
        self.resolver
            .resolve(&Self::sign(request, Service::S3), &self.caller)
    }

    fn json(
        &self,
        service: Service,
        target: &str,
        body: &str,
    ) -> Result<ResolvedRequest, ResolveError> {
        let request = HttpRequest::new(Method::POST, "localhost", "/")
            .with_header("X-Amz-Target", target)
            .with_body(body);
        self.resolver
            .resolve(&Self::sign(request, service), &self.caller)
    }
}

#[test]
fn smithy_models_carry_no_iam_traits() {
    // The finding recorded in the crate README: none of the three public
    // models has an `aws.iam#*`, `aws.api#arn` or `aws.api#arnReference`
    // trait, so no action or ARN can be derived from Smithy alone. If this
    // fails after a refresh, AWS has started publishing them.
    let data = AwsData::load();
    for service in Service::ALL {
        assert_eq!(
            data.smithy(service)["iam_traits"],
            serde_json::json!([]),
            "{service:?}"
        );
    }
}

#[test]
fn services_match_their_smithy_service_shapes() {
    let data = AwsData::load();
    for service in Service::ALL {
        let model = data.smithy(service);
        assert_eq!(model["signing_name"], service.signing_name());
        assert_eq!(model["arn_namespace"], service.signing_name());
        let protocols: Vec<&str> = model["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        for protocol in service.protocols() {
            let traits: &[&str] = match protocol {
                Protocol::RestXml => &["aws.protocols#restXml"],
                Protocol::AwsJson1_0 => &["aws.protocols#awsJson1_0"],
                Protocol::AwsQuery => &["aws.protocols#awsQueryCompatible"],
                other => panic!("{service:?} is not hand-mapped in {other:?}"),
            };
            assert!(
                traits.iter().all(|t| protocols.contains(t)),
                "{service:?} {protocol:?}"
            );
        }
    }
    assert_eq!(
        data.smithy(Service::DynamoDb)["service_shape"],
        DynamoDbOperation::SERVICE_SHAPE
    );
    assert_eq!(
        data.smithy(Service::Sqs)["service_shape"],
        SqsOperation::SERVICE_SHAPE
    );
}

#[test]
fn arn_formats_match_the_service_reference() {
    let data = AwsData::load();
    assert_eq!(
        data.arn_formats(Service::S3, "bucket"),
        [BucketName::ARN_FORMAT]
    );
    assert_eq!(
        data.arn_formats(Service::S3, "object"),
        [BucketName::OBJECT_ARN_FORMAT]
    );
    assert_eq!(
        data.arn_formats(Service::DynamoDb, "table"),
        [TableName::ARN_FORMAT]
    );
    assert_eq!(data.arn_formats(Service::Sqs, "queue"), [Queue::ARN_FORMAT]);
}

#[test]
fn s3_http_bindings_match_the_smithy_model() {
    let data = AwsData::load();
    for operation in S3Operation::ALL {
        let model = &data.smithy(Service::S3)["operations"][operation.name()];
        assert_eq!(
            model["method"],
            operation.method().as_str(),
            "{operation:?}"
        );
        assert_eq!(model["uri"], operation.uri(), "{operation:?}");
        let query: Vec<&str> = model["query"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| q.as_str().unwrap())
            .collect();
        assert_eq!(query, operation.query_parameters(), "{operation:?}");
    }
}

#[test]
fn every_other_s3_operation_is_rejected() {
    // Build the most plain request the Smithy model allows for each S3
    // operation the resolver does not support, and require that it is not
    // resolved as one of the supported operations it shares a path with.
    let data = AwsData::load();
    let harness = Harness::new();
    let supported: BTreeSet<&str> = S3Operation::ALL.iter().map(|op| op.name()).collect();
    let operations = data.smithy(Service::S3)["operations"].as_object().unwrap();
    assert!(operations.len() > 100);

    let mut misrouted_checked = 0;
    for (name, model) in operations {
        // ListDirectoryBuckets is `GET /`, like ListBuckets, but on another
        // endpoint: "The HTTP Host header syntax is
        // s3express-control.region-code.amazonaws.com."
        // https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListDirectoryBuckets.html
        // The resolver only accepts the `s3.<region>` host, so `GET /` there
        // is ListBuckets.
        if supported.contains(name.as_str()) || name == "ListDirectoryBuckets" {
            continue;
        }
        let Ok(method) = Method::from_bytes(model["method"].as_str().unwrap().as_bytes()) else {
            continue;
        };
        let uri = model["uri"].as_str().unwrap();
        let (path, literals) = uri.split_once('?').unwrap_or((uri, ""));
        let path = path.replace("{Bucket}", "my-bucket").replace("{Key+}", "k");
        // `x-id=<Operation>` is an SDK hint a raw client need not send, so
        // it must not be what keeps the request from being misrouted.
        let mut query: Vec<String> = literals
            .split('&')
            .filter(|l| !l.is_empty() && !l.starts_with("x-id="))
            .map(str::to_string)
            .collect();
        for required in model["required_query"].as_array().unwrap() {
            query.push(format!("{}=1", required.as_str().unwrap()));
        }
        let target = format!("{path}?{}", query.join("&"));
        let headers: Vec<(&str, &str)> = model["required_headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h.as_str().unwrap(), "x"))
            .collect();

        let result = harness.s3(method.clone(), &target, &headers);
        assert!(
            matches!(result, Err(ResolveError::Unsupported(_))),
            "{name} ({} {target}) resolved as {result:?}",
            method.as_str()
        );

        // With derived mappings the request may resolve, but only as the
        // operation it is: never as a neighbour on the same path.
        let mut request = HttpRequest::new(method.clone(), Harness::S3_HOST, &target);
        for (header, value) in &headers {
            request = request.with_header(header, *value);
        }
        let derived =
            Resolver::new().resolve(&Harness::sign(request, Service::S3), &harness.caller);
        match derived {
            Ok(resolved) => {
                assert_eq!(resolved.operation().name(), name.as_str(), "{target}");
                misrouted_checked += 1;
            }
            Err(error) => assert!(
                matches!(error, ResolveError::Unsupported(_)),
                "{name}: {error}"
            ),
        }
    }
    assert!(
        misrouted_checked > 50,
        "only {misrouted_checked} S3 operations derived"
    );
}

#[test]
fn s3_actions_are_authorized_actions_of_their_operation() {
    let data = AwsData::load();
    let harness = Harness::new();
    type Headers = &'static [(&'static str, &'static str)];
    let cases: &[(S3Operation, Method, &str, Headers)] = &[
        (S3Operation::ListBuckets, Method::GET, "/", &[]),
        (S3Operation::ListObjects, Method::GET, "/my-bucket", &[]),
        (
            S3Operation::ListObjectsV2,
            Method::GET,
            "/my-bucket?list-type=2",
            &[],
        ),
        (S3Operation::HeadBucket, Method::HEAD, "/my-bucket", &[]),
        (
            S3Operation::CreateBucket,
            Method::PUT,
            "/my-bucket",
            &[
                ("x-amz-acl", "public-read"),
                ("x-amz-grant-read", "id=1"),
                ("x-amz-bucket-object-lock-enabled", "true"),
                ("x-amz-object-ownership", "BucketOwnerEnforced"),
            ],
        ),
        (S3Operation::DeleteBucket, Method::DELETE, "/my-bucket", &[]),
        (S3Operation::GetObject, Method::GET, "/my-bucket/k", &[]),
        (
            S3Operation::GetObject,
            Method::GET,
            "/my-bucket/k?versionId=1",
            &[],
        ),
        (S3Operation::HeadObject, Method::HEAD, "/my-bucket/k", &[]),
        (
            S3Operation::PutObject,
            Method::PUT,
            "/my-bucket/k",
            &[
                ("x-amz-acl", "private"),
                ("x-amz-grant-read", "id=1"),
                ("x-amz-tagging", "a=b"),
            ],
        ),
        (
            S3Operation::DeleteObject,
            Method::DELETE,
            "/my-bucket/k",
            &[("x-amz-bypass-governance-retention", "true")],
        ),
    ];

    let mut covered = BTreeSet::new();
    for (operation, method, target, headers) in cases {
        let resolved = harness.s3(method.clone(), target, headers).unwrap();
        assert_eq!(resolved.operation().name(), operation.name());
        covered.insert(operation.name());
        let authorized = data.authorized_actions(Service::S3, operation.name());
        for permission in resolved.permissions() {
            assert!(
                authorized.contains(permission.action()),
                "{} is not an authorized action of {}",
                permission.action(),
                operation.name()
            );
            // An action with no resource type is checked against "*".
            let types = data.resource_types(Service::S3, permission.action());
            assert_eq!(
                types.is_empty(),
                permission.resource().as_str() == "*",
                "{}",
                permission.action()
            );
            if !types.is_empty() {
                let expected = if target.contains("/k") {
                    "object"
                } else {
                    "bucket"
                };
                assert!(
                    types.iter().any(|t| t == expected),
                    "{} on {expected}",
                    permission.action()
                );
            }
        }
    }
    assert_eq!(covered.len(), S3Operation::ALL.len());
}

#[test]
fn dynamodb_actions_are_authorized_actions_of_their_operation() {
    let data = AwsData::load();
    let harness = Harness::new();
    for operation in DynamoDbOperation::ALL {
        assert!(
            data.smithy(Service::DynamoDb)["operations"]
                .get(operation.name())
                .is_some()
        );
        let authorized = data.authorized_actions(Service::DynamoDb, operation.name());
        assert!(authorized.contains(&operation.action()), "{operation:?}");

        let types = data.resource_types(Service::DynamoDb, &operation.action());
        assert_eq!(
            types.iter().any(|t| t == "table"),
            operation.targets_table(),
            "{operation:?}"
        );
        assert_eq!(
            types.iter().any(|t| t == "index"),
            operation.accepts_index(),
            "{operation:?}"
        );

        let target = format!("{}.{}", DynamoDbOperation::SERVICE_SHAPE, operation.name());
        let resolved = harness
            .json(Service::DynamoDb, &target, r#"{"TableName":"Books"}"#)
            .unwrap();
        assert_eq!(resolved.permissions().len(), 1);
        assert_eq!(resolved.permissions()[0].action(), operation.action());
    }
}

#[test]
fn sqs_actions_are_the_authorized_actions_of_their_operation() {
    let data = AwsData::load();
    let harness = Harness::new();
    for operation in SqsOperation::ALL {
        assert!(
            data.smithy(Service::Sqs)["operations"]
                .get(operation.name())
                .is_some()
        );
        let authorized = data.authorized_actions(Service::Sqs, operation.name());
        let expected: BTreeSet<String> = match operation {
            // "To be able to tag a queue on creation, you must have the
            // sqs:CreateQueue and sqs:TagQueue permissions."
            SqsOperation::CreateQueue => {
                ["sqs:CreateQueue", "sqs:TagQueue"].map(String::from).into()
            }
            _ => [operation.action().to_string()].into(),
        };
        assert_eq!(authorized, expected, "{operation:?}");

        let types = data.resource_types(Service::Sqs, operation.action());
        assert_eq!(
            types.is_empty(),
            operation.queue_target() == QueueTarget::None,
            "{operation:?}"
        );

        let target = format!("{}.{}", SqsOperation::SERVICE_SHAPE, operation.name());
        let body =
            r#"{"QueueUrl":"https://sqs.us-east-1.amazonaws.com/123456789012/q","QueueName":"q"}"#;
        let resolved = harness.json(Service::Sqs, &target, body).unwrap();
        assert_eq!(resolved.permissions().len(), 1);
        assert_eq!(resolved.permissions()[0].action(), operation.action());
    }
}

#[test]
fn unsupported_sqs_operations_are_exactly_the_multi_queue_ones() {
    let data = AwsData::load();
    let supported: BTreeSet<&str> = SqsOperation::ALL.iter().map(|op| op.name()).collect();
    let unsupported: BTreeSet<&str> = data.smithy(Service::Sqs)["operations"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .filter(|name| !supported.contains(name))
        .collect();
    assert_eq!(
        unsupported,
        BTreeSet::from([
            "CancelMessageMoveTask",
            "ListMessageMoveTasks",
            "StartMessageMoveTask"
        ])
    );
}
