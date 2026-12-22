//! What the resolver makes of requests on the wire, service by service.
//! Every service goes through the same catalog; the S3, DynamoDB and SQS
//! cases also exercise the entries of `data/overrides.json`.

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use iam_analyzer::Partition;
use iam_analyzer_resolve::{
    Caller, Catalog, HttpRequest, Method, ResolveError, ResolvedRequest, Resolver,
};

const ACCOUNT: &str = "123456789012";

fn signed_for(request: HttpRequest, service: &str) -> HttpRequest {
    request.with_header(
        "Authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261221/us-east-1/{service}/aws4_request, SignedHeaders=host, Signature=0"
        ),
    ).unwrap()
}

fn signed(method: Method, service: &str, target: &str) -> HttpRequest {
    signed_for(
        HttpRequest::new(
            method,
            &format!("{service}.us-east-1.amazonaws.com"),
            target,
        )
        .unwrap(),
        service,
    )
}

fn json(service: &str, target: &str, body: &str) -> HttpRequest {
    signed(Method::POST, service, "/")
        .with_header("X-Amz-Target", target)
        .unwrap()
        .with_body(body)
}

fn form(service: &str, path: &str, body: &str) -> HttpRequest {
    signed(Method::POST, service, path)
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap()
        .with_body(body)
}

fn s3(method: Method, target: &str) -> HttpRequest {
    signed(method, "s3", target)
}

fn try_resolve(request: &HttpRequest) -> Result<ResolvedRequest, ResolveError> {
    Resolver::new().resolve(request, &Caller::new(Partition::Aws, ACCOUNT))
}

fn resolve(request: &HttpRequest) -> ResolvedRequest {
    try_resolve(request).expect("request resolves")
}

fn permissions(resolved: &ResolvedRequest) -> Vec<(&str, &str)> {
    resolved
        .permissions()
        .iter()
        .map(|p| (p.action(), p.resource().as_str()))
        .collect()
}

/// The one permission a request needs, with its operation name.
fn single(request: &HttpRequest) -> (String, String, String) {
    let resolved = resolve(request);
    let [(action, resource)] = permissions(&resolved)[..] else {
        panic!("expected one permission: {:?}", permissions(&resolved));
    };
    (
        resolved.operation().name().to_string(),
        action.to_string(),
        resource.to_string(),
    )
}

fn expect(request: &HttpRequest, operation: &str, action: &str, resource: &str) {
    assert_eq!(
        single(request),
        (
            operation.to_string(),
            action.to_string(),
            resource.to_string()
        )
    );
}

fn refused(request: &HttpRequest) -> String {
    match try_resolve(request) {
        Err(ResolveError::Unsupported(reason)) => reason,
        other => panic!("expected the request to be refused: {other:?}"),
    }
}

#[test]
fn the_catalog_covers_every_model() {
    let catalog = Catalog::builtin().unwrap();
    assert!(catalog.services().len() > 400);
    let operations: usize = catalog
        .services()
        .iter()
        .map(|s| s.operations().len())
        .sum();
    assert!(operations > 20_000);
}

// ---------------------------------------------------------------- Amazon S3

#[test]
fn s3_bucket_operations() {
    expect(
        &s3(Method::GET, "/"),
        "ListBuckets",
        "s3:ListAllMyBuckets",
        "*",
    );
    expect(
        &s3(Method::GET, "/my-bucket"),
        "ListObjects",
        "s3:ListBucket",
        "arn:aws:s3:::my-bucket",
    );
    expect(
        &s3(Method::GET, "/my-bucket?list-type=2"),
        "ListObjectsV2",
        "s3:ListBucket",
        "arn:aws:s3:::my-bucket",
    );
    expect(
        &s3(Method::HEAD, "/my-bucket"),
        "HeadBucket",
        "s3:ListBucket",
        "arn:aws:s3:::my-bucket",
    );
    expect(
        &s3(Method::PUT, "/my-bucket"),
        "CreateBucket",
        "s3:CreateBucket",
        "arn:aws:s3:::my-bucket",
    );
    expect(
        &s3(Method::DELETE, "/my-bucket"),
        "DeleteBucket",
        "s3:DeleteBucket",
        "arn:aws:s3:::my-bucket",
    );
}

#[test]
fn s3_object_operations() {
    let arn = "arn:aws:s3:::my-bucket/reports/q1.csv";
    let target = "/my-bucket/reports/q1.csv";
    expect(&s3(Method::GET, target), "GetObject", "s3:GetObject", arn);
    expect(&s3(Method::HEAD, target), "HeadObject", "s3:GetObject", arn);
    expect(&s3(Method::PUT, target), "PutObject", "s3:PutObject", arn);
    expect(
        &s3(Method::DELETE, target),
        "DeleteObject",
        "s3:DeleteObject",
        arn,
    );
    // The hint SDKs add does not change the answer.
    expect(
        &s3(Method::GET, "/my-bucket/reports/q1.csv?x-id=GetObject"),
        "GetObject",
        "s3:GetObject",
        arn,
    );
}

#[test]
fn s3_keys_are_decoded_and_keep_their_slashes() {
    expect(
        &s3(Method::GET, "/my-bucket/a%20b/c%2Fd/"),
        "GetObject",
        "s3:GetObject",
        "arn:aws:s3:::my-bucket/a b/c/d/",
    );
}

#[test]
fn s3_get_object_version_needs_another_action() {
    expect(
        &s3(Method::GET, "/my-bucket/k?versionId=3"),
        "GetObject",
        "s3:GetObjectVersion",
        "arn:aws:s3:::my-bucket/k",
    );
}

#[test]
fn s3_versioned_head_and_delete_are_refused() {
    refused(&s3(Method::HEAD, "/my-bucket/k?versionId=3"));
    refused(&s3(Method::DELETE, "/my-bucket/k?versionId=3"));
}

#[test]
fn s3_list_parameters_become_condition_keys() {
    let resolved = resolve(&s3(
        Method::GET,
        "/my-bucket?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=50",
    ));
    assert_eq!(resolved.context_key("s3:prefix"), Some("logs/"));
    assert_eq!(resolved.context_key("s3:delimiter"), Some("/"));
    assert_eq!(resolved.context_key("s3:max-keys"), Some("50"));
    assert_eq!(
        resolved.context_key("aws:RequestedRegion"),
        Some("us-east-1")
    );

    let v1 = resolve(&s3(Method::GET, "/my-bucket?prefix=a"));
    assert_eq!(v1.context_key("s3:prefix"), Some("a"));
    assert_eq!(v1.context_key("s3:delimiter"), None);
}

#[test]
fn s3_put_object_headers_add_actions() {
    let arn = "arn:aws:s3:::my-bucket/k";
    let acl = resolve(
        &s3(Method::PUT, "/my-bucket/k")
            .with_header("x-amz-acl", "public-read")
            .unwrap(),
    );
    assert_eq!(
        permissions(&acl),
        [("s3:PutObject", arn), ("s3:PutObjectAcl", arn)]
    );
    assert_eq!(acl.context_key("s3:x-amz-acl"), Some("public-read"));

    let grant = resolve(
        &s3(Method::PUT, "/my-bucket/k")
            .with_header("x-amz-grant-read", "id=abc")
            .unwrap(),
    );
    assert_eq!(
        permissions(&grant),
        [("s3:PutObject", arn), ("s3:PutObjectAcl", arn)]
    );

    let tagging = resolve(
        &s3(Method::PUT, "/my-bucket/k")
            .with_header("x-amz-tagging", "a=b")
            .unwrap(),
    );
    assert_eq!(
        permissions(&tagging),
        [("s3:PutObject", arn), ("s3:PutObjectTagging", arn)]
    );

    // Metadata and encryption headers carry no action.
    expect(
        &s3(Method::PUT, "/my-bucket/k")
            .with_header("x-amz-meta-owner", "me")
            .unwrap()
            .with_header("x-amz-server-side-encryption", "AES256")
            .unwrap(),
        "PutObject",
        "s3:PutObject",
        arn,
    );
    refused(
        &s3(Method::PUT, "/my-bucket/k")
            .with_header("x-amz-object-lock-mode", "GOVERNANCE")
            .unwrap(),
    );
}

#[test]
fn s3_create_bucket_headers_add_actions() {
    let arn = "arn:aws:s3:::my-bucket";
    let actions = |request: &HttpRequest| -> Vec<String> {
        resolve(request)
            .permissions()
            .iter()
            .map(|p| {
                assert_eq!(p.resource().as_str(), arn);
                p.action().to_string()
            })
            .collect()
    };
    let put = || s3(Method::PUT, "/my-bucket");
    assert_eq!(
        actions(&put().with_header("x-amz-acl", "private").unwrap()),
        ["s3:CreateBucket"]
    );
    assert_eq!(
        actions(&put().with_header("x-amz-acl", "public-read").unwrap()),
        ["s3:CreateBucket", "s3:PutBucketAcl"]
    );
    assert_eq!(
        actions(
            &put()
                .with_header("x-amz-grant-full-control", "id=abc")
                .unwrap()
        ),
        ["s3:CreateBucket", "s3:PutBucketAcl"]
    );
    assert_eq!(
        actions(
            &put()
                .with_header("x-amz-bucket-object-lock-enabled", "True")
                .unwrap()
        ),
        [
            "s3:CreateBucket",
            "s3:PutBucketObjectLockConfiguration",
            "s3:PutBucketVersioning"
        ]
    );
    assert_eq!(
        actions(
            &put()
                .with_header("x-amz-bucket-object-lock-enabled", "false")
                .unwrap()
        ),
        ["s3:CreateBucket"]
    );
    assert_eq!(
        actions(
            &put()
                .with_header("x-amz-object-ownership", "BucketOwnerEnforced")
                .unwrap()
        ),
        ["s3:CreateBucket", "s3:PutBucketOwnershipControls"]
    );
}

#[test]
fn s3_delete_object_bypass_governance() {
    let arn = "arn:aws:s3:::my-bucket/k";
    let bypass = resolve(
        &s3(Method::DELETE, "/my-bucket/k")
            .with_header("x-amz-bypass-governance-retention", "true")
            .unwrap(),
    );
    assert_eq!(
        permissions(&bypass),
        [
            ("s3:DeleteObject", arn),
            ("s3:BypassGovernanceRetention", arn)
        ]
    );
    expect(
        &s3(Method::DELETE, "/my-bucket/k")
            .with_header("x-amz-bypass-governance-retention", "false")
            .unwrap(),
        "DeleteObject",
        "s3:DeleteObject",
        arn,
    );
}

#[test]
fn s3_a_repeated_acl_header_is_malformed() {
    let request = s3(Method::PUT, "/my-bucket/k")
        .with_header("x-amz-acl", "private")
        .unwrap()
        .with_header("x-amz-acl", "public-read")
        .unwrap();
    assert!(matches!(
        try_resolve(&request),
        Err(ResolveError::Malformed(_))
    ));
}

/// A subresource is its own operation, never the plain one on that path.
#[test]
fn s3_subresources_are_their_own_operations() {
    expect(
        &s3(Method::GET, "/my-bucket?acl"),
        "GetBucketAcl",
        "s3:GetBucketAcl",
        "arn:aws:s3:::my-bucket",
    );
    expect(
        &s3(Method::GET, "/my-bucket/k?tagging"),
        "GetObjectTagging",
        "s3:GetObjectTagging",
        "arn:aws:s3:::my-bucket/k",
    );
    expect(
        &s3(Method::PUT, "/my-bucket?policy"),
        "PutBucketPolicy",
        "s3:PutBucketPolicy",
        "arn:aws:s3:::my-bucket",
    );
}

/// The target of a `CONNECT` request is a host and port, with no path.
#[test]
fn s3_request_without_a_path_is_refused() {
    let request = s3(Method::CONNECT, "s3.us-east-1.amazonaws.com:443");
    assert_eq!(request.path(), "");
    refused(&request);
}

#[test]
fn s3_requests_that_cannot_be_placed_are_refused() {
    // Not a parameter of any operation on this path.
    refused(&s3(Method::GET, "/my-bucket?bogus=1"));
    refused(&s3(Method::GET, "/my-bucket?list-type=1"));
    // CopyObject: AWS's data names no single action for it.
    refused(
        &s3(Method::PUT, "/my-bucket/k")
            .with_header("x-amz-copy-source", "/other/k")
            .unwrap(),
    );
    // The Service Reference lists s3:GetObjectAcl for these requests
    // without saying when it applies.
    refused(
        &s3(Method::GET, "/my-bucket?list-type=2")
            .with_header("x-amz-optional-object-attributes", "RestoreStatus")
            .unwrap(),
    );
}

#[test]
fn s3_virtual_hosted_and_custom_endpoints() {
    let virtual_hosted = signed_for(
        HttpRequest::new(Method::GET, "my-bucket.s3.us-east-1.amazonaws.com", "/a/b").unwrap(),
        "s3",
    );
    expect(
        &virtual_hosted,
        "GetObject",
        "s3:GetObject",
        "arn:aws:s3:::my-bucket/a/b",
    );

    let other_host = signed_for(
        HttpRequest::new(Method::GET, "example.com", "/b/k").unwrap(),
        "s3",
    );
    refused(&other_host);

    let caller = Caller::new(Partition::Aws, ACCOUNT);
    let emulator = Resolver::new().with_s3_endpoint_host("localhost:9000");
    let path_style = signed_for(
        HttpRequest::new(Method::GET, "localhost:9000", "/my-bucket/k").unwrap(),
        "s3",
    );
    let resolved = emulator.resolve(&path_style, &caller).unwrap();
    assert_eq!(
        permissions(&resolved),
        [("s3:GetObject", "arn:aws:s3:::my-bucket/k")]
    );
    let hosted = signed_for(
        HttpRequest::new(Method::GET, "my-bucket.localhost:9000", "/k").unwrap(),
        "s3",
    );
    let resolved = emulator.resolve(&hosted, &caller).unwrap();
    assert_eq!(
        permissions(&resolved),
        [("s3:GetObject", "arn:aws:s3:::my-bucket/k")]
    );
}

#[test]
fn s3_names_that_are_not_general_purpose_buckets_are_refused() {
    for bucket in [
        "my-ap-abc123-s3alias",
        "zone--usw2-az1--x-s3",
        "UPPER",
        "ab",
    ] {
        refused(&s3(Method::GET, &format!("/{bucket}/k")));
    }
}

// ----------------------------------------------------------- Amazon DynamoDB

fn dynamodb(operation: &str, body: &str) -> HttpRequest {
    json("dynamodb", &format!("DynamoDB_20120810.{operation}"), body)
}

#[test]
fn dynamodb_tables_by_name_and_by_arn() {
    expect(
        &dynamodb("GetItem", r#"{"TableName":"Books","Key":{}}"#),
        "GetItem",
        "dynamodb:GetItem",
        "arn:aws:dynamodb:us-east-1:123456789012:table/Books",
    );
    let arn = "arn:aws:dynamodb:eu-west-1:999999999999:table/Shared";
    expect(
        &dynamodb("PutItem", &format!(r#"{{"TableName":"{arn}"}}"#)),
        "PutItem",
        "dynamodb:PutItem",
        arn,
    );
    expect(
        &dynamodb("ListTables", "{}"),
        "ListTables",
        "dynamodb:ListTables",
        "*",
    );
    expect(
        &dynamodb("DescribeTimeToLive", r#"{"TableName":"Books"}"#),
        "DescribeTimeToLive",
        "dynamodb:DescribeTimeToLive",
        "arn:aws:dynamodb:us-east-1:123456789012:table/Books",
    );
}

#[test]
fn dynamodb_query_is_checked_against_the_table_and_refused_with_an_index() {
    for operation in ["Query", "Scan"] {
        expect(
            &dynamodb(operation, r#"{"TableName":"Books"}"#),
            operation,
            &format!("dynamodb:{operation}"),
            "arn:aws:dynamodb:us-east-1:123456789012:table/Books",
        );
        refused(&dynamodb(
            operation,
            r#"{"TableName":"Books","IndexName":"ByAuthor"}"#,
        ));
    }
}

#[test]
fn dynamodb_bad_requests() {
    refused(&dynamodb("NoSuchOperation", "{}"));
    assert!(matches!(
        try_resolve(&dynamodb("GetItem", "not json")),
        Err(ResolveError::Malformed(_))
    ));
}

// ---------------------------------------------------------------- Amazon SQS

const QUEUE_URL: &str = "https://sqs.us-east-1.amazonaws.com/999999999999/MyQueue";
const QUEUE_ARN: &str = "arn:aws:sqs:us-east-1:999999999999:MyQueue";

fn sqs(operation: &str, body: &str) -> HttpRequest {
    json("sqs", &format!("AmazonSQS.{operation}"), body)
}

#[test]
fn sqs_queue_urls_name_the_account_and_the_queue() {
    expect(
        &sqs(
            "SendMessage",
            &format!(r#"{{"QueueUrl":"{QUEUE_URL}","MessageBody":"x"}}"#),
        ),
        "SendMessage",
        "sqs:SendMessage",
        QUEUE_ARN,
    );
    expect(
        &sqs("PurgeQueue", &format!(r#"{{"QueueUrl":"{QUEUE_URL}/"}}"#)),
        "PurgeQueue",
        "sqs:PurgeQueue",
        QUEUE_ARN,
    );
    refused(&sqs("SendMessage", r#"{"QueueUrl":"MyQueue"}"#));
}

#[test]
fn sqs_batch_operations_use_the_single_message_action() {
    for (operation, action) in [
        ("SendMessageBatch", "sqs:SendMessage"),
        ("DeleteMessageBatch", "sqs:DeleteMessage"),
        (
            "ChangeMessageVisibilityBatch",
            "sqs:ChangeMessageVisibility",
        ),
    ] {
        expect(
            &sqs(operation, &format!(r#"{{"QueueUrl":"{QUEUE_URL}"}}"#)),
            operation,
            action,
            QUEUE_ARN,
        );
    }
}

#[test]
fn sqs_queues_named_without_a_url() {
    expect(
        &sqs("CreateQueue", r#"{"QueueName":"jobs"}"#),
        "CreateQueue",
        "sqs:CreateQueue",
        "arn:aws:sqs:us-east-1:123456789012:jobs",
    );
    expect(
        &sqs("GetQueueUrl", r#"{"QueueName":"jobs"}"#),
        "GetQueueUrl",
        "sqs:GetQueueUrl",
        "arn:aws:sqs:us-east-1:123456789012:jobs",
    );
    expect(
        &sqs(
            "GetQueueUrl",
            r#"{"QueueName":"jobs","QueueOwnerAWSAccountId":"999999999999"}"#,
        ),
        "GetQueueUrl",
        "sqs:GetQueueUrl",
        "arn:aws:sqs:us-east-1:999999999999:jobs",
    );
    expect(
        &sqs("ListQueues", "{}"),
        "ListQueues",
        "sqs:ListQueues",
        "*",
    );
}

#[test]
fn sqs_create_queue_with_tags_needs_tag_queue() {
    let arn = "arn:aws:sqs:us-east-1:123456789012:jobs";
    let tagged = resolve(&sqs(
        "CreateQueue",
        r#"{"QueueName":"jobs","tags":{"team":"a"}}"#,
    ));
    assert_eq!(
        permissions(&tagged),
        [("sqs:CreateQueue", arn), ("sqs:TagQueue", arn)]
    );
    expect(
        &sqs("CreateQueue", r#"{"QueueName":"jobs","tags":{}}"#),
        "CreateQueue",
        "sqs:CreateQueue",
        arn,
    );
    let query = resolve(&form(
        "sqs",
        "/",
        "Action=CreateQueue&QueueName=jobs&Tag.1.Key=team&Tag.1.Value=a",
    ));
    assert_eq!(
        permissions(&query),
        [("sqs:CreateQueue", arn), ("sqs:TagQueue", arn)]
    );
}

#[test]
fn sqs_query_protocol() {
    expect(
        &form(
            "sqs",
            "/",
            "Action=SendMessage&MessageBody=x&QueueUrl=https%3A%2F%2Fsqs.us-east-1.amazonaws.com%2F999999999999%2FMyQueue",
        ),
        "SendMessage",
        "sqs:SendMessage",
        QUEUE_ARN,
    );
    // The queue URL can be the request URL itself.
    expect(
        &form(
            "sqs",
            "/999999999999/MyQueue",
            "Action=SendMessage&MessageBody=x",
        ),
        "SendMessage",
        "sqs:SendMessage",
        QUEUE_ARN,
    );
    expect(
        &signed(
            Method::GET,
            "sqs",
            "/999999999999/MyQueue?Action=ReceiveMessage",
        ),
        "ReceiveMessage",
        "sqs:ReceiveMessage",
        QUEUE_ARN,
    );
    refused(&form("sqs", "/", "Action=NoSuchAction"));
}

// ------------------------------------------------------------ other services

#[test]
fn kms_keys_by_id_and_by_arn() {
    let kms = |operation: &str, body: &str| json("kms", &format!("TrentService.{operation}"), body);
    expect(
        &kms(
            "Encrypt",
            r#"{"KeyId":"1234abcd-12ab-34cd-56ef-1234567890ab","Plaintext":"aGk="}"#,
        ),
        "Encrypt",
        "kms:Encrypt",
        "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    );
    let arn = "arn:aws:kms:us-west-2:999999999999:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    expect(
        &kms("Encrypt", &format!(r#"{{"KeyId":"{arn}"}}"#)),
        "Encrypt",
        "kms:Encrypt",
        arn,
    );
    expect(&kms("ListKeys", "{}"), "ListKeys", "kms:ListKeys", "*");
    // IAM evaluates the key an alias points to, which the request does not
    // say.
    refused(&kms(
        "Encrypt",
        r#"{"KeyId":"arn:aws:kms:us-east-1:123456789012:alias/app"}"#,
    ));

    let alias = resolve(&kms(
        "CreateAlias",
        r#"{"AliasName":"alias/app","TargetKeyId":"1234abcd"}"#,
    ));
    assert_eq!(
        permissions(&alias),
        [
            (
                "kms:CreateAlias",
                "arn:aws:kms:us-east-1:123456789012:alias/app"
            ),
            (
                "kms:CreateAlias",
                "arn:aws:kms:us-east-1:123456789012:key/1234abcd"
            ),
        ]
    );
}

/// The Smithy model gives Lambda's `Invoke` the IAM action
/// `lambda:InvokeFunction` (`aws.iam#iamAction`).
#[test]
fn lambda_is_routed_by_method_and_path() {
    expect(
        &signed(
            Method::POST,
            "lambda",
            "/2015-03-31/functions/my-function/invocations",
        )
        .with_body(r#"{"FunctionName":"other"}"#),
        "Invoke",
        "lambda:InvokeFunction",
        "arn:aws:lambda:us-east-1:123456789012:function:my-function",
    );
    expect(
        &signed(
            Method::GET,
            "lambda",
            "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A123456789012%3Afunction%3Af",
        ),
        "GetFunction",
        "lambda:GetFunction",
        "arn:aws:lambda:us-east-1:123456789012:function:f",
    );
    refused(&signed(Method::GET, "lambda", "/no/such/path"));
}

#[test]
fn query_protocol_services() {
    expect(
        &form(
            "sns",
            "/",
            "Action=Publish&Version=2010-03-31&Message=hi&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3Aorders",
        ),
        "Publish",
        "sns:Publish",
        "arn:aws:sns:us-east-1:123456789012:orders",
    );
    expect(
        &form(
            "iam",
            "/",
            "Action=AttachRolePolicy&Version=2010-05-08&RoleName=app&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess",
        ),
        "AttachRolePolicy",
        "iam:AttachRolePolicy",
        "arn:aws:iam::123456789012:role/app",
    );
    let instances = resolve(&form(
        "ec2",
        "/",
        "Action=TerminateInstances&Version=2016-11-15&InstanceId.1=i-0a&InstanceId.2=i-0b",
    ));
    assert_eq!(
        permissions(&instances),
        [
            (
                "ec2:TerminateInstances",
                "arn:aws:ec2:us-east-1:123456789012:instance/i-0a"
            ),
            (
                "ec2:TerminateInstances",
                "arn:aws:ec2:us-east-1:123456789012:instance/i-0b"
            ),
        ]
    );
}

#[test]
fn ssm_parameter_names_lose_their_leading_slash() {
    expect(
        &json(
            "ssm",
            "AmazonSSM.GetParameter",
            r#"{"Name":"/app/db/password"}"#,
        ),
        "GetParameter",
        "ssm:GetParameter",
        "arn:aws:ssm:us-east-1:123456789012:parameter/app/db/password",
    );
}

#[test]
fn unknown_services_are_refused() {
    refused(&json("not-a-service", "X.Y", "{}"));
    refused(&json("kms", "TrentService.NoSuchOperation", "{}"));
}
