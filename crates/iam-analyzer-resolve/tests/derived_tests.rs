//! Derived mappings: requests of services without a hand-written resolver,
//! resolved from the generated catalog.

use iam_analyzer::Partition;
use iam_analyzer_resolve::{
    Caller, Catalog, HttpRequest, Mapping, Method, Operation, ResolveError, ResolvedRequest,
    Resolver,
};

const ACCOUNT: &str = "123456789012";

fn signed(method: Method, service: &str, target: &str) -> HttpRequest {
    HttpRequest::new(method, &format!("{service}.us-east-1.amazonaws.com"), target).with_header(
        "Authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261221/us-east-1/{service}/aws4_request, SignedHeaders=host, Signature=0"
        ),
    )
}

fn json(service: &str, target: &str, body: &str) -> HttpRequest {
    signed(Method::POST, service, "/")
        .with_header("X-Amz-Target", target)
        .with_header("Content-Type", "application/x-amz-json-1.1")
        .with_body(body)
}

fn query(service: &str, body: &str) -> HttpRequest {
    signed(Method::POST, service, "/")
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .with_body(body)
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

#[test]
fn the_catalog_covers_every_model() {
    let catalog = Catalog::builtin();
    assert!(catalog.services().len() > 400);
    let operations: usize = catalog
        .services()
        .iter()
        .map(|s| s.operations().len())
        .sum();
    assert!(operations > 20_000);
}

#[test]
fn kms_encrypt_by_key_id() {
    let resolved = resolve(&json(
        "kms",
        "TrentService.Encrypt",
        r#"{"KeyId":"1234abcd-12ab-34cd-56ef-1234567890ab","Plaintext":"aGk="}"#,
    ));
    assert_eq!(resolved.mapping(), Mapping::Derived);
    assert_eq!(resolved.operation().name(), "Encrypt");
    assert_eq!(resolved.operation().signing_name(), "kms");
    assert_eq!(
        permissions(&resolved),
        [(
            "kms:Encrypt",
            "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        )]
    );
}

#[test]
fn kms_encrypt_by_key_arn_uses_the_arn() {
    let arn = "arn:aws:kms:us-west-2:999999999999:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    let resolved = resolve(&json(
        "kms",
        "TrentService.Encrypt",
        &format!(r#"{{"KeyId":"{arn}"}}"#),
    ));
    assert_eq!(permissions(&resolved), [("kms:Encrypt", arn)]);
}

/// IAM evaluates the key an alias points to, which the request does not
/// say, so the request is refused rather than checked against the alias.
#[test]
fn kms_encrypt_by_alias_arn_is_refused() {
    let error = try_resolve(&json(
        "kms",
        "TrentService.Encrypt",
        r#"{"KeyId":"arn:aws:kms:us-east-1:123456789012:alias/app"}"#,
    ))
    .unwrap_err();
    assert!(matches!(error, ResolveError::Unsupported(_)), "{error}");
}

#[test]
fn kms_create_alias_names_the_alias_and_the_key() {
    let resolved = resolve(&json(
        "kms",
        "TrentService.CreateAlias",
        r#"{"AliasName":"alias/app","TargetKeyId":"1234abcd"}"#,
    ));
    assert_eq!(
        permissions(&resolved),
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

#[test]
fn an_action_without_resource_types_needs_a_wildcard() {
    let resolved = resolve(&json("kms", "TrentService.ListKeys", "{}"));
    assert_eq!(permissions(&resolved), [("kms:ListKeys", "*")]);
}

/// The Smithy model gives Lambda's `Invoke` the IAM action
/// `lambda:InvokeFunction` (`aws.iam#iamAction`).
#[test]
fn lambda_invoke_is_routed_by_method_and_path() {
    let resolved = resolve(
        &signed(
            Method::POST,
            "lambda",
            "/2015-03-31/functions/my-function/invocations",
        )
        .with_body(r#"{"FunctionName":"other"}"#),
    );
    assert_eq!(resolved.operation().name(), "Invoke");
    assert_eq!(
        permissions(&resolved),
        [(
            "lambda:InvokeFunction",
            "arn:aws:lambda:us-east-1:123456789012:function:my-function"
        )]
    );
}

#[test]
fn lambda_function_arn_in_the_path_is_decoded() {
    let resolved = resolve(&signed(
        Method::GET,
        "lambda",
        "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A123456789012%3Afunction%3Af",
    ));
    assert_eq!(resolved.operation().name(), "GetFunction");
    assert_eq!(
        permissions(&resolved),
        [(
            "lambda:GetFunction",
            "arn:aws:lambda:us-east-1:123456789012:function:f"
        )]
    );
}

#[test]
fn sns_publish_uses_the_query_protocol() {
    let resolved = resolve(&query(
        "sns",
        "Action=Publish&Version=2010-03-31&Message=hi&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3Aorders",
    ));
    assert_eq!(
        permissions(&resolved),
        [("sns:Publish", "arn:aws:sns:us-east-1:123456789012:orders")]
    );
}

#[test]
fn ec2_lists_give_one_resource_each() {
    let resolved = resolve(&query(
        "ec2",
        "Action=TerminateInstances&Version=2016-11-15&InstanceId.1=i-0a&InstanceId.2=i-0b",
    ));
    assert_eq!(
        permissions(&resolved),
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
    let resolved = resolve(&json(
        "ssm",
        "AmazonSSM.GetParameter",
        r#"{"Name":"/app/db/password"}"#,
    ));
    assert_eq!(
        permissions(&resolved),
        [(
            "ssm:GetParameter",
            "arn:aws:ssm:us-east-1:123456789012:parameter/app/db/password"
        )]
    );
}

#[test]
fn iam_role_names_fill_the_role_arn() {
    let resolved = resolve(&query(
        "iam",
        "Action=AttachRolePolicy&Version=2010-05-08&RoleName=app&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess",
    ));
    assert_eq!(
        permissions(&resolved),
        [("iam:AttachRolePolicy", "arn:aws:iam::123456789012:role/app")]
    );
}

/// Hand-written mappings win: the same request is verified, not derived.
#[test]
fn hand_mapped_operations_stay_verified() {
    let resolved = resolve(
        &signed(Method::POST, "dynamodb", "/")
            .with_header("X-Amz-Target", "DynamoDB_20120810.GetItem")
            .with_body(r#"{"TableName":"orders","Key":{}}"#),
    );
    assert_eq!(resolved.mapping(), Mapping::Verified);
    assert!(matches!(resolved.operation(), Operation::DynamoDb(_)));
}

#[test]
fn other_operations_of_a_hand_mapped_service_are_derived() {
    let resolved = resolve(
        &signed(Method::POST, "dynamodb", "/")
            .with_header("X-Amz-Target", "DynamoDB_20120810.DescribeTimeToLive")
            .with_body(r#"{"TableName":"orders"}"#),
    );
    assert_eq!(resolved.mapping(), Mapping::Derived);
    assert_eq!(
        permissions(&resolved),
        [(
            "dynamodb:DescribeTimeToLive",
            "arn:aws:dynamodb:us-east-1:123456789012:table/orders"
        )]
    );
}

/// `DeleteObject` with `versionId` is refused by the hand-written S3
/// mapping because it changes what IAM checks. The derived mapping must
/// not step in and resolve it as a plain `DeleteObject`.
#[test]
fn a_refused_variant_of_a_hand_mapped_operation_stays_refused() {
    let request = HttpRequest::new(
        Method::DELETE,
        "s3.us-east-1.amazonaws.com",
        "/bucket-name/key?versionId=3",
    )
    .with_header(
        "Authorization",
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261221/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0",
    );
    let error = try_resolve(&request).unwrap_err();
    assert!(matches!(error, ResolveError::Unsupported(_)), "{error}");
}

#[test]
fn strict_resolvers_refuse_derived_mappings() {
    let request = json("kms", "TrentService.ListKeys", "{}");
    let error = Resolver::new()
        .with_derived_mappings(false)
        .resolve(&request, &Caller::new(Partition::Aws, ACCOUNT))
        .unwrap_err();
    assert!(matches!(error, ResolveError::Unsupported(_)), "{error}");
}

#[test]
fn unknown_services_and_operations_are_refused() {
    for request in [
        json("not-a-service", "X.Y", "{}"),
        json("kms", "TrentService.NoSuchOperation", "{}"),
        signed(Method::GET, "lambda", "/no/such/path"),
    ] {
        let error = try_resolve(&request).unwrap_err();
        assert!(matches!(error, ResolveError::Unsupported(_)), "{error}");
    }
}
