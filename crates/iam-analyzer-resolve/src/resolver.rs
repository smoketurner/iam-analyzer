//! The entry point: resolve a wire request to IAM permissions.

use crate::dynamodb::DynamoDbRequest;
use crate::error::ResolveError;
use crate::request::HttpRequest;
use crate::resolved::{Caller, ContextKey, ResolvedRequest};
use crate::s3::S3Request;
use crate::service::Service;
use crate::sigv4::CredentialScope;
use crate::sqs::SqsRequest;

/// Resolves AWS wire requests to the IAM actions, resources and condition
/// keys AWS would authorize them against.
///
/// # Examples
///
/// ```
/// use iam_analyzer::Partition;
/// use iam_analyzer_resolve::{Caller, HttpRequest, Method, Resolver};
///
/// let request = HttpRequest::new(Method::POST, "dynamodb.us-east-1.amazonaws.com", "/")
///     .with_header(
///         "Authorization",
///         "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/dynamodb/aws4_request, \
///          SignedHeaders=host;x-amz-date;x-amz-target, Signature=00",
///     )
///     .with_header("X-Amz-Target", "DynamoDB_20120810.GetItem")
///     .with_body(r#"{"TableName": "Books", "Key": {"Id": {"S": "1"}}}"#);
///
/// let caller = Caller::new(Partition::Aws, "123456789012");
/// let resolved = Resolver::new().resolve(&request, &caller).unwrap();
///
/// let permission = &resolved.permissions()[0];
/// assert_eq!(permission.action(), "dynamodb:GetItem");
/// assert_eq!(
///     permission.resource().as_str(),
///     "arn:aws:dynamodb:us-east-1:123456789012:table/Books"
/// );
/// assert_eq!(resolved.context_key("aws:RequestedRegion"), Some("us-east-1"));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolver {
    s3_endpoint_host: Option<String>,
}

impl Resolver {
    /// A resolver for requests addressed to AWS's own endpoints.
    pub fn new() -> Self {
        Self::default()
    }

    /// Recognise S3 requests sent to `host` (path-style) or to
    /// `<bucket>.<host>` (virtual-hosted-style) instead of
    /// `s3.<region>.amazonaws.com`. Use this for a local emulator, for
    /// example `localhost:4566`.
    pub fn with_s3_endpoint_host(mut self, host: impl Into<String>) -> Self {
        self.s3_endpoint_host = Some(host.into());
        self
    }

    /// Resolve one request.
    ///
    /// The service and Region come from the request's SigV4 credential
    /// scope. The signature itself is not verified.
    pub fn resolve(
        &self,
        request: &HttpRequest,
        caller: &Caller,
    ) -> Result<ResolvedRequest, ResolveError> {
        let scope = CredentialScope::from_request(request)?;
        let service = Service::from_signing_name(scope.service())
            .ok_or_else(|| ResolveError::unsupported(format!("service '{}'", scope.service())))?;
        let region = scope.region();

        let resolution = match service {
            Service::S3 => S3Request::parse(request, region, self.s3_endpoint_host.as_deref())?
                .resolution(caller.partition()),
            Service::DynamoDb => DynamoDbRequest::parse(request)?.resolution(caller, region),
            Service::Sqs => SqsRequest::parse(request)?.resolution(caller, region)?,
        };

        let mut context_keys = Self::global_context_keys(request, region);
        context_keys.extend(resolution.context_keys);
        Ok(ResolvedRequest {
            operation: resolution.operation,
            access_key_id: scope.access_key_id().to_string(),
            region: region.to_string(),
            permissions: resolution.permissions,
            context_keys,
        })
    }

    /// Global condition keys that the request itself supplies.
    ///
    /// IAM User Guide, "AWS global condition context keys":
    ///
    /// > aws:referer - ... The aws:referer request context value is provided
    /// > by the caller in an HTTP header.
    ///
    /// > aws:UserAgent - Use this key to compare the requester's client
    /// > application with the application that you specify in the policy.
    ///
    /// > aws:RequestedRegion - Use this key to compare the AWS Region that
    /// > was called in the request with the Region that you specify in the
    /// > policy.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html>
    ///
    /// ASSUMPTION, not an AWS statement: `aws:RequestedRegion` is taken from
    /// the SigV4 credential scope, and `aws:UserAgent` from the `User-Agent`
    /// header. Against a real AWS endpoint the signed Region is the Region
    /// called; a local endpoint has no Region of its own.
    fn global_context_keys(request: &HttpRequest, region: &str) -> Vec<ContextKey> {
        let mut keys = vec![ContextKey::new("aws:RequestedRegion", region)];
        if let Some(agent) = request.header("user-agent") {
            keys.push(ContextKey::new("aws:UserAgent", agent));
        }
        if let Some(referer) = request.header("referer") {
            keys.push(ContextKey::new("aws:referer", referer));
        }
        keys
    }
}
