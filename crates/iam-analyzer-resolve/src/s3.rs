//! Amazon S3: restXml requests on general purpose buckets to IAM permissions.

use iam_analyzer::Partition;

use crate::error::ResolveError;
use crate::request::{HttpRequest, Method, Parameters};
use crate::resolved::{ContextKey, Operation, Permission, Resolution, Resource};
use crate::sigv4::CredentialScope;

/// The S3 operations the resolver supports.
///
/// The HTTP binding of each ([`method`](Self::method), [`uri`](Self::uri),
/// [`query_parameters`](Self::query_parameters)) is copied from the
/// `smithy.api#http` and `smithy.api#httpQuery` traits of the public Smithy
/// model:
/// <https://github.com/aws/api-models-aws/blob/main/models/s3/service/2006-03-01/s3-2006-03-01.json>
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S3Operation {
    ListBuckets,
    ListObjects,
    ListObjectsV2,
    HeadBucket,
    CreateBucket,
    DeleteBucket,
    GetObject,
    HeadObject,
    PutObject,
    DeleteObject,
}

impl S3Operation {
    /// Every supported operation.
    pub const ALL: [Self; 10] = [
        Self::ListBuckets,
        Self::ListObjects,
        Self::ListObjectsV2,
        Self::HeadBucket,
        Self::CreateBucket,
        Self::DeleteBucket,
        Self::GetObject,
        Self::HeadObject,
        Self::PutObject,
        Self::DeleteObject,
    ];

    /// The operation's Smithy shape name.
    pub fn name(self) -> &'static str {
        match self {
            Self::ListBuckets => "ListBuckets",
            Self::ListObjects => "ListObjects",
            Self::ListObjectsV2 => "ListObjectsV2",
            Self::HeadBucket => "HeadBucket",
            Self::CreateBucket => "CreateBucket",
            Self::DeleteBucket => "DeleteBucket",
            Self::GetObject => "GetObject",
            Self::HeadObject => "HeadObject",
            Self::PutObject => "PutObject",
            Self::DeleteObject => "DeleteObject",
        }
    }

    /// The HTTP method from the operation's `smithy.api#http` trait.
    pub fn method(self) -> Method {
        match self {
            Self::ListBuckets | Self::ListObjects | Self::ListObjectsV2 | Self::GetObject => {
                Method::GET
            }
            Self::HeadBucket | Self::HeadObject => Method::HEAD,
            Self::CreateBucket | Self::PutObject => Method::PUT,
            Self::DeleteBucket | Self::DeleteObject => Method::DELETE,
        }
    }

    /// The URI pattern from the operation's `smithy.api#http` trait.
    pub fn uri(self) -> &'static str {
        match self {
            Self::ListBuckets => "/?x-id=ListBuckets",
            Self::ListObjects => "/{Bucket}",
            Self::ListObjectsV2 => "/{Bucket}?list-type=2",
            Self::HeadBucket => "/{Bucket}",
            Self::CreateBucket => "/{Bucket}",
            Self::DeleteBucket => "/{Bucket}",
            Self::GetObject => "/{Bucket}/{Key+}?x-id=GetObject",
            Self::HeadObject => "/{Bucket}/{Key+}",
            Self::PutObject => "/{Bucket}/{Key+}?x-id=PutObject",
            Self::DeleteObject => "/{Bucket}/{Key+}?x-id=DeleteObject",
        }
    }

    /// The query parameters bound to the operation's input with
    /// `smithy.api#httpQuery`.
    pub fn query_parameters(self) -> &'static [&'static str] {
        match self {
            Self::ListBuckets => &[
                "max-buckets",
                "continuation-token",
                "prefix",
                "bucket-region",
            ],
            Self::ListObjects => &["delimiter", "encoding-type", "marker", "max-keys", "prefix"],
            Self::ListObjectsV2 => &[
                "delimiter",
                "encoding-type",
                "max-keys",
                "prefix",
                "continuation-token",
                "fetch-owner",
                "start-after",
            ],
            Self::GetObject | Self::HeadObject => &[
                "response-cache-control",
                "response-content-disposition",
                "response-content-encoding",
                "response-content-language",
                "response-content-type",
                "response-expires",
                "versionId",
                "partNumber",
            ],
            Self::DeleteObject => &["versionId"],
            Self::HeadBucket | Self::CreateBucket | Self::DeleteBucket | Self::PutObject => &[],
        }
    }

    /// True if the operation lists a bucket's objects.
    pub fn lists_objects(self) -> bool {
        matches!(self, Self::ListObjects | Self::ListObjectsV2)
    }

    /// The operation a method and address select, before the query string is
    /// checked against it.
    fn route(method: &Method, address: &S3Address, query: &Parameters) -> Option<Self> {
        match (method, &address.bucket, &address.key) {
            (&Method::GET, None, None) => Some(Self::ListBuckets),
            (&Method::GET, Some(_), None) if query.contains("list-type") => {
                Some(Self::ListObjectsV2)
            }
            (&Method::GET, Some(_), None) => Some(Self::ListObjects),
            (&Method::HEAD, Some(_), None) => Some(Self::HeadBucket),
            (&Method::PUT, Some(_), None) => Some(Self::CreateBucket),
            (&Method::DELETE, Some(_), None) => Some(Self::DeleteBucket),
            (&Method::GET, Some(_), Some(_)) => Some(Self::GetObject),
            (&Method::HEAD, Some(_), Some(_)) => Some(Self::HeadObject),
            (&Method::PUT, Some(_), Some(_)) => Some(Self::PutObject),
            (&Method::DELETE, Some(_), Some(_)) => Some(Self::DeleteObject),
            _ => None,
        }
    }

    /// Reject any query parameter that is not an input of this operation.
    ///
    /// S3 tells operations on the same method and path apart by query
    /// string: `GET /{Bucket}?acl` is `GetBucketAcl`, and
    /// `GET /{Bucket}/{Key+}?uploadId=...` is `ListParts`. Allowing only this
    /// operation's own parameters keeps such requests from being resolved as
    /// the operation they resemble.
    fn check_query(self, query: &Parameters) -> Result<(), ResolveError> {
        for name in query.names() {
            let known = match name {
                // SDKs add `x-id=<Operation>`; see the URI patterns above.
                "x-id" => query.get("x-id") == Some(self.name()),
                "list-type" => self == Self::ListObjectsV2 && query.get("list-type") == Some("2"),
                _ => {
                    self.query_parameters().contains(&name)
                        || CredentialScope::is_presign_parameter(name)
                }
            };
            if !known {
                return Err(ResolveError::unsupported(format!(
                    "S3 query parameter '{name}' on {}",
                    self.name()
                )));
            }
        }
        Ok(())
    }
}

/// A general purpose bucket name.
///
/// Amazon S3 User Guide, "General purpose bucket naming rules":
///
/// > Bucket names must be between 3 (min) and 63 (max) characters long.
/// > Bucket names can consist only of lowercase letters, numbers, periods
/// > (.), and hyphens (-).
///
/// The same page reserves the suffixes `-s3alias` (access point aliases),
/// `--ol-s3` (Object Lambda access point aliases), `.mrap` (Multi-Region
/// Access Points), `--x-s3` (directory buckets) and `--table-s3` (S3 Tables).
/// A name with one of those addresses a different resource type, so it is
/// rejected here.
///
/// <https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html>
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketName(String);

impl BucketName {
    /// The `bucket` ARN format from the Service Reference.
    pub const ARN_FORMAT: &'static str = "arn:${Partition}:s3:::${BucketName}";

    /// The `object` ARN format from the Service Reference.
    pub const OBJECT_ARN_FORMAT: &'static str = "arn:${Partition}:s3:::${BucketName}/${ObjectName}";

    const RESERVED_SUFFIXES: [&'static str; 5] =
        ["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"];

    /// Accept a general purpose bucket name.
    pub fn parse(name: &str) -> Result<Self, ResolveError> {
        let well_formed = (3..=63).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        if !well_formed {
            return Err(ResolveError::unsupported(format!(
                "'{name}' is not a general purpose bucket name"
            )));
        }
        if let Some(suffix) = Self::RESERVED_SUFFIXES.iter().find(|s| name.ends_with(**s)) {
            return Err(ResolveError::unsupported(format!(
                "bucket name suffix '{suffix}'"
            )));
        }
        Ok(Self(name.to_string()))
    }

    /// The bucket name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The bucket's ARN.
    pub fn arn(&self, partition: Partition) -> String {
        format!("arn:{partition}:s3:::{}", self.0)
    }

    /// The ARN of an object in the bucket.
    pub fn object_arn(&self, partition: Partition, key: &str) -> String {
        format!("arn:{partition}:s3:::{}/{key}", self.0)
    }
}

/// The bucket and key a request addresses.
///
/// Amazon S3 User Guide, "Virtual hosting of general purpose buckets":
///
/// > In Amazon S3, path-style URLs use the following format:
/// > `https://s3.region-code.amazonaws.com/bucket-name/key-name`
///
/// > Amazon S3 virtual-hosted-style URLs use the following format:
/// > `https://bucket-name.s3.region-code.amazonaws.com/key-name`
///
/// <https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html>
///
/// When the resolver is given a custom endpoint host (a local emulator, for
/// example), the same two forms are recognised relative to that host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Address {
    bucket: Option<BucketName>,
    key: Option<String>,
}

impl S3Address {
    /// Read the bucket and key from the `Host` header and path.
    pub fn parse(
        request: &HttpRequest,
        region: &str,
        endpoint_host: Option<&str>,
    ) -> Result<Self, ResolveError> {
        let endpoint = match endpoint_host {
            Some(host) => host.to_ascii_lowercase(),
            None => format!("s3.{region}.amazonaws.com"),
        };
        let path = request.path().strip_prefix('/').unwrap_or(request.path());

        let hosts = [request.host(), request.host_without_port()];
        let (bucket, key) = if hosts.contains(&endpoint.as_str()) {
            let (bucket, key) = path.split_once('/').unwrap_or((path, ""));
            (bucket.to_string(), key)
        } else if let Some(bucket) = hosts
            .iter()
            .find_map(|host| host.strip_suffix(endpoint.as_str())?.strip_suffix('.'))
        {
            (bucket.to_string(), path)
        } else {
            return Err(ResolveError::unsupported(format!(
                "host '{}' is not the S3 endpoint '{endpoint}' or a bucket under it",
                request.host()
            )));
        };

        let bucket = Parameters::decode(&bucket)?;
        let key = Parameters::decode(key)?;
        match (bucket.is_empty(), key.is_empty()) {
            (true, true) => Ok(Self {
                bucket: None,
                key: None,
            }),
            (true, false) => Err(ResolveError::malformed("object key without a bucket")),
            (false, true) => Ok(Self {
                bucket: Some(BucketName::parse(&bucket)?),
                key: None,
            }),
            (false, false) => Ok(Self {
                bucket: Some(BucketName::parse(&bucket)?),
                key: Some(key),
            }),
        }
    }

    /// The bucket, if the request names one.
    pub fn bucket(&self) -> Option<&BucketName> {
        self.bucket.as_ref()
    }

    /// The decoded object key, if the request names one.
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }
}

/// What an `x-amz-*` request header means for authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum S3Header {
    /// Carries no permission.
    Neutral,
    /// `x-amz-acl`: a canned ACL.
    Acl,
    /// `x-amz-grant-*`: an explicit ACL grant.
    Grant,
    /// `x-amz-tagging` on `PutObject`.
    Tagging,
    /// `x-amz-bucket-object-lock-enabled` on `CreateBucket`.
    ObjectLockEnabled,
    /// `x-amz-object-ownership` on `CreateBucket`.
    ObjectOwnership,
    /// `x-amz-bypass-governance-retention` on `DeleteObject`.
    BypassGovernanceRetention,
    /// A header whose permissions are not encoded. The request is rejected.
    Unsupported,
}

impl S3Header {
    /// Headers treated as carrying no permission.
    ///
    /// ASSUMPTION, not an AWS statement: these carry the signature, payload
    /// integrity data or SDK metadata, or are request options for which the
    /// S3 API Reference names no IAM action. Every other `x-amz-*` header is
    /// rejected unless it is classified below from a quoted AWS sentence.
    const NEUTRAL: [&'static str; 11] = [
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
        "x-amz-user-agent",
        "x-amz-sdk-checksum-algorithm",
        "x-amz-trailer",
        "x-amz-decoded-content-length",
        "x-amz-checksum-mode",
        "x-amz-expected-bucket-owner",
        "x-amz-request-payer",
        "x-amz-storage-class",
    ];

    /// Classify a lowercased header name for an operation.
    fn classify(operation: S3Operation, name: &str) -> Self {
        use S3Operation::{CreateBucket, DeleteObject, PutObject};

        if !name.starts_with("x-amz-") {
            return Self::Neutral;
        }
        if Self::NEUTRAL.contains(&name) || name.starts_with("x-amz-checksum-") {
            return Self::Neutral;
        }
        match (operation, name) {
            (PutObject, _) if name.starts_with("x-amz-meta-") => Self::Neutral,
            (PutObject | CreateBucket, "x-amz-acl") => Self::Acl,
            (PutObject | CreateBucket, _) if name.starts_with("x-amz-grant-") => Self::Grant,
            (PutObject, "x-amz-tagging") => Self::Tagging,
            (CreateBucket, "x-amz-bucket-object-lock-enabled") => Self::ObjectLockEnabled,
            (CreateBucket, "x-amz-object-ownership") => Self::ObjectOwnership,
            (DeleteObject, "x-amz-bypass-governance-retention") => Self::BypassGovernanceRetention,
            _ => Self::Unsupported,
        }
    }
}

/// A parsed S3 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Request {
    operation: S3Operation,
    address: S3Address,
    query: Parameters,
    actions: Vec<&'static str>,
    acl: Option<String>,
}

impl S3Request {
    /// Identify the operation, its bucket and key, and the IAM actions its
    /// query string and headers call for.
    pub fn parse(
        request: &HttpRequest,
        region: &str,
        endpoint_host: Option<&str>,
    ) -> Result<Self, ResolveError> {
        let address = S3Address::parse(request, region, endpoint_host)?;
        let query = request.query()?;
        let operation =
            S3Operation::route(request.method(), &address, &query).ok_or_else(|| {
                ResolveError::unsupported(format!(
                    "S3 {} {}",
                    request.method().as_str(),
                    request.path()
                ))
            })?;
        operation.check_query(&query)?;

        let mut parsed = Self {
            operation,
            address,
            query,
            actions: Vec::new(),
            acl: None,
        };
        parsed.add_base_actions()?;
        for (name, value) in request.headers() {
            let value = value.to_str().map_err(|_| {
                ResolveError::malformed(format!("header '{name}' is not visible ASCII"))
            })?;
            parsed.add_header_actions(name, value)?;
        }
        Ok(parsed)
    }

    /// The operation invoked.
    pub fn operation(&self) -> S3Operation {
        self.operation
    }

    /// The bucket and key addressed.
    pub fn address(&self) -> &S3Address {
        &self.address
    }

    fn require(&mut self, action: &'static str) {
        if !self.actions.contains(&action) {
            self.actions.push(action);
        }
    }

    /// Record the canned ACL. A second `x-amz-acl` header is rejected, since
    /// only one value can be the `s3:x-amz-acl` condition key.
    fn set_acl(&mut self, value: &str) -> Result<(), ResolveError> {
        match self.acl.replace(value.to_string()) {
            Some(_) => Err(ResolveError::malformed("x-amz-acl is repeated")),
            None => Ok(()),
        }
    }

    /// The actions the operation needs before headers are considered. Each
    /// quote is from the operation's page in the Amazon S3 API Reference,
    /// `https://docs.aws.amazon.com/AmazonS3/latest/API/API_<Operation>.html`.
    fn add_base_actions(&mut self) -> Result<(), ResolveError> {
        let has_version = self.query.contains("versionId");
        match self.operation {
            // ListBuckets: "To grant IAM permission to use this operation,
            // you must add the s3:ListAllMyBuckets policy action."
            S3Operation::ListBuckets => self.require("s3:ListAllMyBuckets"),

            // ListObjectsV2: "To use this operation, you must have READ
            // access to the bucket. You must have permission to perform the
            // s3:ListBucket action."
            // HeadBucket: "To use this operation, you must have permissions
            // to perform the s3:ListBucket action."
            // ListObjects has no such sentence on its API page; its only
            // same-service bucket-level entry under AuthorizedActions in the
            // Service Reference is s3:ListBucket.
            S3Operation::ListObjects | S3Operation::ListObjectsV2 | S3Operation::HeadBucket => {
                self.require("s3:ListBucket")
            }

            // CreateBucket: "In addition to the s3:CreateBucket permission,
            // the following permissions are required in a policy when your
            // CreateBucket request includes specific headers"
            S3Operation::CreateBucket => self.require("s3:CreateBucket"),

            // DeleteBucket: "You must have the s3:DeleteBucket permission on
            // the specified bucket in a policy."
            S3Operation::DeleteBucket => self.require("s3:DeleteBucket"),

            // GetObject: "If you include a versionId in your request header,
            // you must have the s3:GetObjectVersion permission to access a
            // specific version of an object. The s3:GetObject permission is
            // not required in this scenario. If you request the current
            // version of an object without a specific versionId in the
            // request header, only the s3:GetObject permission is required."
            S3Operation::GetObject if has_version => self.require("s3:GetObjectVersion"),
            S3Operation::GetObject => self.require("s3:GetObject"),

            // HeadObject: "To use HEAD, you must have the s3:GetObject
            // permission. You need the relevant read object (or version)
            // permission for this operation." The page does not name the
            // version permission, so a versioned HEAD is rejected.
            S3Operation::HeadObject if has_version => {
                return Err(ResolveError::unsupported("S3 HeadObject with versionId"));
            }
            S3Operation::HeadObject => self.require("s3:GetObject"),

            // PutObject: "To successfully complete the PutObject request, you
            // must always have the s3:PutObject permission on a bucket to add
            // an object to it."
            S3Operation::PutObject => self.require("s3:PutObject"),

            // DeleteObject: "To delete an object from a bucket, you must
            // always have the s3:DeleteObject permission. ... To delete a
            // specific version of an object from a versioning-enabled bucket,
            // you must have the s3:DeleteObjectVersion permission." The page
            // does not say whether a versioned delete needs both, so it is
            // rejected.
            S3Operation::DeleteObject if has_version => {
                return Err(ResolveError::unsupported("S3 DeleteObject with versionId"));
            }
            S3Operation::DeleteObject => self.require("s3:DeleteObject"),
        }
        Ok(())
    }

    /// The actions one request header adds.
    fn add_header_actions(&mut self, name: &str, value: &str) -> Result<(), ResolveError> {
        let is_true = value.trim().eq_ignore_ascii_case("true");
        match (S3Header::classify(self.operation, name), self.operation) {
            (S3Header::Neutral, _) => {}

            // PutObject: "To successfully change the objects ACL of your
            // PutObject request, you must have the s3:PutObjectAcl."
            (S3Header::Acl, S3Operation::PutObject) => {
                self.set_acl(value)?;
                self.require("s3:PutObjectAcl");
            }
            (S3Header::Grant, S3Operation::PutObject) => self.require("s3:PutObjectAcl"),

            // CreateBucket: "if you specify an access control list (ACL) and
            // set it to public-read, public-read-write, authenticated-read,
            // or if you explicitly specify any other custom ACLs, both
            // s3:CreateBucket and s3:PutBucketAcl permissions are required.
            // In your CreateBucket request, if you set the ACL to private, or
            // if you don't specify any ACLs, only the s3:CreateBucket
            // permission is required."
            (S3Header::Acl, _) => {
                self.set_acl(value)?;
                if value.trim() != "private" {
                    self.require("s3:PutBucketAcl");
                }
            }
            (S3Header::Grant, _) => self.require("s3:PutBucketAcl"),

            // PutObject: "To successfully set the tag-set with your PutObject
            // request, you must have the s3:PutObjectTagging."
            (S3Header::Tagging, _) => self.require("s3:PutObjectTagging"),

            // CreateBucket: "if you set x-amz-bucket-object-lock-enabled to
            // true, the s3:PutBucketObjectLockConfiguration and
            // s3:PutBucketVersioning permissions are required."
            (S3Header::ObjectLockEnabled, _) => {
                if is_true {
                    self.require("s3:PutBucketObjectLockConfiguration");
                    self.require("s3:PutBucketVersioning");
                }
            }

            // CreateBucket: "If your CreateBucket request includes the
            // x-amz-object-ownership header, then the
            // s3:PutBucketOwnershipControls permission is required."
            (S3Header::ObjectOwnership, _) => self.require("s3:PutBucketOwnershipControls"),

            // DeleteObject, x-amz-bypass-governance-retention: "To use this
            // header, you must have the s3:BypassGovernanceRetention
            // permission."
            (S3Header::BypassGovernanceRetention, _) => {
                if is_true {
                    self.require("s3:BypassGovernanceRetention");
                }
            }

            (S3Header::Unsupported, _) => {
                return Err(ResolveError::unsupported(format!(
                    "S3 header '{name}' on {}",
                    self.operation.name()
                )));
            }
        }
        Ok(())
    }

    /// Condition keys the request supplies. Descriptions are from the
    /// Service Authorization Reference for Amazon S3:
    ///
    /// > s3:prefix - Filters access by key name prefix
    /// > s3:delimiter - Filters access by delimiter parameter
    /// > s3:max-keys - Filters access by maximum number of keys returned in a
    /// > ListBucket request
    /// > s3:x-amz-acl - Filters access by canned ACL in the request's
    /// > x-amz-acl header
    ///
    /// <https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html>
    fn context_keys(&self) -> Vec<ContextKey> {
        let mut keys = Vec::new();
        if self.operation.lists_objects() {
            for (key, parameter) in [
                ("s3:prefix", "prefix"),
                ("s3:delimiter", "delimiter"),
                ("s3:max-keys", "max-keys"),
            ] {
                if let Some(value) = self.query.get(parameter) {
                    keys.push(ContextKey::new(key, value));
                }
            }
        }
        if let Some(acl) = &self.acl {
            keys.push(ContextKey::new("s3:x-amz-acl", acl.trim()));
        }
        keys
    }

    pub(crate) fn resolution(&self, partition: Partition) -> Resolution {
        let resource = match (self.address.bucket(), self.address.key()) {
            (Some(bucket), Some(key)) => Resource::Arn(bucket.object_arn(partition, key)),
            (Some(bucket), None) => Resource::Arn(bucket.arn(partition)),
            // s3:ListAllMyBuckets has no resource type.
            (None, _) => Resource::Any,
        };
        Resolution {
            operation: Operation::S3(self.operation),
            permissions: self
                .actions
                .iter()
                .map(|action| Permission::new(*action, resource.clone()))
                .collect(),
            context_keys: self.context_keys(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "s3.us-west-2.amazonaws.com";

    fn resolve(request: &HttpRequest) -> Result<Resolution, ResolveError> {
        Ok(S3Request::parse(request, "us-west-2", None)?.resolution(Partition::Aws))
    }

    fn actions(resolution: &Resolution) -> Vec<&str> {
        resolution
            .permissions
            .iter()
            .map(Permission::action)
            .collect()
    }

    fn resource(resolution: &Resolution) -> &str {
        resolution.permissions[0].resource().as_str()
    }

    #[test]
    fn path_style_and_virtual_hosted_agree() {
        let path = HttpRequest::new(Method::GET, ENDPOINT, "/amzn-s3-demo-bucket1/puppy.jpg");
        let vhost = HttpRequest::new(
            Method::GET,
            "amzn-s3-demo-bucket1.s3.us-west-2.amazonaws.com",
            "/puppy.jpg",
        );
        for request in [path, vhost] {
            let r = resolve(&request).unwrap();
            assert_eq!(r.operation, Operation::S3(S3Operation::GetObject));
            assert_eq!(actions(&r), ["s3:GetObject"]);
            assert_eq!(resource(&r), "arn:aws:s3:::amzn-s3-demo-bucket1/puppy.jpg");
        }
    }

    #[test]
    fn custom_endpoint_host() {
        let path = HttpRequest::new(Method::PUT, "localhost:4566", "/my-bucket/dir/a%20b.txt");
        let r = S3Request::parse(&path, "us-east-1", Some("localhost:4566"))
            .unwrap()
            .resolution(Partition::Aws);
        assert_eq!(actions(&r), ["s3:PutObject"]);
        assert_eq!(resource(&r), "arn:aws:s3:::my-bucket/dir/a b.txt");

        let vhost = HttpRequest::new(Method::HEAD, "my-bucket.localhost:4566", "/");
        let r = S3Request::parse(&vhost, "us-east-1", Some("localhost"))
            .unwrap()
            .resolution(Partition::Aws);
        assert_eq!(r.operation, Operation::S3(S3Operation::HeadBucket));
        assert_eq!(resource(&r), "arn:aws:s3:::my-bucket");

        let other = HttpRequest::new(Method::GET, "example.com", "/my-bucket");
        assert!(matches!(resolve(&other), Err(ResolveError::Unsupported(_))));
    }

    #[test]
    fn bucket_level_routing() {
        let cases = [
            (
                Method::GET,
                "/",
                S3Operation::ListBuckets,
                "s3:ListAllMyBuckets",
                "*",
            ),
            (
                Method::GET,
                "/?x-id=ListBuckets",
                S3Operation::ListBuckets,
                "s3:ListAllMyBuckets",
                "*",
            ),
            (
                Method::GET,
                "/my-bucket",
                S3Operation::ListObjects,
                "s3:ListBucket",
                "arn:aws:s3:::my-bucket",
            ),
            (
                Method::GET,
                "/my-bucket/?list-type=2",
                S3Operation::ListObjectsV2,
                "s3:ListBucket",
                "arn:aws:s3:::my-bucket",
            ),
            (
                Method::HEAD,
                "/my-bucket",
                S3Operation::HeadBucket,
                "s3:ListBucket",
                "arn:aws:s3:::my-bucket",
            ),
            (
                Method::PUT,
                "/my-bucket",
                S3Operation::CreateBucket,
                "s3:CreateBucket",
                "arn:aws:s3:::my-bucket",
            ),
            (
                Method::DELETE,
                "/my-bucket",
                S3Operation::DeleteBucket,
                "s3:DeleteBucket",
                "arn:aws:s3:::my-bucket",
            ),
        ];
        for (method, target, operation, action, arn) in cases {
            let r = resolve(&HttpRequest::new(method, ENDPOINT, target)).unwrap();
            assert_eq!(r.operation, Operation::S3(operation), "{target}");
            assert_eq!(actions(&r), [action], "{target}");
            assert_eq!(resource(&r), arn, "{target}");
        }
    }

    #[test]
    fn version_id_changes_the_get_object_action() {
        let r = resolve(&HttpRequest::new(
            Method::GET,
            ENDPOINT,
            "/my-bucket/k?versionId=abc",
        ))
        .unwrap();
        assert_eq!(actions(&r), ["s3:GetObjectVersion"]);
    }

    #[test]
    fn versioned_head_and_delete_are_rejected() {
        for method in [Method::HEAD, Method::DELETE] {
            let request = HttpRequest::new(method, ENDPOINT, "/my-bucket/k?versionId=abc");
            assert!(matches!(
                resolve(&request),
                Err(ResolveError::Unsupported(_))
            ));
        }
    }

    #[test]
    fn put_object_headers_add_actions() {
        let request = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket/k?x-id=PutObject")
            .with_header("x-amz-acl", "public-read")
            .with_header("x-amz-tagging", "a=b")
            .with_header("x-amz-meta-owner", "me")
            .with_header("x-amz-checksum-crc32", "AAAAAA==")
            .with_header("Content-Type", "text/plain");
        let r = resolve(&request).unwrap();
        assert_eq!(
            actions(&r),
            ["s3:PutObject", "s3:PutObjectAcl", "s3:PutObjectTagging"]
        );
        assert_eq!(
            r.context_keys,
            [ContextKey::new("s3:x-amz-acl", "public-read")]
        );
    }

    #[test]
    fn create_bucket_headers_add_actions() {
        let private = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket")
            .with_header("x-amz-acl", "private");
        assert_eq!(actions(&resolve(&private).unwrap()), ["s3:CreateBucket"]);

        let request = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket")
            .with_header("x-amz-acl", "public-read")
            .with_header("x-amz-bucket-object-lock-enabled", "true")
            .with_header("x-amz-object-ownership", "BucketOwnerEnforced");
        assert_eq!(
            actions(&resolve(&request).unwrap()),
            [
                "s3:CreateBucket",
                "s3:PutBucketAcl",
                "s3:PutBucketObjectLockConfiguration",
                "s3:PutBucketVersioning",
                "s3:PutBucketOwnershipControls",
            ]
        );

        let grant = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket")
            .with_header("x-amz-grant-read", "id=abc")
            .with_header("x-amz-bucket-object-lock-enabled", "false");
        assert_eq!(
            actions(&resolve(&grant).unwrap()),
            ["s3:CreateBucket", "s3:PutBucketAcl"]
        );
    }

    #[test]
    fn repeated_headers_cannot_hide_an_action() {
        let acl = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket")
            .with_header("x-amz-acl", "private")
            .with_header("x-amz-acl", "public-read");
        assert!(matches!(resolve(&acl), Err(ResolveError::Malformed(_))));

        let lock = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket")
            .with_header("x-amz-bucket-object-lock-enabled", "false")
            .with_header("x-amz-bucket-object-lock-enabled", "true");
        assert!(actions(&resolve(&lock).unwrap()).contains(&"s3:PutBucketVersioning"));
    }

    #[test]
    fn delete_object_bypass_governance() {
        let request = HttpRequest::new(Method::DELETE, ENDPOINT, "/my-bucket/k")
            .with_header("x-amz-bypass-governance-retention", "true");
        assert_eq!(
            actions(&resolve(&request).unwrap()),
            ["s3:DeleteObject", "s3:BypassGovernanceRetention"]
        );
    }

    #[test]
    fn list_context_keys() {
        let request = HttpRequest::new(
            Method::GET,
            ENDPOINT,
            "/my-bucket?list-type=2&prefix=home%2Falice%2F&delimiter=%2F&max-keys=10",
        );
        let r = resolve(&request).unwrap();
        assert_eq!(
            r.context_keys,
            [
                ContextKey::new("s3:prefix", "home/alice/"),
                ContextKey::new("s3:delimiter", "/"),
                ContextKey::new("s3:max-keys", "10"),
            ]
        );
        // ListBuckets also has a `prefix` parameter; it is not s3:prefix.
        let buckets = resolve(&HttpRequest::new(Method::GET, ENDPOINT, "/?prefix=a")).unwrap();
        assert!(buckets.context_keys.is_empty());
    }

    #[test]
    fn other_operations_on_the_same_path_are_not_misrouted() {
        let cases = [
            (Method::GET, "/my-bucket?acl"),
            (Method::GET, "/my-bucket?versions"),
            (Method::GET, "/my-bucket?list-type=3"),
            (Method::PUT, "/my-bucket?policy"),
            (Method::DELETE, "/my-bucket?lifecycle"),
            (Method::GET, "/my-bucket/k?uploadId=1&x-id=ListParts"),
            (Method::GET, "/my-bucket/k?tagging"),
            (Method::PUT, "/my-bucket/k?partNumber=1&uploadId=1"),
            (Method::DELETE, "/my-bucket/k?uploadId=1"),
            (Method::GET, "/my-bucket/k?x-id=GetObjectAnnotation"),
            (Method::POST, "/my-bucket?delete"),
        ];
        for (method, target) in cases {
            let request = HttpRequest::new(method.clone(), ENDPOINT, target);
            assert!(
                matches!(resolve(&request), Err(ResolveError::Unsupported(_))),
                "{} {target}",
                method.as_str()
            );
        }
    }

    #[test]
    fn unclassified_headers_are_rejected() {
        let copy = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket/k")
            .with_header("x-amz-copy-source", "/other/k");
        assert!(matches!(resolve(&copy), Err(ResolveError::Unsupported(_))));
        let lock = HttpRequest::new(Method::PUT, ENDPOINT, "/my-bucket/k")
            .with_header("x-amz-object-lock-mode", "GOVERNANCE");
        assert!(matches!(resolve(&lock), Err(ResolveError::Unsupported(_))));
        let acl_on_get = HttpRequest::new(Method::GET, ENDPOINT, "/my-bucket/k")
            .with_header("x-amz-acl", "private");
        assert!(matches!(
            resolve(&acl_on_get),
            Err(ResolveError::Unsupported(_))
        ));
    }

    #[test]
    fn other_resource_types_are_rejected() {
        for bucket in [
            "my-ap-abc123-s3alias",
            "zone--usw2-az1--x-s3",
            "UPPER",
            "ab",
        ] {
            let request = HttpRequest::new(Method::GET, ENDPOINT, &format!("/{bucket}/k"));
            assert!(
                matches!(resolve(&request), Err(ResolveError::Unsupported(_))),
                "{bucket}"
            );
        }
    }

    #[test]
    fn presigned_parameters_are_allowed() {
        let request = HttpRequest::new(
            Method::GET,
            ENDPOINT,
            "/my-bucket/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=a&X-Amz-Date=d&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=00",
        );
        assert_eq!(actions(&resolve(&request).unwrap()), ["s3:GetObject"]);
    }
}
