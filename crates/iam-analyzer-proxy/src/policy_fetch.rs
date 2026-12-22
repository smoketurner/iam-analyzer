//! Reading resource-based policies from the upstream.
//!
//! A test that attaches a bucket policy or a queue policy at run time
//! stores it in the upstream. The proxy reads it back with the service's own
//! API and evaluates it for the real caller.

use http::{Method, Request, Response, StatusCode};
use iam_analyzer::config::PolicyLoader;
use iam_analyzer::{Arn, NamedPolicy};

use crate::credentials::UpstreamCredentials;
use crate::upstream::Upstream;

/// Where the resource-based policy that covers a resource is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyLocation {
    /// The bucket policy of an Amazon S3 general purpose bucket.
    S3Bucket { bucket: String },
    /// The `Policy` attribute of an Amazon SQS queue.
    SqsQueue {
        region: String,
        account: String,
        name: String,
    },
    /// The resource-based policy of a DynamoDB table or stream.
    DynamoDb { region: String, arn: String },
    /// The default key policy of a KMS key.
    KmsKey { region: String, arn: String },
}

impl PolicyLocation {
    /// The location of the policy covering `resource`, or `None` when the
    /// resource is not one the proxy can read a policy for.
    pub(crate) fn of(resource: &str) -> Option<Self> {
        let arn = Arn::parse(resource).ok()?;
        let concrete = |name: &str| !name.is_empty() && !name.contains(['*', '?']);
        match arn.service.as_str() {
            // A bucket policy is attached to the bucket and covers its
            // objects: `arn:aws:s3:::bucket` and `arn:aws:s3:::bucket/key`.
            // Other S3 ARNs (access points, for one) carry a region and an
            // account.
            "s3" if arn.region.is_empty() && arn.account.is_empty() => {
                let bucket = arn.resource.split('/').next()?;
                concrete(bucket).then(|| Self::S3Bucket {
                    bucket: bucket.to_string(),
                })
            }
            "sqs" if concrete(&arn.resource) && concrete(&arn.account) => Some(Self::SqsQueue {
                region: arn.region.clone(),
                account: arn.account.clone(),
                name: arn.resource.clone(),
            }),
            "dynamodb" => Self::dynamodb(&arn, concrete),
            "kms" => arn
                .resource
                .strip_prefix("key/")
                .filter(|id| concrete(id))
                .map(|_| Self::KmsKey {
                    region: arn.region.clone(),
                    arn: resource.to_string(),
                }),
            _ => None,
        }
    }

    /// The table or stream whose policy covers a DynamoDB resource.
    ///
    /// > You can attach a resource-based policy to DynamoDB resources, such
    /// > as a table or a stream. ... the policy attached to a table will
    /// > contain permissions for access to the table and its indexes.
    ///
    /// <https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html>
    fn dynamodb(arn: &Arn, concrete: impl Fn(&str) -> bool) -> Option<Self> {
        let mut parts = arn.resource.split('/');
        let (Some("table"), Some(table)) = (parts.next(), parts.next()) else {
            return None;
        };
        if !concrete(table) {
            return None;
        }
        let rest: Vec<&str> = parts.collect();
        let attached_to = match rest.as_slice() {
            // The table itself, or one of its indexes.
            [] | ["index", _] => format!("table/{table}"),
            ["stream", label] if concrete(label) => arn.resource.clone(),
            _ => return None,
        };
        Some(Self::DynamoDb {
            region: arn.region.clone(),
            arn: format!(
                "arn:{}:dynamodb:{}:{}:{attached_to}",
                arn.partition, arn.region, arn.account
            ),
        })
    }

    /// A name for the policy in evaluation results.
    fn policy_name(&self) -> String {
        match self {
            Self::S3Bucket { bucket } => format!("bucket policy of {bucket} (from the upstream)"),
            Self::SqsQueue { name, .. } => format!("queue policy of {name} (from the upstream)"),
            Self::DynamoDb { arn, .. } => format!("resource policy of {arn} (from the upstream)"),
            Self::KmsKey { arn, .. } => format!("key policy of {arn} (from the upstream)"),
        }
    }
}

/// Why a resource's policy could not be read. The proxy fails closed on it:
/// a request is not evaluated without a policy that may deny it.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FetchError {
    /// The upstream could not be reached.
    #[error("the upstream request failed: {0}")]
    Unreachable(String),
    /// The upstream answered with something other than the policy or one of
    /// the documented "no policy" errors.
    #[error("the upstream answered {operation} with {status}{detail}")]
    Unexpected {
        operation: &'static str,
        status: StatusCode,
        detail: String,
    },
    /// The upstream returned a policy the analyzer does not accept.
    #[error("the policy is not valid: {0}")]
    InvalidPolicy(String),
}

/// An upstream response to one of the fetcher's calls.
#[derive(Debug)]
struct Reply {
    operation: &'static str,
    response: Response<Vec<u8>>,
}

impl Reply {
    fn is_success(&self) -> bool {
        self.response.status().is_success()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(self.response.body()).into_owned()
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(self.response.body()).unwrap_or_default()
    }

    /// The string at a JSON pointer in the response body.
    fn json_text(&self, pointer: &str) -> Option<String> {
        Some(self.json().pointer(pointer)?.as_str()?.to_string())
    }

    /// The error code of an Amazon S3 error response, the text of the
    /// `Code` element.
    ///
    /// <https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html>
    fn s3_error_code(&self) -> Option<String> {
        let text = self.text();
        let (_, after) = text.split_once("<Code>")?;
        let (code, _) = after.split_once("</Code>")?;
        Some(code.to_string())
    }

    /// The error code of an AWS JSON protocol error: the part of `__type`
    /// after the `#`, as in `com.amazonaws.sqs#QueueDoesNotExist`.
    fn json_error_code(&self) -> Option<String> {
        let json = self.json();
        let name = json.get("__type")?.as_str()?;
        Some(name.rsplit('#').next().unwrap_or(name).to_string())
    }

    /// The error for a response that is neither a policy nor a documented
    /// "no policy" answer.
    fn unexpected(&self, code: Option<String>) -> FetchError {
        FetchError::Unexpected {
            operation: self.operation,
            status: self.response.status(),
            detail: code.map_or_default(|code| format!(" ({code})")),
        }
    }
}

/// Reads resource-based policies from the upstream for one client request.
#[derive(Debug)]
pub(crate) struct PolicyFetcher<'a> {
    upstream: &'a Upstream,
    caller: UpstreamCredentials,
    /// The region of the client's credential scope. An S3 bucket ARN names
    /// no region, so bucket policies are read in this one.
    region: &'a str,
}

impl<'a> PolicyFetcher<'a> {
    /// A fetcher that calls `upstream`. `caller` signs the calls when the
    /// upstream has no credentials of its own (see [`Upstream::call`]).
    pub(crate) fn new(
        upstream: &'a Upstream,
        caller: UpstreamCredentials,
        region: &'a str,
    ) -> Self {
        Self {
            upstream,
            caller,
            region,
        }
    }

    /// Read the policy of every location in `resources`, each location once.
    pub(crate) async fn fetch_all(
        &self,
        resources: &[&str],
    ) -> Result<FetchedPolicies, FetchError> {
        let mut read: Vec<(PolicyLocation, Option<NamedPolicy>)> = Vec::new();
        let mut fetched = FetchedPolicies::default();
        for &resource in resources {
            let Some(location) = PolicyLocation::of(resource) else {
                continue;
            };
            let policy = match read.iter().find(|(known, _)| *known == location) {
                Some((_, policy)) => policy.clone(),
                None => {
                    let policy = self.fetch(&location).await?;
                    read.push((location, policy.clone()));
                    policy
                }
            };
            if let Some(policy) = policy {
                fetched.by_resource.push((resource.to_string(), policy));
            }
        }
        Ok(fetched)
    }

    /// Read the policy at `location`, or `None` when there is none.
    pub(crate) async fn fetch(
        &self,
        location: &PolicyLocation,
    ) -> Result<Option<NamedPolicy>, FetchError> {
        let json = match location {
            PolicyLocation::S3Bucket { bucket } => self.bucket_policy(bucket).await?,
            PolicyLocation::SqsQueue {
                region,
                account,
                name,
            } => self.queue_policy(region, account, name).await?,
            PolicyLocation::DynamoDb { region, arn } => self.dynamodb_policy(region, arn).await?,
            PolicyLocation::KmsKey { region, arn } => self.kms_key_policy(region, arn).await?,
        };
        json.map(|json| {
            PolicyLoader::new()
                .parse(location.policy_name(), &json)
                .map_err(|e| FetchError::InvalidPolicy(e.to_string()))
        })
        .transpose()
    }

    /// `GetBucketPolicy`.
    ///
    /// > GET /?policy HTTP/1.1
    /// > Host: Bucket.s3.amazonaws.com
    ///
    /// > HTTP/1.1 200
    /// > { Policy in JSON format }
    ///
    /// <https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html>
    ///
    /// The request is sent path-style (`/Bucket?policy`), because the
    /// upstream is one endpoint. A bucket without a policy, or no bucket,
    /// answers with one of these codes:
    ///
    /// > Code: NoSuchBucket Description: The specified bucket does not
    /// > exist. HTTP Status Code: 404 Not Found
    ///
    /// > Code: NoSuchBucketPolicy Description: The specified bucket does not
    /// > have a bucket policy. HTTP Status Code: 404 Not Found
    ///
    /// <https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html>
    async fn bucket_policy(&self, bucket: &str) -> Result<Option<String>, FetchError> {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/{bucket}?policy"))
            .body(Vec::new())
            .map_err(|e| FetchError::Unreachable(e.to_string()))?;
        let reply = self
            .call("s3:GetBucketPolicy", request, self.region, "s3")
            .await?;
        if reply.is_success() {
            return Ok(Some(reply.text()));
        }
        match reply.s3_error_code() {
            Some(code) if code == "NoSuchBucketPolicy" || code == "NoSuchBucket" => Ok(None),
            code => Err(reply.unexpected(code)),
        }
    }

    /// `GetQueueUrl`, then `GetQueueAttributes` for the `Policy` attribute.
    ///
    /// > The GetQueueUrl API returns the URL of an existing Amazon SQS
    /// > queue. ... To access a queue owned by another AWS account, use the
    /// > QueueOwnerAWSAccountId parameter to specify the account ID of the
    /// > queue's owner.
    ///
    /// <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueUrl.html>
    ///
    /// > Policy – Returns the policy of the queue.
    ///
    /// <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueAttributes.html>
    ///
    /// Both list `QueueDoesNotExist` among their errors. A queue without a
    /// policy has no `Policy` entry in the returned `Attributes` map.
    async fn queue_policy(
        &self,
        region: &str,
        account: &str,
        name: &str,
    ) -> Result<Option<String>, FetchError> {
        let located = self
            .json(
                "sqs:GetQueueUrl",
                region,
                "sqs",
                "AmazonSQS.GetQueueUrl",
                serde_json::json!({ "QueueName": name, "QueueOwnerAWSAccountId": account }),
            )
            .await?;
        if !located.is_success() {
            return match located.json_error_code() {
                Some(code) if code == "QueueDoesNotExist" => Ok(None),
                code => Err(located.unexpected(code)),
            };
        }
        let Some(queue_url) = located.json_text("/QueueUrl") else {
            return Err(located.unexpected(Some("no QueueUrl".to_string())));
        };

        let attributes = self
            .json(
                "sqs:GetQueueAttributes",
                region,
                "sqs",
                "AmazonSQS.GetQueueAttributes",
                serde_json::json!({ "QueueUrl": queue_url, "AttributeNames": ["Policy"] }),
            )
            .await?;
        if !attributes.is_success() {
            return match attributes.json_error_code() {
                Some(code) if code == "QueueDoesNotExist" => Ok(None),
                code => Err(attributes.unexpected(code)),
            };
        }
        Ok(attributes.json_text("/Attributes/Policy"))
    }

    /// `GetResourcePolicy`.
    ///
    /// > Returns the resource-based policy document attached to the
    /// > resource, which can be a table or stream, in JSON format.
    ///
    /// > PolicyNotFoundException: The operation tried to access a
    /// > nonexistent resource-based policy.
    ///
    /// with `ResourceNotFoundException` for a table or stream that does not
    /// exist. The read is eventually consistent:
    ///
    /// > If you issue a GetResourcePolicy request immediately after a
    /// > PutResourcePolicy request, DynamoDB might return a
    /// > PolicyNotFoundException.
    ///
    /// <https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetResourcePolicy.html>
    async fn dynamodb_policy(&self, region: &str, arn: &str) -> Result<Option<String>, FetchError> {
        let reply = self
            .json(
                "dynamodb:GetResourcePolicy",
                region,
                "dynamodb",
                "DynamoDB_20120810.GetResourcePolicy",
                serde_json::json!({ "ResourceArn": arn }),
            )
            .await?;
        if reply.is_success() {
            return Ok(reply.json_text("/Policy"));
        }
        match reply.json_error_code() {
            Some(code)
                if code == "PolicyNotFoundException" || code == "ResourceNotFoundException" =>
            {
                Ok(None)
            }
            code => Err(reply.unexpected(code)),
        }
    }

    /// `GetKeyPolicy`.
    ///
    /// > Gets a key policy attached to the specified KMS key.
    ///
    /// > KeyId ... Specify the key ID or key ARN of the KMS key.
    ///
    /// > PolicyName: Specifies the name of the key policy. If no policy name
    /// > is specified, the default value is default.
    ///
    /// > NotFoundException: The request was rejected because the specified
    /// > entity or resource could not be found.
    ///
    /// <https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyPolicy.html>
    async fn kms_key_policy(&self, region: &str, arn: &str) -> Result<Option<String>, FetchError> {
        let reply = self
            .json(
                "kms:GetKeyPolicy",
                region,
                "kms",
                "TrentService.GetKeyPolicy",
                serde_json::json!({ "KeyId": arn }),
            )
            .await?;
        if reply.is_success() {
            return Ok(reply.json_text("/Policy"));
        }
        match reply.json_error_code() {
            Some(code) if code == "NotFoundException" => Ok(None),
            code => Err(reply.unexpected(code)),
        }
    }

    /// Call an AWS JSON operation, as the API references show it: `POST /`
    /// with `X-Amz-Target` and a JSON content type (`1.1` for AWS KMS,
    /// `1.0` for the others).
    async fn json(
        &self,
        operation: &'static str,
        region: &str,
        service: &str,
        target: &str,
        body: serde_json::Value,
    ) -> Result<Reply, FetchError> {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header("x-amz-target", target)
            .header(
                "content-type",
                match service {
                    "kms" => "application/x-amz-json-1.1",
                    _ => "application/x-amz-json-1.0",
                },
            )
            .body(body.to_string().into_bytes())
            .map_err(|e| FetchError::Unreachable(e.to_string()))?;
        self.call(operation, request, region, service).await
    }

    async fn call(
        &self,
        operation: &'static str,
        request: Request<Vec<u8>>,
        region: &str,
        service: &str,
    ) -> Result<Reply, FetchError> {
        self.upstream
            .call(request, region, service, &self.caller)
            .await
            .map(|response| Reply {
                operation,
                response,
            })
            .map_err(FetchError::Unreachable)
    }
}

/// The policies read from the upstream for one request, by the resource
/// they cover.
#[derive(Debug, Default)]
pub(crate) struct FetchedPolicies {
    by_resource: Vec<(String, NamedPolicy)>,
}

impl FetchedPolicies {
    /// Add a policy that covers `resource`.
    pub(crate) fn insert(&mut self, resource: &str, policy: NamedPolicy) {
        self.by_resource.push((resource.to_string(), policy));
    }

    /// The policies read for `resource`.
    pub(crate) fn for_resource<'a>(
        &'a self,
        resource: &'a str,
    ) -> impl Iterator<Item = &'a NamedPolicy> {
        self.by_resource
            .iter()
            .filter(move |(covered, _)| covered == resource)
            .map(|(_, policy)| policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_policy_covers_the_bucket_and_its_objects() {
        let bucket = Some(PolicyLocation::S3Bucket {
            bucket: "reports".to_string(),
        });
        assert_eq!(PolicyLocation::of("arn:aws:s3:::reports"), bucket);
        assert_eq!(
            PolicyLocation::of("arn:aws:s3:::reports/2026/q4.txt"),
            bucket
        );
        // A wildcard in an object key is part of the key.
        assert_eq!(PolicyLocation::of("arn:aws:s3:::reports/a*b"), bucket);
    }

    #[test]
    fn a_queue_policy_is_found_by_region_account_and_name() {
        assert_eq!(
            PolicyLocation::of("arn:aws:sqs:us-east-1:123456789012:orders"),
            Some(PolicyLocation::SqsQueue {
                region: "us-east-1".to_string(),
                account: "123456789012".to_string(),
                name: "orders".to_string(),
            })
        );
    }

    #[test]
    fn a_table_policy_covers_the_table_and_its_indexes() {
        let table = Some(PolicyLocation::DynamoDb {
            region: "us-east-1".to_string(),
            arn: "arn:aws:dynamodb:us-east-1:123456789012:table/Orders".to_string(),
        });
        let prefix = "arn:aws:dynamodb:us-east-1:123456789012:table/Orders";
        assert_eq!(PolicyLocation::of(prefix), table);
        assert_eq!(PolicyLocation::of(&format!("{prefix}/index/ByDate")), table);
        assert_eq!(
            PolicyLocation::of(&format!("{prefix}/stream/2026-01-01T00:00:00.000")),
            Some(PolicyLocation::DynamoDb {
                region: "us-east-1".to_string(),
                arn: format!("{prefix}/stream/2026-01-01T00:00:00.000"),
            })
        );
    }

    #[test]
    fn resources_without_one_policy_to_read_have_no_location() {
        for resource in [
            "*",
            "arn:aws:s3:::*",
            "arn:aws:s3:us-east-1:123456789012:accesspoint/reports",
            "arn:aws:sqs:us-east-1:123456789012:*",
            "arn:aws:dynamodb:us-east-1:123456789012:table/*",
            "arn:aws:dynamodb:us-east-1:123456789012:table/Orders/backup/b1",
            "arn:aws:iam::123456789012:role/app",
        ] {
            assert_eq!(PolicyLocation::of(resource), None, "{resource}");
        }
    }
}
