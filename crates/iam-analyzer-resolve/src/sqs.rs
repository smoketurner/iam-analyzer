//! Amazon SQS: awsJson1_0 and query requests to IAM permissions.

use crate::error::ResolveError;
use crate::request::{HttpRequest, Method, Parameters};
use crate::resolved::{Caller, Operation, Permission, Resolution, Resource};
use crate::service::{AmzTarget, Protocol};

/// How an SQS operation names the queue it acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueTarget {
    /// By `QueueUrl` (or, in the query protocol, the request path).
    Url,
    /// By `QueueName`.
    Name,
    /// The operation has no resource type.
    None,
}

/// The SQS operations the resolver supports.
///
/// Every operation here has exactly one `AuthorizedActions` entry in the
/// machine-readable Service Reference, except `CreateQueue`:
/// <https://servicereference.us-east-1.amazonaws.com/v1/sqs/sqs.json>
///
/// The batch operations authorize the non-batch action, for example
/// `SendMessageBatch` -> `sqs:SendMessage`.
///
/// `StartMessageMoveTask`, `CancelMessageMoveTask` and `ListMessageMoveTasks`
/// list several authorized actions on more than one queue and are not
/// supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqsOperation {
    AddPermission,
    ChangeMessageVisibility,
    ChangeMessageVisibilityBatch,
    CreateQueue,
    DeleteMessage,
    DeleteMessageBatch,
    DeleteQueue,
    GetQueueAttributes,
    GetQueueUrl,
    ListDeadLetterSourceQueues,
    ListQueueTags,
    ListQueues,
    PurgeQueue,
    ReceiveMessage,
    RemovePermission,
    SendMessage,
    SendMessageBatch,
    SetQueueAttributes,
    TagQueue,
    UntagQueue,
}

impl SqsOperation {
    /// Every supported operation.
    pub const ALL: [Self; 20] = [
        Self::AddPermission,
        Self::ChangeMessageVisibility,
        Self::ChangeMessageVisibilityBatch,
        Self::CreateQueue,
        Self::DeleteMessage,
        Self::DeleteMessageBatch,
        Self::DeleteQueue,
        Self::GetQueueAttributes,
        Self::GetQueueUrl,
        Self::ListDeadLetterSourceQueues,
        Self::ListQueueTags,
        Self::ListQueues,
        Self::PurgeQueue,
        Self::ReceiveMessage,
        Self::RemovePermission,
        Self::SendMessage,
        Self::SendMessageBatch,
        Self::SetQueueAttributes,
        Self::TagQueue,
        Self::UntagQueue,
    ];

    /// The service shape name that prefixes `X-Amz-Target`
    /// (`com.amazonaws.sqs#AmazonSQS` in the Smithy model). The SQS Developer
    /// Guide shows it on the wire:
    ///
    /// > `X-Amz-Target: AmazonSQS.SendMessage`
    ///
    /// <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-making-api-requests-json.html>
    pub const SERVICE_SHAPE: &'static str = "AmazonSQS";

    /// Find an operation by its Smithy shape name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.name() == name)
    }

    /// The operation's Smithy shape name.
    pub fn name(self) -> &'static str {
        match self {
            Self::AddPermission => "AddPermission",
            Self::ChangeMessageVisibility => "ChangeMessageVisibility",
            Self::ChangeMessageVisibilityBatch => "ChangeMessageVisibilityBatch",
            Self::CreateQueue => "CreateQueue",
            Self::DeleteMessage => "DeleteMessage",
            Self::DeleteMessageBatch => "DeleteMessageBatch",
            Self::DeleteQueue => "DeleteQueue",
            Self::GetQueueAttributes => "GetQueueAttributes",
            Self::GetQueueUrl => "GetQueueUrl",
            Self::ListDeadLetterSourceQueues => "ListDeadLetterSourceQueues",
            Self::ListQueueTags => "ListQueueTags",
            Self::ListQueues => "ListQueues",
            Self::PurgeQueue => "PurgeQueue",
            Self::ReceiveMessage => "ReceiveMessage",
            Self::RemovePermission => "RemovePermission",
            Self::SendMessage => "SendMessage",
            Self::SendMessageBatch => "SendMessageBatch",
            Self::SetQueueAttributes => "SetQueueAttributes",
            Self::TagQueue => "TagQueue",
            Self::UntagQueue => "UntagQueue",
        }
    }

    /// The IAM action the operation always requires.
    pub fn action(self) -> &'static str {
        match self {
            Self::AddPermission => "sqs:AddPermission",
            Self::ChangeMessageVisibility | Self::ChangeMessageVisibilityBatch => {
                "sqs:ChangeMessageVisibility"
            }
            Self::CreateQueue => "sqs:CreateQueue",
            Self::DeleteMessage | Self::DeleteMessageBatch => "sqs:DeleteMessage",
            Self::DeleteQueue => "sqs:DeleteQueue",
            Self::GetQueueAttributes => "sqs:GetQueueAttributes",
            Self::GetQueueUrl => "sqs:GetQueueUrl",
            Self::ListDeadLetterSourceQueues => "sqs:ListDeadLetterSourceQueues",
            Self::ListQueueTags => "sqs:ListQueueTags",
            Self::ListQueues => "sqs:ListQueues",
            Self::PurgeQueue => "sqs:PurgeQueue",
            Self::ReceiveMessage => "sqs:ReceiveMessage",
            Self::RemovePermission => "sqs:RemovePermission",
            Self::SendMessage | Self::SendMessageBatch => "sqs:SendMessage",
            Self::SetQueueAttributes => "sqs:SetQueueAttributes",
            Self::TagQueue => "sqs:TagQueue",
            Self::UntagQueue => "sqs:UntagQueue",
        }
    }

    /// How the operation names its queue.
    pub fn queue_target(self) -> QueueTarget {
        match self {
            Self::ListQueues => QueueTarget::None,
            Self::CreateQueue | Self::GetQueueUrl => QueueTarget::Name,
            _ => QueueTarget::Url,
        }
    }
}

/// A queue, identified by owner account and name.
///
/// The `queue` ARN format from the Service Reference is
/// `arn:${Partition}:sqs:${Region}:${Account}:${QueueName}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queue {
    account_id: String,
    name: String,
}

impl Queue {
    /// The `queue` ARN format from the Service Reference.
    pub const ARN_FORMAT: &'static str = "arn:${Partition}:sqs:${Region}:${Account}:${QueueName}";

    /// A queue owned by `account_id`.
    pub fn new(account_id: &str, name: &str) -> Result<Self, ResolveError> {
        let valid_account =
            account_id.len() == 12 && account_id.bytes().all(|b| b.is_ascii_digit());
        if !valid_account || name.is_empty() || name.contains('/') {
            return Err(ResolveError::malformed(format!(
                "queue '{name}' in account '{account_id}'"
            )));
        }
        Ok(Self {
            account_id: account_id.to_string(),
            name: name.to_string(),
        })
    }

    /// Read the owner account and queue name from a queue URL.
    ///
    /// SQS Developer Guide, "Queue name and URL":
    ///
    /// > The following is the queue URL for a queue named MyQueue owned by a
    /// > user with the AWS account number 123456789012.
    /// > `https://sqs.us-east-2.amazonaws.com/123456789012/MyQueue`
    ///
    /// <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-message-identifiers.html>
    pub fn from_url(url: &str) -> Result<Self, ResolveError> {
        match url::Url::parse(url) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {
                Self::from_path(parsed.path())
            }
            _ => Err(ResolveError::malformed(format!("queue URL '{url}'"))),
        }
    }

    /// Read the owner account and queue name from a request path such as
    /// `/123456789012/MyQueue`, the path of a queue URL.
    pub fn from_path(path: &str) -> Result<Self, ResolveError> {
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        let mut segments = trimmed.trim_end_matches('/').split('/');
        match (segments.next(), segments.next(), segments.next()) {
            (Some(account), Some(name), None) => Self::new(account, name),
            _ => Err(ResolveError::malformed(format!("queue path '{path}'"))),
        }
    }

    /// The queue's ARN. The Region is the one the request was signed for.
    pub fn arn(&self, caller: &Caller, region: &str) -> String {
        format!(
            "arn:{}:sqs:{}:{}:{}",
            caller.partition(),
            region,
            self.account_id,
            self.name
        )
    }
}

/// The input members of an SQS request, in either protocol.
#[derive(Debug, Clone, PartialEq)]
enum SqsInput {
    Json(serde_json::Map<String, serde_json::Value>),
    Query(Parameters),
}

impl SqsInput {
    /// A top-level string member.
    fn string(&self, name: &str) -> Option<&str> {
        match self {
            Self::Json(map) => map.get(name).and_then(serde_json::Value::as_str),
            Self::Query(parameters) => parameters.get(name),
        }
    }

    /// True if a `CreateQueue` request carries tags. The member is `tags` in
    /// JSON and is serialized under `Tag` in the query protocol
    /// (`smithy.api#xmlName` on `CreateQueueRequest$tags`).
    fn has_tags(&self) -> bool {
        match self {
            Self::Json(map) => map
                .get("tags")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|tags| !tags.is_empty()),
            Self::Query(parameters) => parameters.names().any(|n| n.starts_with("Tag.")),
        }
    }
}

/// A parsed SQS request.
#[derive(Debug, Clone, PartialEq)]
pub struct SqsRequest {
    protocol: Protocol,
    operation: SqsOperation,
    input: SqsInput,
    path_queue: Option<Queue>,
}

impl SqsRequest {
    /// Identify the protocol, the operation and its input.
    ///
    /// A request with `X-Amz-Target` is awsJson1_0. Otherwise it is a query
    /// request, whose operation is the `Action` parameter. SQS Developer
    /// Guide, "Making a GET request" and "Making a POST request":
    ///
    /// > Action - The action that you want to perform on the endpoint.
    ///
    /// > An Amazon SQS POST request sends query parameters as a form in the
    /// > body of an HTTP request.
    ///
    /// <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-making-api-requests-xml.html>
    pub fn parse(request: &HttpRequest) -> Result<Self, ResolveError> {
        if let Some(header) = request.header("x-amz-target") {
            let target = AmzTarget::parse(header)
                .ok_or_else(|| ResolveError::malformed("invalid X-Amz-Target"))?;
            if target.service_shape() != SqsOperation::SERVICE_SHAPE {
                return Err(ResolveError::unsupported(format!(
                    "X-Amz-Target service '{}'",
                    target.service_shape()
                )));
            }
            if request.method() != Method::POST {
                return Err(ResolveError::malformed("awsJson requests use POST"));
            }
            return Ok(Self {
                protocol: Protocol::AwsJson1_0,
                operation: Self::operation_named(target.operation())?,
                input: SqsInput::Json(request.json_body()?),
                path_queue: None,
            });
        }

        let parameters = match *request.method() {
            Method::GET => request.query()?,
            Method::POST => Parameters::from_form(request.body())?,
            ref other => {
                return Err(ResolveError::malformed(format!(
                    "SQS query requests use GET or POST, not {}",
                    other.as_str()
                )));
            }
        };
        let action = parameters
            .get("Action")
            .ok_or_else(|| ResolveError::malformed("missing Action"))?;
        // The same guide shows the queue as the request path:
        // `POST /123456789012/MyQueue HTTP/1.1`.
        let path_queue = match request.path() {
            "" | "/" => None,
            path => Some(Queue::from_path(path)?),
        };
        Ok(Self {
            protocol: Protocol::AwsQuery,
            operation: Self::operation_named(action)?,
            input: SqsInput::Query(parameters),
            path_queue,
        })
    }

    fn operation_named(name: &str) -> Result<SqsOperation, ResolveError> {
        SqsOperation::from_name(name)
            .ok_or_else(|| ResolveError::unsupported(format!("SQS operation '{name}'")))
    }

    /// The protocol the request used.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The operation invoked.
    pub fn operation(&self) -> SqsOperation {
        self.operation
    }

    fn queue(&self, caller: &Caller) -> Result<Option<Queue>, ResolveError> {
        match self.operation.queue_target() {
            QueueTarget::None => Ok(None),
            QueueTarget::Url => match (self.input.string("QueueUrl"), &self.path_queue) {
                (Some(url), _) => Queue::from_url(url).map(Some),
                (None, Some(queue)) => Ok(Some(queue.clone())),
                (None, None) => Err(ResolveError::malformed("missing QueueUrl")),
            },
            QueueTarget::Name => {
                let name = self
                    .input
                    .string("QueueName")
                    .ok_or_else(|| ResolveError::malformed("missing QueueName"))?;
                // SQS API Reference, GetQueueUrl: "To access a queue owned by
                // another AWS account, use the QueueOwnerAWSAccountId
                // parameter to specify the account ID of the queue's owner."
                // https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueUrl.html
                let owner = match self.operation {
                    SqsOperation::GetQueueUrl => self
                        .input
                        .string("QueueOwnerAWSAccountId")
                        .unwrap_or(caller.account_id()),
                    _ => caller.account_id(),
                };
                Queue::new(owner, name).map(Some)
            }
        }
    }

    pub(crate) fn resolution(
        &self,
        caller: &Caller,
        region: &str,
    ) -> Result<Resolution, ResolveError> {
        let resource = match self.queue(caller)? {
            Some(queue) => Resource::Arn(queue.arn(caller, region)),
            None => Resource::Any,
        };
        let mut permissions = vec![Permission::new(self.operation.action(), resource.clone())];
        // SQS API Reference, CreateQueue: "To be able to tag a queue on
        // creation, you must have the sqs:CreateQueue and sqs:TagQueue
        // permissions."
        // https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_CreateQueue.html
        if self.operation == SqsOperation::CreateQueue && self.input.has_tags() {
            permissions.push(Permission::new("sqs:TagQueue", resource));
        }
        Ok(Resolution {
            operation: Operation::Sqs(self.operation),
            permissions,
            context_keys: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iam_analyzer::Partition;

    const HOST: &str = "sqs.us-east-2.amazonaws.com";
    const URL: &str = "https://sqs.us-east-2.amazonaws.com/123456789012/MyQueue";

    fn caller() -> Caller {
        Caller::new(Partition::Aws, "111111111111")
    }

    fn json(operation: &str, body: &str) -> HttpRequest {
        HttpRequest::new(Method::POST, HOST, "/")
            .with_header("X-Amz-Target", format!("AmazonSQS.{operation}"))
            .with_body(body)
    }

    fn resolve(request: &HttpRequest) -> Result<Resolution, ResolveError> {
        SqsRequest::parse(request)?.resolution(&caller(), "us-east-2")
    }

    #[test]
    fn json_send_message() {
        let r = resolve(&json(
            "SendMessage",
            &format!(r#"{{"QueueUrl":"{URL}","MessageBody":"x"}}"#),
        ))
        .unwrap();
        assert_eq!(r.permissions.len(), 1);
        assert_eq!(r.permissions[0].action(), "sqs:SendMessage");
        assert_eq!(
            r.permissions[0].resource().as_str(),
            "arn:aws:sqs:us-east-2:123456789012:MyQueue"
        );
    }

    #[test]
    fn batch_operations_use_the_single_message_action() {
        let r = resolve(&json(
            "SendMessageBatch",
            &format!(r#"{{"QueueUrl":"{URL}"}}"#),
        ))
        .unwrap();
        assert_eq!(r.permissions[0].action(), "sqs:SendMessage");
    }

    #[test]
    fn query_get_with_queue_in_path() {
        let request = HttpRequest::new(
            Method::GET,
            HOST,
            "/123456789012/MyQueue?Action=SendMessage&MessageBody=Your%20message%20text&Version=2012-11-05",
        );
        let parsed = SqsRequest::parse(&request).unwrap();
        assert_eq!(parsed.protocol(), Protocol::AwsQuery);
        let r = parsed.resolution(&caller(), "us-east-2").unwrap();
        assert_eq!(
            r.permissions[0].resource().as_str(),
            "arn:aws:sqs:us-east-2:123456789012:MyQueue"
        );
    }

    #[test]
    fn query_post_form_with_queue_url() {
        let request = HttpRequest::new(Method::POST, HOST, "/")
            .with_header("Content-Type", "application/x-www-form-urlencoded")
            .with_body("Action=ReceiveMessage&QueueUrl=https%3A%2F%2Fsqs.us-east-2.amazonaws.com%2F123456789012%2FMyQueue");
        let r = resolve(&request).unwrap();
        assert_eq!(r.permissions[0].action(), "sqs:ReceiveMessage");
        assert_eq!(
            r.permissions[0].resource().as_str(),
            "arn:aws:sqs:us-east-2:123456789012:MyQueue"
        );
    }

    #[test]
    fn create_queue_with_and_without_tags() {
        let plain = resolve(&json("CreateQueue", r#"{"QueueName":"New"}"#)).unwrap();
        assert_eq!(plain.permissions.len(), 1);
        assert_eq!(
            plain.permissions[0].resource().as_str(),
            "arn:aws:sqs:us-east-2:111111111111:New"
        );

        let tagged = resolve(&json(
            "CreateQueue",
            r#"{"QueueName":"New","tags":{"team":"a"}}"#,
        ))
        .unwrap();
        let actions: Vec<_> = tagged.permissions.iter().map(Permission::action).collect();
        assert_eq!(actions, ["sqs:CreateQueue", "sqs:TagQueue"]);

        let query = HttpRequest::new(
            Method::GET,
            HOST,
            "/?Action=CreateQueue&QueueName=New&Tag.1.Key=team&Tag.1.Value=a",
        );
        assert_eq!(resolve(&query).unwrap().permissions.len(), 2);
    }

    #[test]
    fn get_queue_url_for_another_account() {
        let r = resolve(&json(
            "GetQueueUrl",
            r#"{"QueueName":"Theirs","QueueOwnerAWSAccountId":"222222222222"}"#,
        ))
        .unwrap();
        assert_eq!(
            r.permissions[0].resource().as_str(),
            "arn:aws:sqs:us-east-2:222222222222:Theirs"
        );
    }

    #[test]
    fn queue_urls() {
        let queue = Queue::from_url("http://localhost:4566/123456789012/MyQueue/?x=1#f").unwrap();
        assert_eq!(queue, Queue::new("123456789012", "MyQueue").unwrap());
        // Dot segments are resolved before the account and name are read.
        let dotted = Queue::from_url("https://host/000000000000/../123456789012/MyQueue").unwrap();
        assert_eq!(dotted, queue);
        for bad in [
            "/123456789012/MyQueue",
            "ftp://host/123456789012/MyQueue",
            "https://host/MyQueue",
        ] {
            assert!(Queue::from_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn list_queues_has_no_resource() {
        let r = resolve(&json("ListQueues", "{}")).unwrap();
        assert_eq!(r.permissions[0].resource(), &Resource::Any);
    }

    #[test]
    fn fails_closed() {
        assert!(matches!(
            resolve(&json("StartMessageMoveTask", "{}")),
            Err(ResolveError::Unsupported(_))
        ));
        assert!(matches!(
            resolve(&json("SendMessage", "{}")),
            Err(ResolveError::Malformed(_))
        ));
        assert!(matches!(
            resolve(&json(
                "SendMessage",
                r#"{"QueueUrl":"https://host/not-an-account/q"}"#
            )),
            Err(ResolveError::Malformed(_))
        ));
        let no_action = HttpRequest::new(Method::GET, HOST, "/?Version=2012-11-05");
        assert!(matches!(
            resolve(&no_action),
            Err(ResolveError::Malformed(_))
        ));
    }
}
