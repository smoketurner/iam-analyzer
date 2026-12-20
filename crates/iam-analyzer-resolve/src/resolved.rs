//! The result of resolving a request.

use iam_analyzer::Partition;

use crate::dynamodb::DynamoDbOperation;
use crate::s3::S3Operation;
use crate::service::Service;
use crate::sqs::SqsOperation;

/// The identity making the request, as far as resource ARNs depend on it.
///
/// The request itself does not carry the caller's account. A proxy knows it
/// from the access key the request was signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    partition: Partition,
    account_id: String,
}

impl Caller {
    /// A caller in `partition` whose credentials belong to `account_id`.
    pub fn new(partition: Partition, account_id: impl Into<String>) -> Self {
        Self {
            partition,
            account_id: account_id.into(),
        }
    }

    /// The partition the request is made in.
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The caller's account ID.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }
}

/// The resource a permission is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resource {
    /// A specific resource ARN.
    Arn(String),
    /// The action has no resource type, so only `"Resource": "*"` grants it.
    ///
    /// Service Authorization Reference, "The actions table":
    ///
    /// > If the column is empty, then the action does not support
    /// > resource-level permissions and you must specify all resources
    /// > ("*") in your policy.
    ///
    /// <https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html>
    Any,
}

impl Resource {
    /// The value to evaluate a policy's `Resource` element against.
    pub fn as_str(&self) -> &str {
        match self {
            Resource::Arn(arn) => arn,
            Resource::Any => "*",
        }
    }
}

/// One IAM action on one resource that the request needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    action: String,
    resource: Resource,
}

impl Permission {
    pub(crate) fn new(action: impl Into<String>, resource: Resource) -> Self {
        Self {
            action: action.into(),
            resource,
        }
    }

    /// The IAM action, such as `s3:GetObject`.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// The resource the action is checked against.
    pub fn resource(&self) -> &Resource {
        &self.resource
    }
}

/// A condition key value taken from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextKey {
    name: &'static str,
    value: String,
}

impl ContextKey {
    pub(crate) fn new(name: &'static str, value: impl Into<String>) -> Self {
        Self {
            name,
            value: value.into(),
        }
    }

    /// The condition key name, such as `s3:prefix`.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The value from the request.
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// The API operation a request invokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    S3(S3Operation),
    DynamoDb(DynamoDbOperation),
    Sqs(SqsOperation),
}

impl Operation {
    /// The service the operation belongs to.
    pub fn service(self) -> Service {
        match self {
            Operation::S3(_) => Service::S3,
            Operation::DynamoDb(_) => Service::DynamoDb,
            Operation::Sqs(_) => Service::Sqs,
        }
    }

    /// The operation's shape name in the service's Smithy model.
    pub fn name(self) -> &'static str {
        match self {
            Operation::S3(op) => op.name(),
            Operation::DynamoDb(op) => op.name(),
            Operation::Sqs(op) => op.name(),
        }
    }
}

/// What one service's resolver derived from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolution {
    pub(crate) operation: Operation,
    pub(crate) permissions: Vec<Permission>,
    pub(crate) context_keys: Vec<ContextKey>,
}

/// A request resolved to what IAM would authorize.
///
/// AWS allows the request only if **every** entry in
/// [`permissions`](Self::permissions) is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRequest {
    pub(crate) operation: Operation,
    pub(crate) access_key_id: String,
    pub(crate) region: String,
    pub(crate) permissions: Vec<Permission>,
    pub(crate) context_keys: Vec<ContextKey>,
}

impl ResolvedRequest {
    /// The service the request was sent to.
    pub fn service(&self) -> Service {
        self.operation.service()
    }

    /// The API operation.
    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// The access key ID from the SigV4 credential.
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The Region from the SigV4 credential scope.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Every action and resource the request needs.
    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }

    /// Condition key values taken from the request.
    pub fn context_keys(&self) -> &[ContextKey] {
        &self.context_keys
    }

    /// The value of one condition key, if the request supplied it.
    pub fn context_key(&self, name: &str) -> Option<&str> {
        self.context_keys
            .iter()
            .find(|k| k.name().eq_ignore_ascii_case(name))
            .map(ContextKey::value)
    }
}
