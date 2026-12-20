//! Amazon DynamoDB: awsJson1_0 requests to IAM permissions.

use iam_analyzer::Arn;

use crate::error::ResolveError;
use crate::request::{HttpRequest, Method};
use crate::resolved::{Caller, Operation, Permission, Resolution, Resource};
use crate::service::AmzTarget;

/// The DynamoDB operations the resolver supports.
///
/// Each maps to the IAM action of the same name. Source: the Service
/// Authorization Reference for DynamoDB, whose actions table describes each
/// as the permission for that operation, for example:
///
/// > GetItem - Grants permission to the GetItem operation that returns a set
/// > of attributes for the item with the given primary key
///
/// <https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html>
///
/// The machine-readable Service Reference
/// (<https://servicereference.us-east-1.amazonaws.com/v1/dynamodb/dynamodb.json>)
/// lists further `AuthorizedActions` for some of these operations
/// (`dynamodb:ReadDataForReplication`, `dynamodb:WriteDataForReplication`,
/// `dynamodb:ReplicateSettings`). AWS does not document which requests need
/// them, so they are not modelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamoDbOperation {
    GetItem,
    PutItem,
    UpdateItem,
    DeleteItem,
    Query,
    Scan,
    DescribeTable,
    DeleteTable,
    ListTables,
}

impl DynamoDbOperation {
    /// Every supported operation.
    pub const ALL: [Self; 9] = [
        Self::GetItem,
        Self::PutItem,
        Self::UpdateItem,
        Self::DeleteItem,
        Self::Query,
        Self::Scan,
        Self::DescribeTable,
        Self::DeleteTable,
        Self::ListTables,
    ];

    /// The service shape name that prefixes `X-Amz-Target`
    /// (`com.amazonaws.dynamodb#DynamoDB_20120810` in the Smithy model). The
    /// DynamoDB Developer Guide shows it on the wire:
    ///
    /// > `X-Amz-Target: DynamoDB_20120810.GetItem`
    ///
    /// <https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.LowLevelAPI.html>
    pub const SERVICE_SHAPE: &'static str = "DynamoDB_20120810";

    /// Find an operation by its Smithy shape name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.name() == name)
    }

    /// The operation's Smithy shape name.
    pub fn name(self) -> &'static str {
        match self {
            Self::GetItem => "GetItem",
            Self::PutItem => "PutItem",
            Self::UpdateItem => "UpdateItem",
            Self::DeleteItem => "DeleteItem",
            Self::Query => "Query",
            Self::Scan => "Scan",
            Self::DescribeTable => "DescribeTable",
            Self::DeleteTable => "DeleteTable",
            Self::ListTables => "ListTables",
        }
    }

    /// The IAM action the operation requires.
    pub fn action(self) -> String {
        format!("dynamodb:{}", self.name())
    }

    /// True if the operation acts on one table. `ListTables` has no resource
    /// type in the Service Authorization Reference.
    pub fn targets_table(self) -> bool {
        !matches!(self, Self::ListTables)
    }

    /// True if the operation accepts `IndexName`.
    pub fn accepts_index(self) -> bool {
        matches!(self, Self::Query | Self::Scan)
    }
}

/// A table named in a request's `TableName` member.
///
/// DynamoDB API Reference, `GetItem`:
///
/// > TableName - The name of the table containing the requested item. You
/// > can also provide the Amazon Resource Name (ARN) of the table in this
/// > parameter.
///
/// <https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetItem.html>
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableName {
    /// A bare table name, in the caller's account and the request's Region.
    Name(String),
    /// A full table ARN.
    Arn(String),
}

impl TableName {
    /// The `table` ARN format from the Service Reference.
    pub const ARN_FORMAT: &'static str =
        "arn:${Partition}:dynamodb:${Region}:${Account}:table/${TableName}";

    /// Parse the `TableName` member.
    pub fn parse(value: &str) -> Result<Self, ResolveError> {
        if !value.starts_with("arn:") {
            return if value.is_empty() || value.contains('/') {
                Err(ResolveError::malformed(format!("table name '{value}'")))
            } else {
                Ok(Self::Name(value.to_string()))
            };
        }
        let arn = Arn::parse(value)
            .map_err(|_| ResolveError::malformed(format!("table ARN '{value}'")))?;
        let is_table = arn.service == "dynamodb"
            && arn
                .resource
                .strip_prefix("table/")
                .is_some_and(|name| !name.is_empty() && !name.contains('/'));
        if is_table {
            Ok(Self::Arn(value.to_string()))
        } else {
            Err(ResolveError::malformed(format!(
                "'{value}' is not a DynamoDB table ARN"
            )))
        }
    }

    /// The table's ARN.
    pub fn arn(&self, caller: &Caller, region: &str) -> String {
        match self {
            Self::Arn(arn) => arn.clone(),
            Self::Name(name) => format!(
                "arn:{}:dynamodb:{}:{}:table/{}",
                caller.partition(),
                region,
                caller.account_id(),
                name
            ),
        }
    }
}

/// A parsed DynamoDB request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamoDbRequest {
    operation: DynamoDbOperation,
    table: Option<TableName>,
}

impl DynamoDbRequest {
    /// Identify the operation and its table.
    pub fn parse(request: &HttpRequest) -> Result<Self, ResolveError> {
        if request.method() != Method::POST {
            return Err(ResolveError::malformed("DynamoDB requests use POST"));
        }
        let target = request
            .header("x-amz-target")
            .and_then(AmzTarget::parse)
            .ok_or_else(|| ResolveError::malformed("missing or invalid X-Amz-Target"))?;
        if target.service_shape() != DynamoDbOperation::SERVICE_SHAPE {
            return Err(ResolveError::unsupported(format!(
                "X-Amz-Target service '{}'",
                target.service_shape()
            )));
        }
        let operation = DynamoDbOperation::from_name(target.operation()).ok_or_else(|| {
            ResolveError::unsupported(format!("DynamoDB operation '{}'", target.operation()))
        })?;

        let body = request.json_body()?;
        // Query and Scan list both `table` and `index` as resource types. No
        // AWS sentence was found that says which ARN a request with
        // `IndexName` is authorized against, so such requests are rejected.
        if operation.accepts_index() && body.contains_key("IndexName") {
            return Err(ResolveError::unsupported(format!(
                "DynamoDB {} with IndexName",
                operation.name()
            )));
        }
        let table = if operation.targets_table() {
            let name = body
                .get("TableName")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ResolveError::malformed("missing TableName"))?;
            Some(TableName::parse(name)?)
        } else {
            None
        };
        Ok(Self { operation, table })
    }

    /// The operation invoked.
    pub fn operation(&self) -> DynamoDbOperation {
        self.operation
    }

    pub(crate) fn resolution(&self, caller: &Caller, region: &str) -> Resolution {
        let resource = match &self.table {
            Some(table) => Resource::Arn(table.arn(caller, region)),
            None => Resource::Any,
        };
        Resolution {
            operation: Operation::DynamoDb(self.operation),
            permissions: vec![Permission::new(self.operation.action(), resource)],
            context_keys: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iam_analyzer::Partition;

    fn request(operation: &str, body: &str) -> HttpRequest {
        HttpRequest::new(Method::POST, "dynamodb.us-east-1.amazonaws.com", "/")
            .with_header("X-Amz-Target", format!("DynamoDB_20120810.{operation}"))
            .with_body(body)
    }

    fn caller() -> Caller {
        Caller::new(Partition::Aws, "123456789012")
    }

    #[test]
    fn table_by_name_uses_caller_account_and_region() {
        let parsed =
            DynamoDbRequest::parse(&request("GetItem", r#"{"TableName":"Books"}"#)).unwrap();
        let resolution = parsed.resolution(&caller(), "us-west-2");
        assert_eq!(resolution.permissions[0].action(), "dynamodb:GetItem");
        assert_eq!(
            resolution.permissions[0].resource().as_str(),
            "arn:aws:dynamodb:us-west-2:123456789012:table/Books"
        );
    }

    #[test]
    fn table_by_arn_is_used_as_given() {
        let arn = "arn:aws:dynamodb:eu-west-1:999999999999:table/Shared";
        let parsed =
            DynamoDbRequest::parse(&request("PutItem", &format!(r#"{{"TableName":"{arn}"}}"#)))
                .unwrap();
        let resolution = parsed.resolution(&caller(), "us-west-2");
        assert_eq!(resolution.permissions[0].resource().as_str(), arn);
    }

    #[test]
    fn list_tables_has_no_resource() {
        let parsed = DynamoDbRequest::parse(&request("ListTables", "{}")).unwrap();
        let resolution = parsed.resolution(&caller(), "us-west-2");
        assert_eq!(resolution.permissions[0].resource(), &Resource::Any);
    }

    #[test]
    fn fails_closed() {
        let index = request("Query", r#"{"TableName":"Books","IndexName":"ByAuthor"}"#);
        assert!(matches!(
            DynamoDbRequest::parse(&index),
            Err(ResolveError::Unsupported(_))
        ));
        let unknown = request("TransactWriteItems", "{}");
        assert!(matches!(
            DynamoDbRequest::parse(&unknown),
            Err(ResolveError::Unsupported(_))
        ));
        let missing = request("GetItem", "{}");
        assert!(matches!(
            DynamoDbRequest::parse(&missing),
            Err(ResolveError::Malformed(_))
        ));
        let index_arn = request(
            "GetItem",
            r#"{"TableName":"arn:aws:dynamodb:us-east-1:123456789012:table/Books/index/X"}"#,
        );
        assert!(matches!(
            DynamoDbRequest::parse(&index_arn),
            Err(ResolveError::Malformed(_))
        ));
        let not_json = request("GetItem", "TableName=Books");
        assert!(matches!(
            DynamoDbRequest::parse(&not_json),
            Err(ResolveError::Malformed(_))
        ));
    }
}
