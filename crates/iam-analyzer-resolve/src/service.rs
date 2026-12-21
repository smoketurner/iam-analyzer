//! The services and wire protocols the resolver understands.

use crate::catalog::Catalog;
use crate::dynamodb::DynamoDbOperation;
use crate::request::HttpRequest;
use crate::s3::S3Operation;
use crate::sqs::SqsOperation;

/// A wire protocol, as declared on the service shape of the public Smithy
/// models (<https://github.com/aws/api-models-aws>).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize)]
pub enum Protocol {
    /// `aws.protocols#restXml`: the operation is identified by HTTP method,
    /// path and query string.
    #[serde(rename = "restXml")]
    RestXml,
    /// `aws.protocols#restJson1`: identified like restXml, with JSON bodies.
    #[serde(rename = "restJson1")]
    RestJson1,
    /// `aws.protocols#awsJson1_0`: the operation is named in `X-Amz-Target`.
    #[serde(rename = "awsJson1_0")]
    AwsJson1_0,
    /// `aws.protocols#awsJson1_1`: as awsJson1_0, with another content type.
    #[serde(rename = "awsJson1_1")]
    AwsJson1_1,
    /// `aws.protocols#awsQuery`: the operation is named in the `Action`
    /// parameter.
    #[serde(rename = "awsQuery")]
    AwsQuery,
    /// `aws.protocols#ec2Query`: as awsQuery, with EC2's parameter names.
    #[serde(rename = "ec2Query")]
    Ec2Query,
    /// `smithy.protocols#rpcv2Cbor`: the operation is named in the path,
    /// `/service/{service}/operation/{operation}`, with CBOR bodies.
    #[serde(rename = "rpcv2Cbor")]
    RpcV2Cbor,
}

impl Protocol {
    /// True for the protocols that name the operation in `X-Amz-Target`.
    pub fn is_json(self) -> bool {
        matches!(self, Self::AwsJson1_0 | Self::AwsJson1_1)
    }

    /// True for the protocols that identify the operation by method and
    /// path.
    pub fn is_rest(self) -> bool {
        matches!(self, Self::RestXml | Self::RestJson1)
    }

    /// True if the request says it is in the rpcv2Cbor protocol:
    ///
    /// > Every request for the rpcv2Cbor protocol MUST contain a
    /// > Smithy-Protocol header with the value of rpc-v2-cbor.
    ///
    /// <https://smithy.io/2.0/additional-specs/protocols/smithy-rpc-v2-cbor.html>
    pub fn is_rpc_v2_cbor(request: &HttpRequest) -> bool {
        request.header("smithy-protocol") == Some("rpc-v2-cbor")
    }

    /// The protocol a request to the service signing as `signing_name` is
    /// written in, judged from the request and the protocols the service's
    /// model declares. `None` if the catalog does not know the service.
    pub fn of_request(
        catalog: &Catalog,
        request: &HttpRequest,
        signing_name: &str,
    ) -> Option<Self> {
        let declared: Vec<Protocol> = catalog
            .signed_as(signing_name)
            .iter()
            .flat_map(|service| service.protocols().iter().copied())
            .collect();
        let json = declared.iter().copied().find(|p| p.is_json());
        let query = declared.iter().copied().find(|p| p.is_query());
        let rest = declared.iter().copied().find(|p| p.is_rest());
        if request.header("x-amz-target").is_some() {
            json.or(Some(Self::AwsJson1_0))
        } else if Self::is_rpc_v2_cbor(request) {
            Some(Self::RpcV2Cbor)
        } else {
            rest.or(query).or(json)
        }
    }

    /// True for the protocols that name the operation in `Action`.
    pub fn is_query(self) -> bool {
        matches!(self, Self::AwsQuery | Self::Ec2Query)
    }
}

/// A supported AWS service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    S3,
    DynamoDb,
    Sqs,
}

impl Service {
    /// Every supported service.
    pub const ALL: [Service; 3] = [Service::S3, Service::DynamoDb, Service::Sqs];

    /// Find the service a request was signed for. The name is the
    /// `aws.auth#sigv4` `name` of the service shape in its Smithy model.
    pub fn from_signing_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.signing_name() == name)
    }

    /// The SigV4 signing name. For these three services it equals the ARN
    /// namespace (`aws.api#service` `arnNamespace`) and the IAM action prefix.
    /// True if this crate has a hand-written mapping for the operation.
    pub fn maps(self, operation: &str) -> bool {
        match self {
            Service::S3 => S3Operation::ALL.iter().any(|op| op.name() == operation),
            Service::DynamoDb => DynamoDbOperation::from_name(operation).is_some(),
            Service::Sqs => SqsOperation::from_name(operation).is_some(),
        }
    }

    pub fn signing_name(self) -> &'static str {
        match self {
            Service::S3 => "s3",
            Service::DynamoDb => "dynamodb",
            Service::Sqs => "sqs",
        }
    }

    /// The protocols the service accepts. Amazon SQS declares
    /// `aws.protocols#awsJson1_0` together with
    /// `aws.protocols#awsQueryCompatible`, and still documents its query
    /// API, so both are listed.
    pub fn protocols(self) -> &'static [Protocol] {
        match self {
            Service::S3 => &[Protocol::RestXml],
            Service::DynamoDb => &[Protocol::AwsJson1_0],
            Service::Sqs => &[Protocol::AwsJson1_0, Protocol::AwsQuery],
        }
    }
}

/// The `X-Amz-Target` header of an awsJson request.
///
/// The Smithy awsJson1_0 specification says a service claims a request when:
///
/// > The X-Amz-Target HTTP request header is set and contains a value that
/// > matches the form `{serviceName}.{operationName}`. The `{serviceName}`
/// > segment ... matches the shape name of the service's Shape ID in the
/// > Smithy model. The `{operationName}` segment ... matches a shape name of
/// > an operation bound to the service.
///
/// <https://smithy.io/2.0/aws/protocols/aws-json-1_0-protocol.html>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmzTarget<'a> {
    service_shape: &'a str,
    operation: &'a str,
}

impl<'a> AmzTarget<'a> {
    /// Split a header value at its last `.`.
    pub fn parse(value: &'a str) -> Option<Self> {
        let (service_shape, operation) = value.trim().rsplit_once('.')?;
        (!service_shape.is_empty() && !operation.is_empty()).then_some(Self {
            service_shape,
            operation,
        })
    }

    /// The service shape name, such as `DynamoDB_20120810`.
    pub fn service_shape(self) -> &'a str {
        self.service_shape
    }

    /// The operation shape name, such as `GetItem`.
    pub fn operation(self) -> &'a str {
        self.operation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_names_round_trip() {
        for service in Service::ALL {
            assert_eq!(
                Service::from_signing_name(service.signing_name()),
                Some(service)
            );
        }
        assert_eq!(Service::from_signing_name("ec2"), None);
    }

    #[test]
    fn amz_target() {
        let t = AmzTarget::parse("DynamoDB_20120810.GetItem").unwrap();
        assert_eq!(
            (t.service_shape(), t.operation()),
            ("DynamoDB_20120810", "GetItem")
        );
        assert_eq!(AmzTarget::parse("GetItem"), None);
        assert_eq!(AmzTarget::parse("AmazonSQS."), None);
    }
}
