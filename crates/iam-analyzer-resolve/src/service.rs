//! The services and wire protocols the resolver understands.

/// A wire protocol, as declared on the service shape of the public Smithy
/// models (<https://github.com/aws/api-models-aws>).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// `aws.protocols#restXml`: the operation is identified by HTTP method,
    /// path and query string.
    RestXml,
    /// `aws.protocols#awsJson1_0`: the operation is named in `X-Amz-Target`.
    AwsJson1_0,
    /// `aws.protocols#awsQuery`: the operation is named in the `Action`
    /// parameter.
    AwsQuery,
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
