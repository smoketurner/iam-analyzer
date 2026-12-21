//! AWS SDK clients pointed at a proxy, shared by the test suites.

use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};

/// The access key every test identity uses.
pub const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
/// Its secret access key.
pub const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// Builds SDK clients that send their requests to one endpoint.
#[derive(Debug, Clone)]
pub struct SdkClients {
    endpoint: String,
}

impl SdkClients {
    /// Clients for the proxy at `endpoint`.
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
        }
    }

    fn credentials(access_key: &str, secret: &str) -> Credentials {
        Credentials::new(access_key, secret, None, None, "test")
    }

    /// An S3 client signing with the given key pair.
    pub fn s3_as(&self, access_key: &str, secret: &str) -> aws_sdk_s3::Client {
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(access_key, secret))
            .endpoint_url(&self.endpoint)
            .force_path_style(true)
            .build();
        aws_sdk_s3::Client::from_conf(config)
    }

    /// An S3 client signing with the test identity's keys.
    pub fn s3(&self) -> aws_sdk_s3::Client {
        self.s3_as(ACCESS_KEY, SECRET_KEY)
    }

    /// A DynamoDB client signing with the test identity's keys.
    pub fn dynamodb(&self) -> aws_sdk_dynamodb::Client {
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_dynamodb::Client::from_conf(config)
    }

    /// A KMS client signing with the test identity's keys.
    pub fn kms(&self) -> aws_sdk_kms::Client {
        let config = aws_sdk_kms::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_kms::Client::from_conf(config)
    }

    /// A Lambda client signing with the test identity's keys.
    pub fn lambda(&self) -> aws_sdk_lambda::Client {
        let config = aws_sdk_lambda::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_lambda::Client::from_conf(config)
    }

    /// An SQS client signing with the test identity's keys.
    pub fn sqs(&self) -> aws_sdk_sqs::Client {
        let config = aws_sdk_sqs::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_sqs::Client::from_conf(config)
    }
}
