//! AWS SDK clients pointed at a proxy, shared by the test suites.

use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};

/// The access key every test identity uses.
pub(crate) const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
/// Its secret access key.
pub(crate) const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// Builds SDK clients that send their requests to one endpoint.
#[derive(Debug, Clone)]
pub(crate) struct SdkClients {
    endpoint: String,
}

impl SdkClients {
    /// Clients for the proxy at `endpoint`.
    pub(crate) fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
        }
    }

    fn credentials(access_key: &str, secret: &str) -> Credentials {
        Credentials::new(access_key, secret, None, None, "test")
    }

    fn session_credentials(access_key: &str, secret: &str, token: &str) -> Credentials {
        Credentials::new(access_key, secret, Some(token.to_string()), None, "test")
    }

    /// An S3 client signing with the given key pair.
    pub(crate) fn s3_as(&self, access_key: &str, secret: &str) -> aws_sdk_s3::Client {
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(access_key, secret))
            .endpoint_url(&self.endpoint)
            .force_path_style(true)
            .build();
        aws_sdk_s3::Client::from_conf(config)
    }

    /// An S3 client signing with a role session's temporary credentials.
    pub(crate) fn s3_with_session(
        &self,
        access_key: &str,
        secret: &str,
        token: &str,
    ) -> aws_sdk_s3::Client {
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::session_credentials(access_key, secret, token))
            .endpoint_url(&self.endpoint)
            .force_path_style(true)
            .build();
        aws_sdk_s3::Client::from_conf(config)
    }

    /// An STS client signing with the test identity's keys.
    pub(crate) fn sts(&self) -> aws_sdk_sts::Client {
        self.sts_from(Self::credentials(ACCESS_KEY, SECRET_KEY))
    }

    /// An STS client signing with a role session's temporary credentials.
    pub(crate) fn sts_with_session(
        &self,
        access_key: &str,
        secret: &str,
        token: &str,
    ) -> aws_sdk_sts::Client {
        self.sts_from(Self::session_credentials(access_key, secret, token))
    }

    fn sts_from(&self, credentials: Credentials) -> aws_sdk_sts::Client {
        let config = aws_sdk_sts::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(credentials)
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_sts::Client::from_conf(config)
    }

    /// An S3 client signing with the test identity's keys.
    pub(crate) fn s3(&self) -> aws_sdk_s3::Client {
        self.s3_as(ACCESS_KEY, SECRET_KEY)
    }

    /// A DynamoDB client signing with the test identity's keys.
    pub(crate) fn dynamodb(&self) -> aws_sdk_dynamodb::Client {
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_dynamodb::Client::from_conf(config)
    }

    /// A KMS client signing with the test identity's keys.
    pub(crate) fn kms(&self) -> aws_sdk_kms::Client {
        let config = aws_sdk_kms::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_kms::Client::from_conf(config)
    }

    /// A Lambda client signing with the test identity's keys.
    pub(crate) fn lambda(&self) -> aws_sdk_lambda::Client {
        let config = aws_sdk_lambda::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_lambda::Client::from_conf(config)
    }

    /// An SQS client signing with the test identity's keys.
    pub(crate) fn sqs(&self) -> aws_sdk_sqs::Client {
        let config = aws_sdk_sqs::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Self::credentials(ACCESS_KEY, SECRET_KEY))
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_sqs::Client::from_conf(config)
    }
}
