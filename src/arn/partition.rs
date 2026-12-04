//! AWS partitions.

use std::fmt;

/// An AWS partition: a group of Regions with its own instance of IAM.
///
/// AWS: "AWS commercial Regions are in the `aws` partition, Regions in China
/// are in the `aws-cn` partition, AWS GovCloud (US) Regions are in the
/// `aws-us-gov` partition, and the AWS European Sovereign Cloud is the
/// `aws-eusc` partition."
/// <https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/partitions.html>
///
/// The IAM User Guide lists `aws`, `aws-cn` and `aws-us-gov` as the supported
/// partitions of an ARN
/// (<https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html>),
/// and the AWS European Sovereign Cloud User Guide gives its ARN syntax as
/// `arn:aws-eusc`
/// (<https://docs.aws.eu/esc/latest/userguide/endpoints.html>).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Partition {
    /// `aws` - AWS commercial Regions.
    Aws,
    /// `aws-cn` - China Regions.
    AwsCn,
    /// `aws-us-gov` - AWS GovCloud (US) Regions.
    AwsUsGov,
    /// `aws-eusc` - AWS European Sovereign Cloud.
    AwsEusc,
}

impl Partition {
    /// Every partition in AWS's public documentation.
    pub const ALL: [Partition; 4] = [
        Partition::Aws,
        Partition::AwsCn,
        Partition::AwsUsGov,
        Partition::AwsEusc,
    ];

    /// Parse the partition field of an ARN. `None` if it is not a partition
    /// in AWS's public documentation.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// The partition as written in an ARN.
    pub fn as_str(self) -> &'static str {
        match self {
            Partition::Aws => "aws",
            Partition::AwsCn => "aws-cn",
            Partition::AwsUsGov => "aws-us-gov",
            Partition::AwsEusc => "aws-eusc",
        }
    }

    /// The domains that end a service principal name in this partition.
    ///
    /// AWS: "The identifier for a service principal includes the service
    /// name, and is usually in the following format:
    /// `service-name.amazonaws.com`"
    /// (<https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html>).
    /// The China edition adds: "However, some services might use the
    /// following format instead of or in addition to the usual format:
    /// `service-name.amazonaws.com.cn`"
    /// (<https://docs.amazonaws.cn/en_us/IAM/latest/UserGuide/reference_policies_elements_principal.html>).
    ///
    /// The AWS European Sovereign Cloud edition documents only
    /// `service-name.amazonaws.com`
    /// (<https://docs.aws.eu/IAM/latest/UserGuide/reference_policies_elements_principal.html>);
    /// `amazonaws.eu` is that partition's endpoint domain, not a documented
    /// service principal domain, so it is not listed here.
    pub fn service_principal_domains(self) -> &'static [&'static str] {
        match self {
            Partition::Aws | Partition::AwsUsGov | Partition::AwsEusc => &["amazonaws.com"],
            Partition::AwsCn => &["amazonaws.com", "amazonaws.com.cn"],
        }
    }

    /// True if `name` is a service principal name in this partition, such as
    /// `s3.amazonaws.com` or the regionalized `s3.ap-east-1.amazonaws.com`.
    pub fn has_service_principal(self, name: &str) -> bool {
        self.service_principal_domains().iter().any(|domain| {
            name.strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.'))
        })
    }

    /// True if `name` is a service principal name in any partition.
    pub fn is_service_principal(name: &str) -> bool {
        Self::ALL.into_iter().any(|p| p.has_service_principal(name))
    }
}

impl fmt::Display for Partition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_round_trips_every_partition() {
        for partition in Partition::ALL {
            assert_eq!(Partition::parse(partition.as_str()), Some(partition));
        }
        assert_eq!(Partition::parse("aws-eusc"), Some(Partition::AwsEusc));
        assert_eq!(Partition::parse("aws-unknown"), None);
        assert_eq!(Partition::parse(""), None);
    }

    #[test]
    fn test_service_principal_domains() {
        assert!(Partition::Aws.has_service_principal("s3.amazonaws.com"));
        assert!(Partition::Aws.has_service_principal("s3.ap-east-1.amazonaws.com"));
        assert!(!Partition::Aws.has_service_principal("s3.amazonaws.com.cn"));
        assert!(Partition::AwsCn.has_service_principal("s3.amazonaws.com.cn"));
        assert!(Partition::AwsCn.has_service_principal("s3.amazonaws.com"));
        assert!(Partition::AwsEusc.has_service_principal("rds.amazonaws.com"));
    }

    #[test]
    fn test_is_service_principal() {
        assert!(Partition::is_service_principal("lambda.amazonaws.com"));
        assert!(Partition::is_service_principal("lambda.amazonaws.com.cn"));
        assert!(!Partition::is_service_principal("amazonaws.com"));
        assert!(!Partition::is_service_principal("evilamazonaws.com"));
        assert!(!Partition::is_service_principal(
            "arn:aws:iam::123456789012:root"
        ));
    }
}
