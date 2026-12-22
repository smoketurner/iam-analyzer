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
///
/// The isolated partitions (`aws-iso`, `aws-iso-b`, `aws-iso-e`, `aws-iso-f`)
/// are not in AWS's public documentation. They are taken from AWS-maintained
/// source instead: the AWS SDK's partition data
/// (<https://github.com/boto/botocore/blob/develop/botocore/data/partitions.json>),
/// which lists each with its Regions and DNS suffix.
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
    /// `aws-iso` - isolated `us-iso-*` Regions (DNS suffix `c2s.ic.gov`).
    AwsIso,
    /// `aws-iso-b` - isolated `us-isob-*` Regions (DNS suffix `sc2s.sgov.gov`).
    AwsIsoB,
    /// `aws-iso-e` - isolated `eu-isoe-*` Regions (DNS suffix `cloud.adc-e.uk`).
    AwsIsoE,
    /// `aws-iso-f` - isolated `us-isof-*` Regions (DNS suffix `csp.hci.ic.gov`).
    AwsIsoF,
}

impl Partition {
    /// Every known partition.
    pub(crate) const ALL: [Partition; 8] = [
        Partition::Aws,
        Partition::AwsCn,
        Partition::AwsUsGov,
        Partition::AwsEusc,
        Partition::AwsIso,
        Partition::AwsIsoB,
        Partition::AwsIsoE,
        Partition::AwsIsoF,
    ];

    /// Parse the partition field of an ARN. `None` if it is not a known
    /// partition.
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
            Partition::AwsIso => "aws-iso",
            Partition::AwsIsoB => "aws-iso-b",
            Partition::AwsIsoE => "aws-iso-e",
            Partition::AwsIsoF => "aws-iso-f",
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
    ///
    /// For the isolated partitions there is no public documentation. The AWS
    /// CDK source says "all service principal names are standardized, and
    /// they are all of the form `<servicename>.amazonaws.com`", and keeps
    /// legacy handling for `s3.c2s.ic.gov` and `s3.sc2s.sgov.gov`
    /// (<https://github.com/aws/aws-cdk/blob/main/packages/aws-cdk-lib/aws-iam/lib/principals.ts>):
    /// a few services use the partition's DNS suffix in `us-iso-*` and
    /// `us-isob-*` Regions
    /// (<https://github.com/aws/aws-cdk/blob/main/packages/aws-cdk-lib/region-info/lib/default.ts>).
    /// It has no such handling for `aws-iso-e` or `aws-iso-f`.
    pub(crate) fn service_principal_domains(self) -> &'static [&'static str] {
        match self {
            Partition::Aws
            | Partition::AwsUsGov
            | Partition::AwsEusc
            | Partition::AwsIsoE
            | Partition::AwsIsoF => &["amazonaws.com"],
            Partition::AwsCn => &["amazonaws.com", "amazonaws.com.cn"],
            Partition::AwsIso => &["amazonaws.com", "c2s.ic.gov"],
            Partition::AwsIsoB => &["amazonaws.com", "sc2s.sgov.gov"],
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
    pub(crate) fn is_service_principal(name: &str) -> bool {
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
        assert_eq!(Partition::parse("aws-iso"), Some(Partition::AwsIso));
        assert_eq!(Partition::parse("aws-iso-b"), Some(Partition::AwsIsoB));
        assert_eq!(Partition::parse("aws-iso-e"), Some(Partition::AwsIsoE));
        assert_eq!(Partition::parse("aws-iso-f"), Some(Partition::AwsIsoF));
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
        assert!(Partition::AwsIso.has_service_principal("config.c2s.ic.gov"));
        assert!(Partition::AwsIsoB.has_service_principal("dms.sc2s.sgov.gov"));
        assert!(!Partition::AwsIsoB.has_service_principal("dms.c2s.ic.gov"));
        assert!(Partition::AwsIsoF.has_service_principal("s3.amazonaws.com"));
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
