//! Amazon S3 addressing: where a request names its bucket.

use crate::error::ResolveError;
use crate::request::{HttpRequest, Parameters};

/// The host a request must be sent to for its path to be read as S3's
/// Smithy model writes it, `/{Bucket}/{Key+}`.
///
/// Amazon S3 User Guide, "Virtual hosting of general purpose buckets":
///
/// > In Amazon S3, path-style URLs use the following format:
/// > `https://s3.region-code.amazonaws.com/bucket-name/key-name`
///
/// > Amazon S3 virtual-hosted-style URLs use the following format:
/// > `https://bucket-name.s3.region-code.amazonaws.com/key-name`
///
/// <https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html>
///
/// When the resolver is given a custom endpoint host (a local emulator, for
/// example), the same two forms are recognised relative to that host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct S3Endpoint {
    host: String,
}

impl S3Endpoint {
    /// Suffixes that mark a name as something other than a general purpose
    /// bucket: an access point alias, an Object Lambda alias, a
    /// Multi-Region Access Point, a directory bucket or a table bucket.
    /// Their ARNs are not `arn:aws:s3:::name`, so they are refused.
    const RESERVED_SUFFIXES: [&'static str; 5] =
        ["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"];

    /// The endpoint for a Region, or a custom host.
    pub(crate) fn new(region: &str, custom_host: Option<&str>) -> Self {
        Self {
            host: match custom_host {
                Some(host) => host.to_ascii_lowercase(),
                None => format!("s3.{region}.amazonaws.com"),
            },
        }
    }

    /// Accept a general purpose bucket name.
    fn check_bucket(name: &str) -> Result<(), ResolveError> {
        let well_formed = (3..=63).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        if !well_formed {
            return Err(ResolveError::unsupported(format!(
                "'{name}' is not a general purpose bucket name"
            )));
        }
        match Self::RESERVED_SUFFIXES.iter().find(|s| name.ends_with(**s)) {
            Some(suffix) => Err(ResolveError::unsupported(format!(
                "bucket name suffix '{suffix}'"
            ))),
            None => Ok(()),
        }
    }

    /// The request's path in path-style: `/bucket/key`, still encoded.
    pub(crate) fn path_style(&self, request: &HttpRequest) -> Result<String, ResolveError> {
        let hosts = [request.host(), request.host_without_port()];
        let path = if hosts.contains(&self.host.as_str()) {
            request.path().to_string()
        } else if let Some(bucket) = hosts
            .iter()
            .find_map(|host| host.strip_suffix(self.host.as_str())?.strip_suffix('.'))
        {
            format!("/{bucket}{}", request.path())
        } else {
            return Err(ResolveError::unsupported(format!(
                "host '{}' is not the S3 endpoint '{}' or a bucket under it",
                request.host(),
                self.host
            )));
        };
        // A `CONNECT` request has no path at all.
        let bucket = path.strip_prefix('/').unwrap_or(&path);
        let bucket = bucket.split('/').next().unwrap_or_default();
        if !bucket.is_empty() {
            Self::check_bucket(&Parameters::decode(bucket)?)?;
        }
        Ok(path)
    }
}
