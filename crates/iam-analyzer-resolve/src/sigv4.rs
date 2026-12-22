//! The SigV4 credential scope of a request.

use crate::error::ResolveError;
use crate::request::HttpRequest;

/// The credential a request was signed with: access key ID plus the scope
/// (date, Region, service).
///
/// AWS documents the form in "AWS Signature Version 4 ... Authentication
/// methods":
///
/// > Credential - Your access key ID and the scope information. SigV4 -
/// > Include the date, Region, and service that were used to calculate the
/// > signature. This string has the following form:
/// > `<your-access-key-id>/<date>/<aws-region>/<aws-service>/aws4_request`
///
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-authentication-methods.html>
///
/// The same page documents the query-string form (`X-Amz-Algorithm`,
/// `X-Amz-Credential`) used by presigned URLs.
///
/// Only the scope is read here. The signature is **not** verified.
///
/// # Examples
///
/// ```
/// use iam_analyzer_resolve::{CredentialScope, HttpRequest, Method};
///
/// let request = HttpRequest::new(Method::GET, "s3.us-east-1.amazonaws.com", "/").unwrap().with_header(
///     "Authorization",
///     "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
///      SignedHeaders=host;x-amz-date, Signature=abc",
/// ).unwrap();
/// let scope = CredentialScope::from_request(&request).unwrap();
/// assert_eq!(scope.access_key_id(), "AKIAIOSFODNN7EXAMPLE");
/// assert_eq!(scope.region(), "us-east-1");
/// assert_eq!(scope.service(), "s3");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialScope {
    access_key_id: String,
    date: String,
    region: String,
    service: String,
}

impl CredentialScope {
    /// The SigV4 algorithm identifier.
    pub const SIGV4: &'static str = "AWS4-HMAC-SHA256";

    /// The SigV4a algorithm identifier. Its scope has no Region
    /// (`<your-access-key-id>/<date>/<aws-service>/aws4_request`), so it is
    /// not supported.
    pub const SIGV4A: &'static str = "AWS4-ECDSA-P256-SHA256";

    /// Read the credential scope from the `Authorization` header, or from the
    /// presigned-URL query parameters if there is no such header.
    pub fn from_request(request: &HttpRequest) -> Result<Self, ResolveError> {
        if let Some(value) = request.header("authorization") {
            let value = value.trim();
            let (algorithm, rest) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
            let credential = rest
                .split(',')
                .find_map(|part| part.trim().strip_prefix("Credential="))
                .ok_or_else(|| ResolveError::malformed("Authorization header has no Credential"))?;
            return Self::parse(algorithm, credential);
        }

        let query = request.query()?;
        match (query.get("X-Amz-Algorithm"), query.get("X-Amz-Credential")) {
            (Some(algorithm), Some(credential)) => Self::parse(algorithm, credential),
            _ => Err(ResolveError::MissingCredential),
        }
    }

    fn parse(algorithm: &str, credential: &str) -> Result<Self, ResolveError> {
        if algorithm == Self::SIGV4A {
            return Err(ResolveError::unsupported(
                "SigV4a credential scope has no Region",
            ));
        }
        if algorithm != Self::SIGV4 {
            return Err(ResolveError::unsupported(format!(
                "signing algorithm '{algorithm}'"
            )));
        }
        let parts: Vec<&str> = credential.split('/').collect();
        match parts.as_slice() {
            [key, date, region, service, "aws4_request"]
                if [key, date, region, service].iter().all(|p| !p.is_empty()) =>
            {
                Ok(Self {
                    access_key_id: key.to_string(),
                    date: date.to_string(),
                    region: region.to_string(),
                    service: service.to_string(),
                })
            }
            _ => Err(ResolveError::malformed(format!(
                "credential scope '{credential}' is not <key>/<date>/<region>/<service>/aws4_request"
            ))),
        }
    }

    /// The access key ID the request was signed with.
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The scope date, `YYYYMMDD`.
    pub fn date(&self) -> &str {
        &self.date
    }

    /// The Region the request was signed for.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// The service signing name, such as `s3`.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// True for a query parameter that carries a presigned-URL signature
    /// rather than an operation input.
    pub fn is_presign_parameter(name: &str) -> bool {
        matches!(
            name,
            "X-Amz-Algorithm"
                | "X-Amz-Credential"
                | "X-Amz-Date"
                | "X-Amz-Expires"
                | "X-Amz-SignedHeaders"
                | "X-Amz-Signature"
                | "X-Amz-Security-Token"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::Method;

    fn with_auth(value: &str) -> HttpRequest {
        HttpRequest::new(Method::GET, "example", "/")
            .unwrap()
            .with_header("Authorization", value)
            .unwrap()
    }

    #[test]
    fn header_without_spaces_after_commas() {
        let scope = CredentialScope::from_request(&with_auth(
            "AWS4-HMAC-SHA256 Credential=AKID/20260101/eu-west-1/sqs/aws4_request,SignedHeaders=host,Signature=00",
        ))
        .unwrap();
        assert_eq!(scope.region(), "eu-west-1");
        assert_eq!(scope.service(), "sqs");
        assert_eq!(scope.date(), "20260101");
    }

    #[test]
    fn presigned_query() {
        let request = HttpRequest::new(
            Method::GET,
            "example",
            "/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID%2F20260101%2Fus-west-2%2Fs3%2Faws4_request&X-Amz-Signature=00",
        ).unwrap();
        let scope = CredentialScope::from_request(&request).unwrap();
        assert_eq!(scope.region(), "us-west-2");
    }

    #[test]
    fn rejects_what_it_cannot_read() {
        let no_auth = HttpRequest::new(Method::GET, "example", "/").unwrap();
        assert_eq!(
            CredentialScope::from_request(&no_auth),
            Err(ResolveError::MissingCredential)
        );
        assert!(matches!(
            CredentialScope::from_request(&with_auth(
                "AWS4-ECDSA-P256-SHA256 Credential=AKID/20260101/s3/aws4_request, Signature=00"
            )),
            Err(ResolveError::Unsupported(_))
        ));
        assert!(matches!(
            CredentialScope::from_request(&with_auth(
                "AWS4-HMAC-SHA256 Credential=AKID/20260101/s3/aws4_request, Signature=00"
            )),
            Err(ResolveError::Malformed(_))
        ));
        assert!(matches!(
            CredentialScope::from_request(&with_auth("AWS4-HMAC-SHA256 Signature=00")),
            Err(ResolveError::Malformed(_))
        ));
    }
}
