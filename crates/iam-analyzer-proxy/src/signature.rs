//! SigV4 signature verification.

use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, UriPathNormalizationMode,
    sign,
};
use aws_sigv4::sign::v4;
use iam_analyzer_resolve::{CredentialScope, HttpRequest};

/// Why a signature could not be accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// The `Authorization` header is missing a part or the request lacks
    /// `X-Amz-Date`.
    #[error("incomplete signature: {0}")]
    Incomplete(String),

    /// The signature the proxy calculated differs from the one provided.
    #[error("the request signature does not match")]
    Mismatch,
}

/// The `Authorization` header of a SigV4 request.
///
/// AWS documents the header as algorithm, `Credential`, `SignedHeaders` and
/// `Signature`:
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-authentication-methods.html>
///
/// The signature is checked by signing the request again with AWS's own
/// signer (`aws-sigv4`) and the caller's secret key, then comparing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    scope: CredentialScope,
    signed_headers: Vec<String>,
    signature: String,
    timestamp: SystemTime,
}

impl SignedRequest {
    /// Read the signature parts of a request. Presigned URLs (signature in
    /// the query string) are not supported.
    pub fn parse(request: &HttpRequest, scope: CredentialScope) -> Result<Self, SignatureError> {
        let incomplete = |what: &str| SignatureError::Incomplete(what.to_string());
        let header = request.header("authorization").ok_or_else(|| {
            incomplete("no Authorization header (presigned URLs are not supported)")
        })?;
        let part = |name: &str| {
            header
                .split([',', ' '])
                .find_map(|piece| piece.trim().strip_prefix(name))
        };
        let signed_headers: Vec<String> = part("SignedHeaders=")
            .ok_or_else(|| incomplete("no SignedHeaders"))?
            .split(';')
            .map(str::to_string)
            .collect();
        let signature = part("Signature=").ok_or_else(|| incomplete("no Signature"))?;

        let date = request
            .header("x-amz-date")
            .ok_or_else(|| incomplete("no X-Amz-Date header"))?;
        let timestamp = jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", date)
            .and_then(|civil| jiff::tz::Offset::UTC.to_timestamp(civil))
            .ok()
            .and_then(|timestamp| u64::try_from(timestamp.as_second()).ok())
            .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .ok_or_else(|| incomplete("X-Amz-Date is not YYYYMMDD'T'HHMMSS'Z'"))?;

        Ok(Self {
            scope,
            signed_headers,
            signature: signature.to_string(),
            timestamp,
        })
    }

    /// The credential scope the request was signed with.
    pub fn scope(&self) -> &CredentialScope {
        &self.scope
    }

    /// Give back the credential scope.
    pub fn into_scope(self) -> CredentialScope {
        self.scope
    }

    /// Check the signature against the secret access key.
    pub fn verify(
        &self,
        request: &HttpRequest,
        secret_access_key: &str,
    ) -> Result<(), SignatureError> {
        let expected = self.calculate(request, secret_access_key)?;
        if Self::constant_time_eq(expected.as_bytes(), self.signature.as_bytes()) {
            Ok(())
        } else {
            Err(SignatureError::Mismatch)
        }
    }

    /// Sign the request as the client would have.
    fn calculate(
        &self,
        request: &HttpRequest,
        secret_access_key: &str,
    ) -> Result<String, SignatureError> {
        let incomplete = |e: &dyn std::fmt::Display| SignatureError::Incomplete(e.to_string());
        let is_s3 = self.scope.service() == "s3";

        // Only the headers the client listed in SignedHeaders take part.
        let mut headers = Vec::new();
        for (name, value) in request.headers() {
            if self.signed_headers.iter().any(|signed| signed == name) {
                headers.push((name, value.to_str().map_err(|e| incomplete(&e))?));
            }
        }

        // S3 clients send the payload hash, or a marker such as
        // UNSIGNED-PAYLOAD, in x-amz-content-sha256 and sign that value.
        // When it is a hash, the body is hashed again here so a changed body
        // fails the check.
        let declared = request.header("x-amz-content-sha256");
        let body = match declared {
            Some(value) if !Self::is_sha256_hex(value) => {
                SignableBody::Precomputed(value.to_string())
            }
            _ => SignableBody::Bytes(request.body()),
        };

        // S3 signs the path as sent; other services normalize and encode it
        // a second time. These are the settings the AWS SDKs use.
        let mut settings = SigningSettings::default();
        settings.excluded_headers = None;
        settings.percent_encoding_mode = if is_s3 {
            PercentEncodingMode::Single
        } else {
            PercentEncodingMode::Double
        };
        settings.uri_path_normalization_mode = if is_s3 {
            UriPathNormalizationMode::Disabled
        } else {
            UriPathNormalizationMode::Enabled
        };

        let identity = Credentials::new(
            self.scope.access_key_id(),
            secret_access_key,
            None,
            None,
            "iam-analyzer-proxy",
        )
        .into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(self.scope.region())
            .name(self.scope.service())
            .time(self.timestamp)
            .settings(settings)
            .build()
            .map_err(|e| incomplete(&e))?
            .into();

        let target = match request.raw_query() {
            "" => request.path().to_string(),
            query => format!("{}?{query}", request.path()),
        };
        let signable =
            SignableRequest::new(request.method().as_str(), target, headers.into_iter(), body)
                .map_err(|e| incomplete(&e))?;
        let output = sign(signable, &params).map_err(|e| incomplete(&e))?;
        Ok(output.signature().to_string())
    }

    fn is_sha256_hex(value: &str) -> bool {
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Compare without stopping at the first difference.
    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    /// A DynamoDB request signed by `aws-sigv4` the way an SDK signs it.
    struct Signed {
        headers: Vec<(String, String)>,
    }

    impl Signed {
        const HOST: &str = "dynamodb.us-east-1.amazonaws.com";
        const BODY: &[u8] = br#"{"TableName":"orders"}"#;

        fn new() -> Self {
            let identity = Credentials::new(ACCESS_KEY, SECRET_KEY, None, None, "test").into();
            let params = v4::SigningParams::builder()
                .identity(&identity)
                .region("us-east-1")
                .name("dynamodb")
                .time(
                    SystemTime::UNIX_EPOCH
                        .checked_add(Duration::from_secs(1_800_000_000))
                        .unwrap(),
                )
                .settings(SigningSettings::default())
                .build()
                .unwrap()
                .into();
            let mut headers = vec![
                ("host".to_string(), Self::HOST.to_string()),
                (
                    "x-amz-target".to_string(),
                    "DynamoDB_20120810.GetItem".to_string(),
                ),
            ];
            let signable = SignableRequest::new(
                "POST",
                "/",
                headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
                SignableBody::Bytes(Self::BODY),
            )
            .unwrap();
            let (instructions, _) = sign(signable, &params).unwrap().into_parts();
            for (name, value) in instructions.headers() {
                headers.push((name.to_string(), value.to_string()));
            }
            Self { headers }
        }

        fn request(&self, target_header: &str, body: &[u8]) -> HttpRequest {
            let mut request = HttpRequest::new(Method::POST, Self::HOST, "/")
                .unwrap()
                .with_body(body.to_vec());
            // `HttpRequest::new` already set Host.
            for (name, value) in self.headers.iter().filter(|(name, _)| name != "host") {
                let value = if name == "x-amz-target" {
                    target_header
                } else {
                    value
                };
                request = request.with_header(name, value).unwrap();
            }
            request
        }

        #[expect(clippy::unwrap_in_result, reason = "test helper: the scope is valid")]
        fn verify(request: &HttpRequest, secret: &str) -> Result<(), SignatureError> {
            let scope = CredentialScope::from_request(request).unwrap();
            SignedRequest::parse(request, scope)?.verify(request, secret)
        }
    }

    #[test]
    fn accepts_a_request_signed_with_the_secret() {
        let signed = Signed::new();
        let request = signed.request("DynamoDB_20120810.GetItem", Signed::BODY);
        assert_eq!(Signed::verify(&request, SECRET_KEY), Ok(()));
    }

    #[test]
    fn rejects_another_secret() {
        let signed = Signed::new();
        let request = signed.request("DynamoDB_20120810.GetItem", Signed::BODY);
        assert_eq!(
            Signed::verify(&request, "other"),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn rejects_a_changed_body() {
        let signed = Signed::new();
        let request = signed.request("DynamoDB_20120810.GetItem", br#"{"TableName":"secrets"}"#);
        assert_eq!(
            Signed::verify(&request, SECRET_KEY),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn rejects_a_changed_signed_header() {
        let signed = Signed::new();
        let request = signed.request("DynamoDB_20120810.DeleteTable", Signed::BODY);
        assert_eq!(
            Signed::verify(&request, SECRET_KEY),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn missing_date_is_incomplete() {
        let request = HttpRequest::new(Method::GET, "s3.amazonaws.com", "/").unwrap().with_header(
            "authorization",
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, \
             SignedHeaders=host, Signature=00",
        ).unwrap();
        assert!(matches!(
            Signed::verify(&request, SECRET_KEY),
            Err(SignatureError::Incomplete(_))
        ));
    }
}
