//! AWS-shaped error responses for requests the proxy does not forward.

use std::sync::atomic::{AtomicU64, Ordering};

use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response, StatusCode};
use iam_analyzer_resolve::{Catalog, HttpRequest, Protocol};

/// How an error is written on the wire, which follows the request's
/// protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorFormat {
    /// restXml with `noErrorWrapping`, as Amazon S3 declares:
    ///
    /// > The noErrorWrapping setting of the restXml protocol trait disables
    /// > using this additional nested XML element as the root node.
    /// > `<Error><Type>Sender</Type><Code>InvalidGreeting</Code>...`
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-restxml-protocol.html>
    S3Xml,

    /// awsJson1_0. The error is named in `__type`:
    ///
    /// > The value of this component SHOULD contain only the shape name of
    /// > the error's Shape ID.
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-json-1_0-protocol.html>
    AwsJson,

    /// awsQuery, and restXml without `noErrorWrapping`:
    /// `<ErrorResponse><Error><Type>Sender</Type><Code>...`
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-query-protocol.html>
    AwsQuery,

    /// restJson1. The error is named in a header:
    ///
    /// > New server-side protocol implementations MUST use a header field
    /// > named X-Amzn-Errortype.
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-restjson1-protocol.html>
    RestJson,

    /// rpcv2Cbor. The body is a CBOR map:
    ///
    /// > Error responses in the rpcv2Cbor protocol MUST be serialized
    /// > identically to standard responses with one additional component to
    /// > distinguish which error is contained: a body field named __type.
    ///
    /// > Every response for the rpcv2Cbor protocol MUST contain a
    /// > Smithy-Protocol header with the value of rpc-v2-cbor.
    ///
    /// <https://smithy.io/2.0/additional-specs/protocols/smithy-rpc-v2-cbor.html>
    RpcV2Cbor,
}

impl ErrorFormat {
    /// Pick the format a client of this request will parse, from the
    /// request and the protocols of the service it is signed for. A service
    /// the catalog does not know gets JSON if the request has
    /// `X-Amz-Target` and S3-style XML otherwise.
    pub fn for_request(request: &HttpRequest, signing_name: Option<&str>) -> Self {
        let protocol = signing_name
            .and_then(|name| Protocol::of_request(Catalog::builtin().ok()?, request, name));
        match protocol {
            Some(Protocol::AwsJson1_0 | Protocol::AwsJson1_1) => Self::AwsJson,
            Some(Protocol::RpcV2Cbor) => Self::RpcV2Cbor,
            Some(Protocol::RestJson1) => Self::RestJson,
            Some(Protocol::AwsQuery | Protocol::Ec2Query) => Self::AwsQuery,
            // Amazon S3 is the one restXml service that does not wrap its
            // errors.
            Some(Protocol::RestXml) if signing_name != Some("s3") => Self::AwsQuery,
            Some(Protocol::RestXml) => Self::S3Xml,
            None if request.header("x-amz-target").is_some() => Self::AwsJson,
            None => Self::S3Xml,
        }
    }

    /// A CBOR map of text keys to text values (RFC 8949 major types 5
    /// and 3).
    fn cbor_map(entries: &[(&str, &str)]) -> Vec<u8> {
        let head = |major: u8, length: usize| -> Vec<u8> {
            let major = major << 5;
            if let Ok(length) = u8::try_from(length) {
                match length {
                    0..=23 => vec![major | length],
                    24..=u8::MAX => vec![major | 24, length],
                }
            } else if let Ok(length) = u16::try_from(length) {
                [&[major | 25], length.to_be_bytes().as_slice()].concat()
            } else {
                // Text of 4 GiB does not occur; it would be cut short here.
                let length = u32::try_from(length).unwrap_or(u32::MAX);
                [&[major | 26], length.to_be_bytes().as_slice()].concat()
            }
        };
        let mut bytes = head(5, entries.len());
        for text in entries.iter().flat_map(|(key, value)| [key, value]) {
            bytes.extend(head(3, text.len()));
            bytes.extend(text.as_bytes());
        }
        bytes
    }
}

/// Why a request was not forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionKind {
    /// IAM policy evaluation denied the request.
    AccessDenied,
    /// The access key is not in the configuration.
    UnknownAccessKey,
    /// The signature is missing a part or does not match.
    InvalidSignature,
    /// The resolver could not tell what the request needs, so it cannot be
    /// authorized. This is the proxy failing closed, not an AWS behavior.
    CannotAuthorize,
    /// The temporary credentials of a role session have expired.
    ExpiredToken,
    /// A session policy passed to `AssumeRole` is not a valid policy.
    MalformedPolicyDocument,
    /// A parameter of a request the proxy answers itself is not valid.
    InvalidParameter,
}

impl RejectionKind {
    /// The error code and HTTP status for a service.
    ///
    /// Amazon S3 codes and statuses are from the `Error` data type's code
    /// list (`AccessDenied`, `InvalidAccessKeyId` and `SignatureDoesNotMatch`
    /// are 403 Forbidden; `NotImplemented` is 501):
    /// <https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html>
    ///
    /// DynamoDB lists `AccessDeniedException` and
    /// `UnrecognizedClientException` ("The Access Key ID or security token is
    /// invalid. The request signature is incorrect.") under HTTP status 400:
    /// <https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.Errors.html>
    ///
    /// SQS common errors list `AccessDeniedException` (400) and
    /// `InvalidClientTokenId` (403). They name no code for a signature that
    /// does not match, so `AccessDeniedException` is used for it:
    /// <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/CommonErrors.html>
    ///
    /// Expired temporary credentials are `ExpiredToken` in Amazon S3 ("The
    /// provided token has expired.", 400 Bad Request, same list). The other
    /// services' lists name no code for them, so the code for an invalid
    /// access key or security token is used.
    ///
    /// AssumeRole lists `MalformedPolicyDocument` ("The request was rejected
    /// because the policy document was malformed.", HTTP Status Code: 400):
    /// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
    /// It names no code for an invalid parameter; `ValidationError` is the
    /// proxy's own choice.
    fn code_and_status(self, format: ErrorFormat) -> (&'static str, StatusCode) {
        match (format, self) {
            (_, Self::MalformedPolicyDocument) => {
                ("MalformedPolicyDocument", StatusCode::BAD_REQUEST)
            }
            (_, Self::InvalidParameter) => ("ValidationError", StatusCode::BAD_REQUEST),
            (ErrorFormat::S3Xml, Self::ExpiredToken) => ("ExpiredToken", StatusCode::BAD_REQUEST),
            (_, Self::ExpiredToken) => Self::UnknownAccessKey.code_and_status(format),
            (ErrorFormat::S3Xml, Self::AccessDenied) => ("AccessDenied", StatusCode::FORBIDDEN),
            (ErrorFormat::S3Xml, Self::UnknownAccessKey) => {
                ("InvalidAccessKeyId", StatusCode::FORBIDDEN)
            }
            (ErrorFormat::S3Xml, Self::InvalidSignature) => {
                ("SignatureDoesNotMatch", StatusCode::FORBIDDEN)
            }
            (ErrorFormat::S3Xml, Self::CannotAuthorize) => {
                ("NotImplemented", StatusCode::NOT_IMPLEMENTED)
            }
            (ErrorFormat::AwsQuery, Self::UnknownAccessKey) => {
                ("InvalidClientTokenId", StatusCode::FORBIDDEN)
            }
            (ErrorFormat::AwsJson, Self::UnknownAccessKey | Self::InvalidSignature) => {
                ("UnrecognizedClientException", StatusCode::BAD_REQUEST)
            }
            (ErrorFormat::AwsJson | ErrorFormat::AwsQuery, _) => {
                ("AccessDeniedException", StatusCode::BAD_REQUEST)
            }
            // The proxy's own choice: these protocols span hundreds of
            // services with no common documented error list, and 403
            // `AccessDeniedException` is what SDKs surface as access denied.
            (ErrorFormat::RestJson | ErrorFormat::RpcV2Cbor, _) => {
                ("AccessDeniedException", StatusCode::FORBIDDEN)
            }
        }
    }
}

/// A request the proxy answers itself instead of forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    kind: RejectionKind,
    format: ErrorFormat,
    message: String,
}

impl Rejection {
    /// A rejection with a human-readable message.
    pub fn new(kind: RejectionKind, format: ErrorFormat, message: impl Into<String>) -> Self {
        Self {
            kind,
            format,
            message: message.into(),
        }
    }

    /// Why the request was rejected.
    pub fn kind(&self) -> RejectionKind {
        self.kind
    }

    /// The message sent to the client.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The error code sent to the client.
    pub fn code(&self) -> &'static str {
        self.kind.code_and_status(self.format).0
    }

    /// A request ID unique within this process.
    pub(crate) fn request_id() -> String {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        format!(
            "iam-analyzer-proxy-{:012}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn xml_escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    /// The HTTP response for this rejection. Every response carries
    /// `x-iam-analyzer-proxy: rejected` so it can be told apart from an
    /// error returned by the upstream endpoint.
    pub fn into_response(self) -> Response<Vec<u8>> {
        let (code, status) = self.kind.code_and_status(self.format);
        let request_id = Self::request_id();
        let message = Self::xml_escape(&self.message);
        let (content_type, body) = match self.format {
            ErrorFormat::S3Xml => (
                "application/xml",
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code>\
                     <Message>{message}</Message><RequestId>{request_id}</RequestId></Error>"
                )
                .into_bytes(),
            ),
            ErrorFormat::AwsQuery => (
                "text/xml",
                format!(
                    "<?xml version=\"1.0\"?>\n<ErrorResponse><Error><Type>Sender</Type>\
                     <Code>{code}</Code><Message>{message}</Message></Error>\
                     <RequestId>{request_id}</RequestId></ErrorResponse>"
                )
                .into_bytes(),
            ),
            ErrorFormat::AwsJson => (
                "application/x-amz-json-1.0",
                serde_json::json!({ "__type": code, "message": self.message })
                    .to_string()
                    .into_bytes(),
            ),
            ErrorFormat::RestJson => (
                "application/json",
                serde_json::json!({ "message": self.message })
                    .to_string()
                    .into_bytes(),
            ),
            // The absolute Shape ID of an error belongs to the service's
            // model; the proxy's own namespace is used, so clients fall
            // back to the status code.
            ErrorFormat::RpcV2Cbor => (
                "application/cbor",
                ErrorFormat::cbor_map(&[
                    ("__type", &format!("iam.analyzer.proxy#{code}")),
                    ("message", &self.message),
                ]),
            ),
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        let headers = response.headers_mut();
        if self.format == ErrorFormat::RpcV2Cbor {
            headers.insert("smithy-protocol", HeaderValue::from_static("rpc-v2-cbor"));
        }
        if self.format == ErrorFormat::RestJson {
            headers.insert("x-amzn-errortype", HeaderValue::from_static(code));
        }
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        if let Ok(request_id) = HeaderValue::try_from(request_id) {
            headers.insert("x-amzn-requestid", request_id.clone());
            headers.insert("x-amz-request-id", request_id);
        }
        headers.insert("x-iam-analyzer-proxy", HeaderValue::from_static("rejected"));
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_access_denied_is_403_xml() {
        let rejection =
            Rejection::new(RejectionKind::AccessDenied, ErrorFormat::S3Xml, "a <b> & c");
        let response = rejection.into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = String::from_utf8(response.into_body()).unwrap();
        assert!(body.contains("<Error><Code>AccessDenied</Code>"));
        assert!(body.contains("<Message>a &lt;b&gt; &amp; c</Message>"));
    }

    #[test]
    fn json_access_denied_is_400_with_type() {
        let response = Rejection::new(
            RejectionKind::AccessDenied,
            ErrorFormat::AwsJson,
            "no \"quotes\" lost",
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()["content-type"],
            "application/x-amz-json-1.0"
        );
        let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["__type"], "AccessDeniedException");
        assert_eq!(body["message"], "no \"quotes\" lost");
    }

    #[test]
    fn codes_per_format() {
        let code = |kind, format| Rejection::new(kind, format, "").code();
        assert_eq!(
            code(RejectionKind::UnknownAccessKey, ErrorFormat::S3Xml),
            "InvalidAccessKeyId"
        );
        assert_eq!(
            code(RejectionKind::InvalidSignature, ErrorFormat::S3Xml),
            "SignatureDoesNotMatch"
        );
        assert_eq!(
            code(RejectionKind::CannotAuthorize, ErrorFormat::S3Xml),
            "NotImplemented"
        );
        assert_eq!(
            code(RejectionKind::UnknownAccessKey, ErrorFormat::AwsJson),
            "UnrecognizedClientException"
        );
        assert_eq!(
            code(RejectionKind::UnknownAccessKey, ErrorFormat::AwsQuery),
            "InvalidClientTokenId"
        );
        assert_eq!(
            code(RejectionKind::InvalidSignature, ErrorFormat::AwsQuery),
            "AccessDeniedException"
        );
        assert_eq!(
            code(RejectionKind::CannotAuthorize, ErrorFormat::AwsJson),
            "AccessDeniedException"
        );
    }
}
