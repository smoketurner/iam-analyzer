//! AWS-shaped error responses for requests the proxy does not forward.

use std::sync::atomic::{AtomicU64, Ordering};

use http::{Response, StatusCode};
use iam_analyzer_resolve::{HttpRequest, Protocol, Service};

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

    /// awsQuery: `<ErrorResponse><Error><Type>Sender</Type><Code>...`
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-query-protocol.html>
    AwsQuery,
}

impl ErrorFormat {
    /// Pick the format a client of this request will parse. Without a known
    /// service, a request with `X-Amz-Target` gets JSON and any other gets
    /// S3-style XML.
    pub fn for_request(request: &HttpRequest, service: Option<Service>) -> Self {
        let has_target = request.header("x-amz-target").is_some();
        let protocols = service.map(Service::protocols).unwrap_or_default();
        if has_target {
            Self::AwsJson
        } else if protocols.contains(&Protocol::AwsQuery) {
            Self::AwsQuery
        } else {
            Self::S3Xml
        }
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
    fn code_and_status(self, format: ErrorFormat) -> (&'static str, StatusCode) {
        match (format, self) {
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
    fn request_id() -> String {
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
                ),
            ),
            ErrorFormat::AwsQuery => (
                "text/xml",
                format!(
                    "<?xml version=\"1.0\"?>\n<ErrorResponse><Error><Type>Sender</Type>\
                     <Code>{code}</Code><Message>{message}</Message></Error>\
                     <RequestId>{request_id}</RequestId></ErrorResponse>"
                ),
            ),
            ErrorFormat::AwsJson => (
                "application/x-amz-json-1.0",
                serde_json::json!({ "__type": code, "message": self.message }).to_string(),
            ),
        };
        Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, content_type)
            .header("x-amzn-requestid", &request_id)
            .header("x-amz-request-id", &request_id)
            .header("x-iam-analyzer-proxy", "rejected")
            .body(body.into_bytes())
            .expect("static header names and a generated request ID are valid")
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
