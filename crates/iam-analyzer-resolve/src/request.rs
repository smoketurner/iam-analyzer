//! A wire-level HTTP request, built on the `http` crate's types.

use http::header::{HOST, HeaderName, HeaderValue};
use percent_encoding::percent_decode_str;

use crate::error::ResolveError;

pub use http::Method;

/// Decoded `name=value` pairs from a URI query string or a form body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parameters {
    pairs: Vec<(String, String)>,
}

impl Parameters {
    /// Parse a URI query string (without the leading `?`). `%XX` escapes are
    /// decoded; `+` is left as is.
    pub fn from_query(raw: &str) -> Result<Self, ResolveError> {
        let mut pairs = Vec::new();
        for part in raw.split('&').filter(|part| !part.is_empty()) {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((Self::decode(name)?, Self::decode(value)?));
        }
        Self::without_repeats(pairs)
    }

    /// Parse an `application/x-www-form-urlencoded` body, in which `+` is a
    /// space.
    pub fn from_form(raw: &[u8]) -> Result<Self, ResolveError> {
        if std::str::from_utf8(raw).is_err() {
            return Err(ResolveError::malformed("form body is not UTF-8"));
        }
        let pairs = url::form_urlencoded::parse(raw)
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        Self::without_repeats(pairs)
    }

    /// Percent-decode one component of a URI path or query.
    pub fn decode(raw: &str) -> Result<String, ResolveError> {
        percent_decode_str(raw)
            .decode_utf8()
            .map(|decoded| decoded.into_owned())
            .map_err(|_| ResolveError::malformed(format!("'{raw}' is not UTF-8 when decoded")))
    }

    /// A repeated name is ambiguous: this parser and the service could each
    /// pick a different occurrence, so the request is rejected.
    fn without_repeats(pairs: Vec<(String, String)>) -> Result<Self, ResolveError> {
        for (i, (name, _)) in pairs.iter().enumerate() {
            if pairs[..i].iter().any(|(earlier, _)| earlier == name) {
                return Err(ResolveError::malformed(format!(
                    "parameter '{name}' is repeated"
                )));
            }
        }
        Ok(Self { pairs })
    }

    /// The value for `name`. Names are case-sensitive.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// True if `name` is present, with or without a value.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Every parameter name, in request order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.pairs.iter().map(|(n, _)| n.as_str())
    }
}

/// An HTTP request as received on the wire.
///
/// It wraps an [`http::Request`], so a server built on `http` (hyper, axum)
/// converts with `HttpRequest::from(request)`. The body is only read for the
/// JSON and query protocols; an S3 request can be passed with an empty body.
///
/// # Examples
///
/// ```
/// use iam_analyzer_resolve::{HttpRequest, Method};
///
/// let request = HttpRequest::new(Method::GET, "s3.us-east-1.amazonaws.com", "/my-bucket/a.txt?versionId=3")
///     .with_header("User-Agent", "example/1.0");
///
/// assert_eq!(request.path(), "/my-bucket/a.txt");
/// assert_eq!(request.raw_query(), "versionId=3");
/// assert_eq!(request.header("user-agent"), Some("example/1.0"));
///
/// let from_http = HttpRequest::from(
///     http::Request::builder()
///         .uri("https://s3.us-east-1.amazonaws.com/my-bucket/a.txt")
///         .body(Vec::new())
///         .unwrap(),
/// );
/// assert_eq!(from_http.host(), "s3.us-east-1.amazonaws.com");
/// ```
#[derive(Debug, Clone)]
pub struct HttpRequest {
    inner: http::Request<Vec<u8>>,
    host: String,
}

impl From<http::Request<Vec<u8>>> for HttpRequest {
    /// The host is the `Host` header, or else the URI's authority (as in
    /// HTTP/2).
    fn from(inner: http::Request<Vec<u8>>) -> Self {
        let host = inner
            .headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .or_else(|| inner.uri().authority().map(|authority| authority.as_str()))
            .unwrap_or_default()
            .to_ascii_lowercase();
        Self { inner, host }
    }
}

impl HttpRequest {
    /// Create a request from its method, `Host` header value and request
    /// target (path plus optional `?query`, still percent-encoded).
    ///
    /// This and [`with_header`](Self::with_header) are conveniences for
    /// tests and examples. A server should convert the `http::Request` it
    /// already has.
    ///
    /// # Panics
    ///
    /// If `host` is not a valid header value or `target` is not a valid
    /// request target.
    pub fn new(method: Method, host: &str, target: &str) -> Self {
        let inner = http::Request::builder()
            .method(method)
            .uri(target)
            .header(HOST, host)
            .body(Vec::new())
            .expect("valid host and request target");
        Self::from(inner)
    }

    /// Add a header.
    ///
    /// # Panics
    ///
    /// If `name` or `value` is not valid in an HTTP header.
    pub fn with_header(mut self, name: &str, value: impl AsRef<str>) -> Self {
        let name = HeaderName::try_from(name).expect("valid header name");
        let value = HeaderValue::try_from(value.as_ref()).expect("valid header value");
        self.inner.headers_mut().append(name, value);
        self
    }

    /// Set the request body.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        *self.inner.body_mut() = body.into();
        self
    }

    /// The wrapped request.
    pub fn as_http(&self) -> &http::Request<Vec<u8>> {
        &self.inner
    }

    /// Unwrap the request, for example to forward it.
    pub fn into_http(self) -> http::Request<Vec<u8>> {
        self.inner
    }

    /// The request method.
    pub fn method(&self) -> &Method {
        self.inner.method()
    }

    /// The host the request was sent to, lowercased.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The host without a trailing `:port`.
    pub fn host_without_port(&self) -> &str {
        match self.host.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                name
            }
            _ => &self.host,
        }
    }

    /// The still-encoded request path.
    pub fn path(&self) -> &str {
        self.inner.uri().path()
    }

    /// The still-encoded query string, without the leading `?`.
    pub fn raw_query(&self) -> &str {
        self.inner.uri().query().unwrap_or_default()
    }

    /// The decoded query parameters.
    pub fn query(&self) -> Result<Parameters, ResolveError> {
        Parameters::from_query(self.raw_query())
    }

    /// The first value of a header, if it is visible ASCII.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.inner.headers().get(name)?.to_str().ok()
    }

    /// Every header as `(lowercased name, value)`. A header sent twice
    /// appears twice.
    pub fn headers(&self) -> impl Iterator<Item = (&str, &HeaderValue)> {
        self.inner
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// The request body.
    pub fn body(&self) -> &[u8] {
        self.inner.body()
    }

    /// The body parsed as a JSON object, as the awsJson protocols send it.
    pub(crate) fn json_body(
        &self,
    ) -> Result<serde_json::Map<String, serde_json::Value>, ResolveError> {
        if self.body().is_empty() {
            return Ok(serde_json::Map::new());
        }
        match serde_json::from_slice(self.body()) {
            Ok(serde_json::Value::Object(map)) => Ok(map),
            Ok(_) => Err(ResolveError::malformed("request body is not a JSON object")),
            Err(e) => Err(ResolveError::malformed(format!(
                "request body is not JSON: {e}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding() {
        assert_eq!(Parameters::decode("a%20b+c").unwrap(), "a b+c");
        assert_eq!(Parameters::decode("%E2%9C%93").unwrap(), "✓");
        assert!(Parameters::decode("%ff").is_err());
    }

    #[test]
    fn parameters() {
        let p = Parameters::from_query("list-type=2&prefix=a%2Fb&acl").unwrap();
        assert_eq!(p.get("list-type"), Some("2"));
        assert_eq!(p.get("prefix"), Some("a/b"));
        assert_eq!(p.get("acl"), Some(""));
        assert!(!p.contains("Prefix"));
        assert_eq!(
            p.names().collect::<Vec<_>>(),
            ["list-type", "prefix", "acl"]
        );
        assert!(Parameters::from_query("list-type=2&list-type=3").is_err());

        let form = Parameters::from_form(b"Action=SendMessage&MessageBody=a+b%21").unwrap();
        assert_eq!(form.get("MessageBody"), Some("a b!"));
        assert!(Parameters::from_form(b"Action=A&Action=B").is_err());
        assert!(Parameters::from_form(b"Action=\xff").is_err());
    }

    #[test]
    fn host_comes_from_the_header_or_the_uri() {
        let r = HttpRequest::new(Method::GET, "LocalHost:4566", "/");
        assert_eq!(r.host(), "localhost:4566");
        assert_eq!(r.host_without_port(), "localhost");
        assert_eq!(r.raw_query(), "");

        let absolute = http::Request::builder()
            .uri("http://My-Bucket.localhost:4566/k?versionId=1")
            .body(Vec::new())
            .unwrap();
        let r = HttpRequest::from(absolute);
        assert_eq!(r.host(), "my-bucket.localhost:4566");
        assert_eq!(r.path(), "/k");
        assert_eq!(r.raw_query(), "versionId=1");
    }

    #[test]
    fn repeated_headers_are_all_visible() {
        let r = HttpRequest::new(Method::PUT, "h", "/")
            .with_header("x-amz-acl", "private")
            .with_header("X-Amz-Acl", "public-read");
        let values: Vec<_> = r
            .headers()
            .filter(|(name, _)| *name == "x-amz-acl")
            .map(|(_, value)| value.to_str().unwrap())
            .collect();
        assert_eq!(values, ["private", "public-read"]);
    }
}
