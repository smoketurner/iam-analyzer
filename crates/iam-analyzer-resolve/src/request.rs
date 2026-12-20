//! A wire-level HTTP request, independent of any HTTP library.

use crate::error::ResolveError;

/// HTTP request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Head,
    Put,
    Post,
    Delete,
}

impl Method {
    /// Parse a method token such as `GET`. `None` for methods no supported
    /// operation uses.
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "GET" => Some(Self::Get),
            "HEAD" => Some(Self::Head),
            "PUT" => Some(Self::Put),
            "POST" => Some(Self::Post),
            "DELETE" => Some(Self::Delete),
            _ => None,
        }
    }

    /// The method token as sent on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Put => "PUT",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// A percent-encoded string as it appears in a URI or a form body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PercentEncoded<'a>(&'a str);

impl<'a> PercentEncoded<'a> {
    /// Wrap a still-encoded string.
    pub fn new(raw: &'a str) -> Self {
        Self(raw)
    }

    /// Decode `%XX` escapes. `+` is left as is, as in a URI path or query.
    pub fn decode(self) -> Result<String, ResolveError> {
        self.decode_with(false)
    }

    /// Decode `%XX` escapes and `+` as a space, as in an
    /// `application/x-www-form-urlencoded` body.
    pub fn decode_form(self) -> Result<String, ResolveError> {
        self.decode_with(true)
    }

    fn decode_with(self, plus_is_space: bool) -> Result<String, ResolveError> {
        let bytes = self.0.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' => {
                    let hex = bytes
                        .get(i + 1..i + 3)
                        .and_then(|pair| std::str::from_utf8(pair).ok())
                        .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                        .ok_or_else(|| {
                            ResolveError::malformed(format!("bad percent-encoding in '{}'", self.0))
                        })?;
                    out.push(hex);
                    i += 3;
                }
                b'+' if plus_is_space => {
                    out.push(b' ');
                    i += 1;
                }
                other => {
                    out.push(other);
                    i += 1;
                }
            }
        }
        String::from_utf8(out)
            .map_err(|_| ResolveError::malformed(format!("'{}' is not UTF-8 when decoded", self.0)))
    }
}

/// Decoded `name=value` pairs from a URI query string or a form body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parameters {
    pairs: Vec<(String, String)>,
}

impl Parameters {
    /// Parse a URI query string (without the leading `?`).
    pub fn from_query(raw: &str) -> Result<Self, ResolveError> {
        Self::parse(raw, false)
    }

    /// Parse an `application/x-www-form-urlencoded` body.
    pub fn from_form(raw: &str) -> Result<Self, ResolveError> {
        Self::parse(raw, true)
    }

    fn parse(raw: &str, form: bool) -> Result<Self, ResolveError> {
        let mut pairs = Vec::new();
        for part in raw.split('&').filter(|part| !part.is_empty()) {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let (name, value) = (PercentEncoded::new(name), PercentEncoded::new(value));
            pairs.push(if form {
                (name.decode_form()?, value.decode_form()?)
            } else {
                (name.decode()?, value.decode()?)
            });
        }
        // A repeated name is ambiguous: this parser and the service could
        // each pick a different occurrence, so the request is rejected.
        for (i, (name, _)) in pairs.iter().enumerate() {
            if pairs[..i].iter().any(|(earlier, _)| earlier == name) {
                return Err(ResolveError::malformed(format!(
                    "parameter '{name}' is repeated"
                )));
            }
        }
        Ok(Self { pairs })
    }

    /// The first value for `name`. Names are case-sensitive.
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
/// # Examples
///
/// ```
/// use iam_analyzer_resolve::{HttpRequest, Method};
///
/// let request = HttpRequest::new(Method::Get, "s3.us-east-1.amazonaws.com", "/my-bucket/a.txt?versionId=3")
///     .with_header("User-Agent", "example/1.0");
///
/// assert_eq!(request.path(), "/my-bucket/a.txt");
/// assert_eq!(request.raw_query(), "versionId=3");
/// assert_eq!(request.header("user-agent"), Some("example/1.0"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    method: Method,
    host: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    /// Create a request from its method, `Host` header value and request
    /// target (path plus optional `?query`, still percent-encoded).
    pub fn new(method: Method, host: impl Into<String>, target: &str) -> Self {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        Self {
            method,
            host: host.into().to_ascii_lowercase(),
            path: path.to_string(),
            query: query.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Add a header. Names are matched case-insensitively.
    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_ascii_lowercase(), value.into()));
        self
    }

    /// Set the request body.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// The request method.
    pub fn method(&self) -> Method {
        self.method
    }

    /// The `Host` header value, lowercased.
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
        &self.path
    }

    /// The still-encoded query string, without the leading `?`.
    pub fn raw_query(&self) -> &str {
        &self.query
    }

    /// The decoded query parameters.
    pub fn query(&self) -> Result<Parameters, ResolveError> {
        Parameters::from_query(&self.query)
    }

    /// The first value of a header, matched case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every header as `(lowercased name, value)`, in request order. A
    /// header sent twice appears twice.
    pub fn headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// The request body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The body parsed as a JSON object, as the awsJson protocols send it.
    pub(crate) fn json_body(
        &self,
    ) -> Result<serde_json::Map<String, serde_json::Value>, ResolveError> {
        if self.body.is_empty() {
            return Ok(serde_json::Map::new());
        }
        match serde_json::from_slice(&self.body) {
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
        assert_eq!(PercentEncoded::new("a%20b+c").decode().unwrap(), "a b+c");
        assert_eq!(
            PercentEncoded::new("a%20b+c").decode_form().unwrap(),
            "a b c"
        );
        assert_eq!(PercentEncoded::new("%E2%9C%93").decode().unwrap(), "✓");
        assert!(PercentEncoded::new("%zz").decode().is_err());
        assert!(PercentEncoded::new("%2").decode().is_err());
        assert!(PercentEncoded::new("%ff").decode().is_err());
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
    }

    #[test]
    fn host_port_stripping() {
        let r = HttpRequest::new(Method::Get, "LocalHost:4566", "/");
        assert_eq!(r.host(), "localhost:4566");
        assert_eq!(r.host_without_port(), "localhost");
        assert_eq!(r.raw_query(), "");
    }
}
