//! The AWS STS operations the proxy answers itself.
//!
//! `AssumeRole` is not forwarded: an upstream would judge the role's trust
//! policy against the credentials the proxy forwards with, not against the
//! real caller. The proxy evaluates it, issues the temporary credentials
//! and remembers the session (see [`crate::RoleSession`]).

use std::time::SystemTime;

use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response};
use iam_analyzer_resolve::{HttpRequest, Method, Parameters, ResolvedRequest};

use crate::rejection::Rejection;
use crate::role::Role;
use crate::session::RoleSession;

/// An STS operation the proxy answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StsOperation {
    /// `AssumeRole`.
    AssumeRole,
    /// `GetCallerIdentity`.
    GetCallerIdentity,
}

impl StsOperation {
    /// The signing name of AWS STS.
    pub const SIGNING_NAME: &'static str = "sts";

    /// The operation of a resolved STS request, or `None` for an STS
    /// operation the proxy does not answer. `resolved` must be a request
    /// to STS (see [`StsOperation::is_sts`]).
    pub fn of(resolved: &ResolvedRequest) -> Option<Self> {
        match resolved.operation().name() {
            "AssumeRole" => Some(Self::AssumeRole),
            "GetCallerIdentity" => Some(Self::GetCallerIdentity),
            _ => None,
        }
    }

    /// Whether a resolved request is to STS.
    pub fn is_sts(resolved: &ResolvedRequest) -> bool {
        resolved.operation().signing_name() == Self::SIGNING_NAME
    }
}

/// Why an `AssumeRole` request cannot be answered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AssumeRoleError {
    /// The request uses something the proxy does not model.
    #[error("{0}")]
    Unsupported(String),
    /// A parameter is missing or not valid.
    #[error("{0}")]
    Invalid(String),
}

/// The parameters of an `AssumeRole` request.
///
/// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssumeRoleRequest {
    /// `RoleArn`.
    pub role_arn: String,
    /// `RoleSessionName`.
    pub role_session_name: String,
    /// `DurationSeconds`.
    pub duration_seconds: Option<u64>,
    /// `Policy`: the inline session policy, as JSON.
    pub policy: Option<String>,
    /// `PolicyArns.member.N.arn`: the managed session policies.
    pub policy_arns: Vec<String>,
}

impl AssumeRoleRequest {
    /// The shortest session.
    ///
    /// > The value specified can range from 900 seconds (15 minutes) up to
    /// > the maximum session duration set for the role.
    const MIN_DURATION: u64 = 900;

    /// The longest session when the caller is itself a role session.
    ///
    /// > Role chaining limits your AWS CLI or AWS API role session to a
    /// > maximum of one hour. ... if you assume a role using role chaining
    /// > and provide a DurationSeconds parameter value greater than one
    /// > hour, the operation fails.
    const MAX_CHAINED_DURATION: u64 = 3600;

    /// Read the parameters of a request: the form body of a POST, or the
    /// query string. A parameter the proxy does not model is an error,
    /// because it would change what the session may do: session tags,
    /// `SourceIdentity`, MFA and context providers.
    pub fn parse(request: &HttpRequest) -> Result<Self, AssumeRoleError> {
        let parameters = if request.method() == Method::POST {
            Parameters::from_form(request.body())
        } else {
            request.query()
        }
        .map_err(|e| AssumeRoleError::Invalid(e.to_string()))?;

        let mut policy_arns = Vec::new();
        for name in parameters.names() {
            let is_policy_arn = name
                .strip_prefix("PolicyArns.member.")
                .and_then(|rest| rest.strip_suffix(".arn"))
                .is_some_and(|index| index.parse::<u32>().is_ok());
            if is_policy_arn {
                policy_arns.extend(parameters.get(name).map(str::to_string));
            } else if !Self::KNOWN.contains(&name) {
                return Err(AssumeRoleError::Unsupported(format!(
                    "the AssumeRole parameter {name} is not supported by iam-analyzer-proxy"
                )));
            }
        }
        let required = |name: &str| {
            parameters
                .get(name)
                .map(str::to_string)
                .ok_or_else(|| AssumeRoleError::Invalid(format!("AssumeRole needs {name}")))
        };
        let duration_seconds = parameters
            .get("DurationSeconds")
            .map(|seconds| {
                seconds.parse().map_err(|_| {
                    AssumeRoleError::Invalid(format!("DurationSeconds '{seconds}' is not a number"))
                })
            })
            .transpose()?;
        let request = Self {
            role_arn: required("RoleArn")?,
            role_session_name: required("RoleSessionName")?,
            duration_seconds,
            policy: parameters.get("Policy").map(str::to_string),
            policy_arns,
        };
        request.check_session_name()?;
        Ok(request)
    }

    const KNOWN: [&'static str; 7] = [
        "Action",
        "Version",
        "RoleArn",
        "RoleSessionName",
        "DurationSeconds",
        "ExternalId",
        "Policy",
    ];

    /// `RoleSessionName`:
    ///
    /// > The regex used to validate this parameter is a string of
    /// > characters consisting of upper- and lower-case alphanumeric
    /// > characters with no spaces. You can also include underscores or any
    /// > of the following characters: +=,.@-
    ///
    /// > Length Constraints: Minimum length of 2. Maximum length of 64.
    fn check_session_name(&self) -> Result<(), AssumeRoleError> {
        let name = &self.role_session_name;
        let valid = (2..=64).contains(&name.len())
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_+=,.@-".contains(c));
        match valid {
            true => Ok(()),
            false => Err(AssumeRoleError::Invalid(format!(
                "RoleSessionName '{name}' must be 2 to 64 characters of letters, digits and _+=,.@-"
            ))),
        }
    }

    /// How long the session lasts, in seconds, for a role whose longest
    /// session is `role_maximum`. `chained` says the caller is itself a
    /// role session.
    pub fn duration(&self, role_maximum: u64, chained: bool) -> Result<u64, AssumeRoleError> {
        let Some(requested) = self.duration_seconds else {
            return Ok(Role::DEFAULT_SESSION_DURATION.min(role_maximum));
        };
        let maximum = match chained {
            true => role_maximum.min(Self::MAX_CHAINED_DURATION),
            false => role_maximum,
        };
        if (Self::MIN_DURATION..=maximum).contains(&requested) {
            Ok(requested)
        } else {
            Err(AssumeRoleError::Invalid(format!(
                "DurationSeconds {requested} is outside {} to {maximum}, the range this role \
                 session allows",
                Self::MIN_DURATION
            )))
        }
    }
}

/// A successful STS response, in the query protocol's XML.
#[derive(Debug, Clone, Copy)]
pub struct StsResponse;

impl StsResponse {
    const NAMESPACE: &'static str = "https://sts.amazonaws.com/doc/2011-06-15/";

    /// Text made safe for an XML element.
    fn escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    fn respond(operation: &str, result: String) -> Response<Vec<u8>> {
        let request_id = Rejection::request_id();
        let body = format!(
            "<{operation}Response xmlns=\"{}\"><{operation}Result>{result}</{operation}Result>\
             <ResponseMetadata><RequestId>{request_id}</RequestId></ResponseMetadata>\
             </{operation}Response>",
            Self::NAMESPACE
        );
        let mut response = Response::new(body.into_bytes());
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        if let Ok(request_id) = HeaderValue::try_from(request_id) {
            headers.insert("x-amzn-requestid", request_id);
        }
        headers.insert("x-iam-analyzer-proxy", HeaderValue::from_static("answered"));
        response
    }

    /// The response to `AssumeRole`, shaped like the API reference's
    /// sample response:
    ///
    /// ```xml
    /// <AssumeRoleResult>
    ///   <AssumedRoleUser>
    ///     <Arn>arn:aws:sts::123456789012:assumed-role/demo/TestAR</Arn>
    ///     <AssumedRoleId>ARO123EXAMPLE123:TestAR</AssumedRoleId>
    ///   </AssumedRoleUser>
    ///   <Credentials>
    ///     <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
    ///     <SecretAccessKey>...</SecretAccessKey>
    ///     <SessionToken>...</SessionToken>
    ///     <Expiration>2019-11-09T13:34:41Z</Expiration>
    ///   </Credentials>
    /// </AssumeRoleResult>
    /// ```
    ///
    /// <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html>
    pub fn assume_role(session: &RoleSession) -> Response<Vec<u8>> {
        let expiration = session
            .expiration()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
            .map_or_default(|timestamp| timestamp.strftime("%Y-%m-%dT%H:%M:%SZ").to_string());
        Self::respond(
            "AssumeRole",
            format!(
                "<AssumedRoleUser><Arn>{}</Arn><AssumedRoleId>{}</AssumedRoleId></AssumedRoleUser>\
                 <Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey>\
                 <SessionToken>{}</SessionToken><Expiration>{expiration}</Expiration></Credentials>",
                Self::escape(session.arn()),
                Self::escape(session.user_id()),
                session.access_key_id(),
                session.secret_access_key(),
                session.session_token(),
            ),
        )
    }

    /// The response to `GetCallerIdentity`, shaped like the API
    /// reference's sample response:
    ///
    /// ```xml
    /// <GetCallerIdentityResult>
    ///   <Arn>arn:aws:iam::123456789012:user/Alice</Arn>
    ///   <UserId>AIDACKCEVSQ6C2EXAMPLE</UserId>
    ///   <Account>123456789012</Account>
    /// </GetCallerIdentityResult>
    /// ```
    ///
    /// <https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html>
    pub fn caller_identity(arn: &str, user_id: &str, account: &str) -> Response<Vec<u8>> {
        Self::respond(
            "GetCallerIdentity",
            format!(
                "<Arn>{}</Arn><UserId>{}</UserId><Account>{}</Account>",
                Self::escape(arn),
                Self::escape(user_id),
                Self::escape(account)
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(body: &str) -> HttpRequest {
        HttpRequest::new(Method::POST, "sts.amazonaws.com", "/")
            .unwrap()
            .with_body(body)
    }

    #[test]
    fn the_parameters_are_read_from_the_form() {
        let parsed = AssumeRoleRequest::parse(&request(
            "Action=AssumeRole&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fdemo\
             &RoleSessionName=testAR&DurationSeconds=1800&ExternalId=123ABC&Policy=%7B%7D\
             &PolicyArns.member.1.arn=arn%3Aaws%3Aiam%3A%3A123456789012%3Apolicy%2Fp1",
        ))
        .unwrap();
        assert_eq!(parsed.role_arn, "arn:aws:iam::123456789012:role/demo");
        assert_eq!(parsed.role_session_name, "testAR");
        assert_eq!(parsed.duration_seconds, Some(1800));
        assert_eq!(parsed.policy.as_deref(), Some("{}"));
        assert_eq!(parsed.policy_arns, ["arn:aws:iam::123456789012:policy/p1"]);
    }

    #[test]
    fn parameters_the_proxy_does_not_model_are_refused() {
        for extra in [
            "Tags.member.1.Key=Project&Tags.member.1.Value=x",
            "SourceIdentity=Alice",
            "SerialNumber=arn%3Aaws%3Aiam%3A%3A123456789012%3Amfa%2Fa&TokenCode=123456",
            "TransitiveTagKeys.member.1=Project",
        ] {
            let body = format!("Action=AssumeRole&RoleArn=a&RoleSessionName=ab&{extra}");
            let error = AssumeRoleRequest::parse(&request(&body)).unwrap_err();
            assert!(matches!(error, AssumeRoleError::Unsupported(_)), "{error}");
        }
    }

    #[test]
    fn required_parameters_and_the_session_name_are_checked() {
        assert!(
            AssumeRoleRequest::parse(&request("Action=AssumeRole&RoleSessionName=ab")).is_err()
        );
        assert!(AssumeRoleRequest::parse(&request("Action=AssumeRole&RoleArn=a")).is_err());
        for name in ["a", "has%20space", "slash%2Fname", &"x".repeat(65)] {
            let body = format!("Action=AssumeRole&RoleArn=a&RoleSessionName={name}");
            assert!(AssumeRoleRequest::parse(&request(&body)).is_err(), "{name}");
        }
    }

    #[test]
    fn the_duration_stays_within_what_the_role_allows() {
        let with = |seconds: Option<u64>| AssumeRoleRequest {
            role_arn: String::new(),
            role_session_name: "ab".to_string(),
            duration_seconds: seconds,
            policy: None,
            policy_arns: Vec::new(),
        };
        assert_eq!(with(None).duration(7200, false), Ok(3600));
        assert_eq!(with(Some(900)).duration(3600, false), Ok(900));
        assert_eq!(with(Some(7200)).duration(7200, false), Ok(7200));
        assert!(with(Some(899)).duration(3600, false).is_err());
        assert!(with(Some(3601)).duration(3600, false).is_err());
        // Role chaining caps the session at one hour.
        assert!(with(Some(7200)).duration(7200, true).is_err());
        assert_eq!(with(Some(3600)).duration(7200, true), Ok(3600));
    }

    #[test]
    fn the_caller_identity_response_names_the_caller() {
        let response = StsResponse::caller_identity(
            "arn:aws:iam::123456789012:user/alice",
            "AIDAEXAMPLE",
            "123456789012",
        );
        let body = String::from_utf8(response.into_body()).unwrap();
        assert!(body.contains("<Arn>arn:aws:iam::123456789012:user/alice</Arn>"));
        assert!(body.contains("<UserId>AIDAEXAMPLE</UserId>"));
        assert!(body.contains("<Account>123456789012</Account>"));
    }
}
