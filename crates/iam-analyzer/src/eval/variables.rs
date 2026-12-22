//! Policy variable resolution.
//!
//! Substitutes policy variables like `${aws:username}` with values from the request context.
//!
//! Supported variables:
//! - `${aws:username}` - Principal's username
//! - `${aws:userid}` - Principal's unique ID
//! - `${aws:PrincipalAccount}` - Principal's AWS account ID
//! - `${aws:PrincipalArn}` - Principal's ARN
//! - `${aws:PrincipalTag/tag-key}` - Tag values from principal
//! - `${aws:RequestTag/tag-key}` - Tags in the request
//! - `${aws:ResourceTag/tag-key}` - Tags on the resource
//! - `${aws:CurrentTime}` - Current date/time (ISO 8601)
//! - `${aws:EpochTime}` - Current time as epoch seconds
//! - `${aws:SourceIp}` - Requester's IP address
//! - `${aws:SecureTransport}` - Whether HTTPS was used
//! - `${s3:prefix}` - S3-specific prefix variable
//! - And other context keys
//!
//! Special characters, for where a literal character would otherwise be read
//! as a wildcard or as the start of a variable:
//! - `${*}` - a literal `*`
//! - `${?}` - a literal `?`
//! - `${$}` - a literal `$`
//!
//! A variable can carry a default value, used when its key has no value in the
//! request: `${aws:PrincipalTag/team, 'company-wide'}`.

use super::condition_eval::PolicyValue;
use super::context::RequestContext;
use super::principal::PrincipalArn;
use crate::arn::pattern::Glob;

/// One piece of a policy string, as split by [`Segment::parse`].
#[derive(Debug, PartialEq, Eq)]
enum Segment<'a> {
    /// Plain policy text.
    Text(&'a str),
    /// A `${...}` variable. `raw` is the whole `${...}` as written.
    Variable {
        name: &'a str,
        default: Option<&'a str>,
        raw: &'a str,
    },
}

/// What a segment resolves to.
enum Resolved<'a> {
    /// Policy text: `*` and `?` keep their wildcard meaning.
    Pattern(&'a str),
    /// The value of a variable, its default, or a special character from `${*}`,
    /// `${?}` or `${$}`: never a wildcard.
    ///
    /// AWS documents this only for the special characters. For the others it is
    /// AWS's recorded decisions: the `variable-value-has-wildcard*` and
    /// `variable-default-has-wildcard` cases in `crates/iam-analyzer-conformance`.
    /// Otherwise a principal tagged `team=*` would match every team's resources.
    Literal(std::borrow::Cow<'a, str>),
    /// A variable with no value and no default, kept as written.
    Unresolved(&'a str),
}

impl<'a> Segment<'a> {
    /// Split a policy string into text and `${...}` variables.
    ///
    /// A `}` inside a quoted default value does not end the variable. A `${` with
    /// no closing `}` is plain text.
    fn parse(input: &'a str) -> Vec<Self> {
        let mut segments = Vec::new();
        let mut rest = input;
        while let Some((text, raw, body, after)) = Self::split_variable(rest) {
            if !text.is_empty() {
                segments.push(Segment::Text(text));
            }
            let (name, default) = Self::split_default(body);
            segments.push(Segment::Variable { name, default, raw });
            rest = after;
        }
        if !rest.is_empty() {
            segments.push(Segment::Text(rest));
        }
        segments
    }

    /// Split at the first variable: the text before it, the variable as written,
    /// its body, and the text after it.
    fn split_variable(input: &'a str) -> Option<(&'a str, &'a str, &'a str, &'a str)> {
        let (text, variable) = input.split_at_checked(input.find("${")?)?;
        let body = variable.strip_prefix("${")?;
        let body = body.get(..Self::find_variable_end(body)?)?;
        let raw_len = body.len().checked_add("${}".len())?;
        let (raw, after) = variable.split_at_checked(raw_len)?;
        Some((text, raw, body, after))
    }

    /// Find the `}` that closes a variable body, skipping over a quoted default.
    fn find_variable_end(body: &str) -> Option<usize> {
        let mut in_quote = false;
        let mut after_comma = false;
        for (i, c) in body.char_indices() {
            match c {
                ',' if !in_quote => after_comma = true,
                '\'' if after_comma => in_quote = !in_quote,
                '}' if !in_quote => return Some(i),
                _ => {}
            }
        }
        None
    }

    /// Split `name, 'default'` into the name and the default value.
    ///
    /// AWS documents the separator as a comma and a space, with the default in
    /// single quotes; spacing around the comma is tolerated here. A body whose
    /// part after the comma is not a quoted string has no default, and the whole
    /// body is the name (which then resolves to nothing).
    fn split_default(body: &'a str) -> (&'a str, Option<&'a str>) {
        if let Some((name, default)) = body.split_once(',')
            && let Some(quoted) = default.trim().strip_prefix('\'')
            && let Some(default) = quoted.strip_suffix('\'')
        {
            return (name.trim(), Some(default));
        }
        (body, None)
    }
}

impl<'a> Resolved<'a> {
    /// Resolve each segment of a policy string.
    fn segments(input: &'a str, context: &RequestContext) -> Vec<Self> {
        Segment::parse(input)
            .into_iter()
            .map(|segment| match segment {
                Segment::Text(text) => Resolved::Pattern(text),
                Segment::Variable { name, default, raw } => match name {
                    "*" => Resolved::Literal("*".into()),
                    "?" => Resolved::Literal("?".into()),
                    "$" => Resolved::Literal("$".into()),
                    _ => match context.variable_value(name) {
                        Some(value) => Resolved::Literal(value.into()),
                        None => match default {
                            Some(default) => Resolved::Literal(default.into()),
                            None => Resolved::Unresolved(raw),
                        },
                    },
                },
            })
            .collect()
    }
}

impl RequestContext {
    /// Resolve policy variables in a string.
    ///
    /// The special variables `${*}`, `${?}` and `${$}` become `*`, `?` and `$`.
    /// Variables whose key has no value use their default if one is given, and
    /// are otherwise kept as written.
    ///
    /// This is for display. To evaluate a policy string, use
    /// [`PolicyValue::resolve`], which keeps substituted values literal in
    /// patterns and reports variables with no value.
    ///
    /// # Examples
    ///
    /// ```
    /// use iam_analyzer::RequestContext;
    ///
    /// let ctx = RequestContext::builder()
    ///     .action("s3:GetObject")
    ///     .resource("arn:aws:s3:::bucket/key")
    ///     .principal_account("123456789012")
    ///     .build()
    ///     .unwrap();
    ///
    /// let resolved = ctx.resolve_variables("arn:aws:s3:::bucket-${aws:PrincipalAccount}/*");
    /// assert_eq!(resolved, "arn:aws:s3:::bucket-123456789012/*");
    ///
    /// let resolved = ctx.resolve_variables("${aws:PrincipalTag/team, 'company-wide'}");
    /// assert_eq!(resolved, "company-wide");
    /// ```
    pub fn resolve_variables(&self, input: &str) -> String {
        let mut result = String::with_capacity(input.len());
        for resolved in Resolved::segments(input, self) {
            match resolved {
                Resolved::Literal(text) => result.push_str(&text),
                Resolved::Pattern(text) | Resolved::Unresolved(text) => result.push_str(text),
            }
        }
        result
    }

    /// Resolve a single variable name to its value.
    ///
    /// Uses the unified context bags lookup. All condition values are stored in
    /// the appropriate context bag and looked up via `get_condition_value()`.
    fn variable_value(&self, var_name: &str) -> Option<String> {
        let first = |key: &str| {
            self.get_condition_value(key)
                .and_then(|v| v.into_iter().next())
        };

        // Dynamic time variables: use the context value if set, else generate.
        // `aws:username` falls back to deriving it from the principal ARN.
        match var_name.to_lowercase().as_str() {
            "aws:currenttime" => first("aws:currenttime").or_else(|| Some(Self::current_time())),
            "aws:epochtime" => first("aws:epochtime").or_else(|| Some(Self::epoch_time())),
            "aws:username" => first("aws:username").or_else(|| {
                first("aws:principalarn")
                    .and_then(|arn| PrincipalArn::new(&arn).username().map(str::to_string))
            }),
            _ => first(var_name),
        }
    }

    /// The current time in ISO 8601 format, as `aws:CurrentTime`.
    pub(super) fn current_time() -> String {
        jiff::Timestamp::now()
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    }

    /// The current time as epoch seconds, as `aws:EpochTime`.
    pub(super) fn epoch_time() -> String {
        jiff::Timestamp::now().as_second().to_string()
    }
}

impl PolicyValue {
    /// Resolve policy variables in a policy string, as IAM does when evaluating it.
    ///
    /// Returns `None` if a variable has no value in the request and no default:
    /// AWS treats the whole value as null, which matches no resource and fails
    /// positive condition operators (see
    /// [`PolicyValue::null`]).
    ///
    /// Otherwise returns the value as text, for exact comparisons and display, and
    /// as a [`Glob`] for patterns (`Resource`, `StringLike`, `ArnLike`), in which
    /// a `*` or `?` from `${*}`, `${?}` or the value of a variable matches only
    /// itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use iam_analyzer::eval::PolicyValue;
    /// use iam_analyzer::RequestContext;
    ///
    /// let ctx = RequestContext::builder()
    ///     .action("s3:GetObject")
    ///     .resource("arn:aws:s3:::bucket/key")
    ///     .build()
    ///     .unwrap();
    ///
    /// let value = PolicyValue::resolve("reports/${*}", &ctx).unwrap();
    /// assert_eq!(value.text(), "reports/*");
    /// assert!(value.glob().matches("reports/*"));
    /// assert!(!value.glob().matches("reports/2026"));
    ///
    /// assert!(PolicyValue::resolve("${aws:PrincipalTag/team}", &ctx).is_none());
    /// ```
    pub fn resolve(input: &str, context: &RequestContext) -> Option<PolicyValue> {
        let mut text = String::with_capacity(input.len());
        let mut glob = Glob::default();
        for resolved in Resolved::segments(input, context) {
            match resolved {
                Resolved::Pattern(value) => {
                    text.push_str(value);
                    glob.push_pattern(value);
                }
                Resolved::Literal(value) => {
                    text.push_str(&value);
                    glob.push_literal(&value);
                }
                Resolved::Unresolved(_) => return None,
            }
        }
        Some(PolicyValue::with_glob(text, glob))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_context() -> RequestContext {
        RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/johndoe")
            .principal_account("123456789012")
            .context_key("aws:sourceip", "192.168.1.100")
            .context_key("aws:securetransport", "true")
            .principal_tag("Department", "Engineering")
            .resource_tag("Environment", "Production")
            .request_tag("CostCenter", "12345")
            .build()
            .unwrap()
    }

    #[test]
    fn test_no_variables() {
        let ctx = make_context();
        let result = ctx.resolve_variables("arn:aws:s3:::my-bucket/*");
        assert_eq!(result, "arn:aws:s3:::my-bucket/*");
    }

    #[test]
    fn test_principal_account() {
        let ctx = make_context();
        let result = ctx.resolve_variables("arn:aws:s3:::bucket-${aws:PrincipalAccount}/*");
        assert_eq!(result, "arn:aws:s3:::bucket-123456789012/*");
    }

    #[test]
    fn test_principal_arn() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:PrincipalArn}");
        assert_eq!(result, "arn:aws:iam::123456789012:user/johndoe");
    }

    #[test]
    fn test_username() {
        let ctx = make_context();
        let result = ctx.resolve_variables("users/${aws:username}/*");
        assert_eq!(result, "users/johndoe/*");
    }

    #[test]
    fn test_source_ip() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:SourceIp}");
        assert_eq!(result, "192.168.1.100");
    }

    #[test]
    fn test_secure_transport() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:SecureTransport}");
        assert_eq!(result, "true");
    }

    #[test]
    fn test_principal_tag() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:PrincipalTag/Department}");
        assert_eq!(result, "Engineering");
    }

    #[test]
    fn test_resource_tag() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:ResourceTag/Environment}");
        assert_eq!(result, "Production");
    }

    #[test]
    fn test_request_tag() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:RequestTag/CostCenter}");
        assert_eq!(result, "12345");
    }

    #[test]
    fn test_multiple_variables() {
        let ctx = make_context();
        let result = ctx.resolve_variables(
            "arn:aws:s3:::${aws:PrincipalAccount}-${aws:PrincipalTag/Department}/*",
        );
        assert_eq!(result, "arn:aws:s3:::123456789012-Engineering/*");
    }

    #[test]
    fn test_unknown_variable() {
        let ctx = make_context();
        let result = ctx.resolve_variables("${unknown:variable}");
        // Unknown variables are kept as-is
        assert_eq!(result, "${unknown:variable}");
    }

    #[test]
    fn test_partial_variable_syntax() {
        let ctx = make_context();
        // Unclosed variable
        let result = ctx.resolve_variables("test-${aws:PrincipalAccount");
        assert_eq!(result, "test-${aws:PrincipalAccount");

        // Just dollar sign
        let result = ctx.resolve_variables("test$value");
        assert_eq!(result, "test$value");
    }

    #[test]
    fn test_case_insensitive() {
        let ctx = make_context();
        // Variables should be case-insensitive
        let result = ctx.resolve_variables("${AWS:PRINCIPALACCOUNT}");
        assert_eq!(result, "123456789012");
    }

    #[test]
    fn test_empty_string() {
        let ctx = make_context();
        let result = ctx.resolve_variables("");
        assert_eq!(result, "");
    }

    #[test]
    fn test_username_from_role() {
        // When principal is a role (not assumed role), username extraction should fail
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:role/MyRole")
            .build()
            .unwrap();

        let result = ctx.resolve_variables("${aws:username}");
        // Username can't be extracted from role ARN, so variable is preserved
        assert_eq!(result, "${aws:username}");
    }

    #[test]
    fn test_username_from_assumed_role() {
        // AWS does not include aws:username for role sessions
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:sts::123456789012:assumed-role/MyRole/MySessionName")
            .build()
            .unwrap();

        let result = ctx.resolve_variables("${aws:username}");
        assert_eq!(result, "${aws:username}");
    }

    #[test]
    fn test_username_from_federated_user() {
        // AWS does not include aws:username for federated users
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:sts::123456789012:federated-user/FederatedUserName")
            .build()
            .unwrap();

        let result = ctx.resolve_variables("${aws:username}");
        assert_eq!(result, "${aws:username}");
    }

    #[test]
    fn test_username_simple_path() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/johndoe")
            .build()
            .unwrap();

        let result = ctx.resolve_variables("${aws:username}");
        assert_eq!(result, "johndoe");
    }

    #[test]
    fn test_username_with_single_path_component() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/developers/johndoe")
            .build()
            .unwrap();

        let result = ctx.resolve_variables("${aws:username}");
        assert_eq!(result, "johndoe");
    }

    #[test]
    fn test_username_with_deep_path() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/path/to/deep/alice")
            .build()
            .unwrap();

        let result = ctx.resolve_variables("${aws:username}");
        assert_eq!(result, "alice");
    }

    #[test]
    fn test_tag_key_case_insensitive() {
        // AWS: "Key names are not case sensitive in policy conditions", so
        // aws:PrincipalTag/department matches a tag named Department.
        let ctx = make_context();
        let result = ctx.resolve_variables("${aws:PrincipalTag/department}");
        assert_eq!(result, "Engineering");

        let result = ctx.resolve_variables("${AWS:PRINCIPALTAG/Department}");
        assert_eq!(result, "Engineering");
    }

    #[test]
    fn test_special_characters() {
        let ctx = make_context();
        assert_eq!(ctx.resolve_variables("${*}"), "*");
        assert_eq!(ctx.resolve_variables("${?}"), "?");
        assert_eq!(ctx.resolve_variables("${$}"), "$");
        assert_eq!(ctx.resolve_variables("a${*}b${?}c${$}d"), "a*b?c$d");
        // ${$} followed by braces yields literal text, not a variable
        assert_eq!(
            ctx.resolve_variables("${$}{aws:username}"),
            "${aws:username}"
        );
    }

    fn pattern_of(input: &str, ctx: &RequestContext) -> Glob {
        PolicyValue::resolve(input, ctx).unwrap().glob().clone()
    }

    #[test]
    fn test_special_characters_are_literal_in_glob() {
        let ctx = make_context();
        let glob = pattern_of("file${*}", &ctx);
        assert!(glob.matches("file*"));
        assert!(!glob.matches("file1"));

        let glob = pattern_of("file${?}", &ctx);
        assert!(glob.matches("file?"));
        assert!(!glob.matches("file1"));

        // Wildcards outside the special variables still work
        let glob = pattern_of("${*}*", &ctx);
        assert!(glob.matches("*anything"));
        assert!(!glob.matches("anything"));
        let glob = pattern_of("?${?}", &ctx);
        assert!(glob.matches("x?"));
        assert!(!glob.matches("xy"));
    }

    #[test]
    fn test_default_used_when_unresolved() {
        let ctx = make_context();
        assert_eq!(
            ctx.resolve_variables("bucket-${aws:PrincipalTag/team, 'company-wide'}"),
            "bucket-company-wide"
        );
    }

    #[test]
    fn test_default_ignored_when_resolved() {
        let ctx = make_context();
        assert_eq!(
            ctx.resolve_variables("${aws:PrincipalTag/Department, 'none'}"),
            "Engineering"
        );
    }

    #[test]
    fn test_default_spacing_and_empty() {
        let ctx = make_context();
        // AWS documents ", " as the separator; other spacing is tolerated
        assert_eq!(ctx.resolve_variables("${aws:PrincipalTag/team,'x'}"), "x");
        assert_eq!(
            ctx.resolve_variables("${aws:PrincipalTag/team ,  'x'}"),
            "x"
        );
        assert_eq!(
            ctx.resolve_variables("a${aws:PrincipalTag/team, ''}b"),
            "ab"
        );
    }

    #[test]
    fn test_default_containing_special_characters() {
        let ctx = make_context();
        // A '}' or ',' inside the quoted default does not end the variable
        assert_eq!(
            ctx.resolve_variables("${aws:PrincipalTag/team, 'a}b,c'}-end"),
            "a}b,c-end"
        );
    }

    #[test]
    fn test_default_wildcards_are_literal() {
        let ctx = make_context();
        let pattern = pattern_of("${aws:PrincipalTag/team, 'team-*'}", &ctx);
        assert!(pattern.matches("team-*"));
        assert!(!pattern.matches("team-anything"));
    }

    #[test]
    fn test_unquoted_default_is_not_a_default() {
        let ctx = make_context();
        // Without quotes there is no default; the variable stays unresolved
        assert_eq!(
            ctx.resolve_variables("${aws:PrincipalTag/team, company-wide}"),
            "${aws:PrincipalTag/team, company-wide}"
        );
    }

    #[test]
    fn test_policy_value_null_when_unresolved() {
        let ctx = make_context();
        // A variable with no value and no default makes the whole value null
        assert!(PolicyValue::resolve("${unknown:variable}", &ctx).is_none());
        assert!(PolicyValue::resolve("prefix-${aws:PrincipalTag/team}", &ctx).is_none());
        // A malformed default is no default
        assert!(PolicyValue::resolve("${aws:PrincipalTag/team, x}", &ctx).is_none());
        // With a default, or an escape, the value is not null
        assert!(PolicyValue::resolve("${aws:PrincipalTag/team, 'x'}", &ctx).is_some());
        assert!(PolicyValue::resolve("${*}", &ctx).is_some());
        // An unclosed ${ is plain text
        assert_eq!(
            PolicyValue::resolve("a-${aws:username", &ctx)
                .unwrap()
                .text(),
            "a-${aws:username"
        );
    }
}
