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
use crate::arn::pattern::Glob;

/// One piece of a policy string, as split by [`parse`].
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
    Pattern(std::borrow::Cow<'a, str>),
    /// A special character from `${*}`, `${?}` or `${$}`: never a wildcard.
    Literal(&'static str),
    /// A variable with no value and no default, kept as written.
    Unresolved(&'a str),
}

/// Split a policy string into text and `${...}` variables.
///
/// A `}` inside a quoted default value does not end the variable. A `${` with
/// no closing `}` is plain text.
fn parse(input: &str) -> Vec<Segment<'_>> {
    let mut segments = Vec::new();
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        let body_start = start + 2;
        let Some(body_len) = find_variable_end(&rest[body_start..]) else {
            break;
        };
        if start > 0 {
            segments.push(Segment::Text(&rest[..start]));
        }
        let body = &rest[body_start..body_start + body_len];
        let (name, default) = split_default(body);
        segments.push(Segment::Variable {
            name,
            default,
            raw: &rest[start..body_start + body_len + 1],
        });
        rest = &rest[body_start + body_len + 1..];
    }
    if !rest.is_empty() {
        segments.push(Segment::Text(rest));
    }
    segments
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
fn split_default(body: &str) -> (&str, Option<&str>) {
    if let Some((name, default)) = body.split_once(',') {
        let default = default.trim();
        if default.len() >= 2 && default.starts_with('\'') && default.ends_with('\'') {
            return (name.trim(), Some(&default[1..default.len() - 1]));
        }
    }
    (body, None)
}

/// Resolve each segment of a policy string.
fn resolve_segments<'a>(input: &'a str, context: &RequestContext) -> Vec<Resolved<'a>> {
    parse(input)
        .into_iter()
        .map(|segment| match segment {
            Segment::Text(text) => Resolved::Pattern(text.into()),
            Segment::Variable { name, default, raw } => match name {
                "*" => Resolved::Literal("*"),
                "?" => Resolved::Literal("?"),
                "$" => Resolved::Literal("$"),
                _ => match resolve_variable(name, context) {
                    Some(value) => Resolved::Pattern(value.into()),
                    None => match default {
                        Some(default) => Resolved::Pattern(default.into()),
                        None => Resolved::Unresolved(raw),
                    },
                },
            },
        })
        .collect()
}

/// Resolve policy variables in a string.
///
/// The special variables `${*}`, `${?}` and `${$}` become `*`, `?` and `$`.
/// Variables whose key has no value use their default if one is given, and
/// are otherwise kept as written.
///
/// This is for display. To evaluate a policy string, use
/// [`resolve_policy_value`], which keeps `${*}` and `${?}` literal in
/// patterns and reports variables with no value.
///
/// # Examples
///
/// ```
/// use iam_analyzer::eval::variables::resolve_variables;
/// use iam_analyzer::RequestContext;
///
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:s3:::bucket/key")
///     .principal_account("123456789012")
///     .build()
///     .unwrap();
///
/// let resolved = resolve_variables("arn:aws:s3:::bucket-${aws:PrincipalAccount}/*", &ctx);
/// assert_eq!(resolved, "arn:aws:s3:::bucket-123456789012/*");
///
/// let resolved = resolve_variables("${aws:PrincipalTag/team, 'company-wide'}", &ctx);
/// assert_eq!(resolved, "company-wide");
/// ```
pub fn resolve_variables(input: &str, context: &RequestContext) -> String {
    let mut result = String::with_capacity(input.len());
    for resolved in resolve_segments(input, context) {
        match resolved {
            Resolved::Pattern(text) => result.push_str(&text),
            Resolved::Literal(text) | Resolved::Unresolved(text) => result.push_str(text),
        }
    }
    result
}

/// Resolve policy variables in a policy string, as IAM does when evaluating it.
///
/// Returns `None` if a variable has no value in the request and no default:
/// AWS treats the whole value as null, which matches no resource and fails
/// positive condition operators (see
/// [`PolicyValue::null`](super::condition_eval::PolicyValue::null)).
///
/// Otherwise returns the value as text, for exact comparisons and display, and
/// as a [`Glob`] for patterns (`Resource`, `StringLike`, `ArnLike`), in which
/// `${*}` and `${?}` match only a literal `*` and `?`.
///
/// # Examples
///
/// ```
/// use iam_analyzer::eval::variables::resolve_policy_value;
/// use iam_analyzer::RequestContext;
///
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:s3:::bucket/key")
///     .build()
///     .unwrap();
///
/// let value = resolve_policy_value("reports/${*}", &ctx).unwrap();
/// assert_eq!(value.text(), "reports/*");
/// assert!(value.glob().matches("reports/*"));
/// assert!(!value.glob().matches("reports/2026"));
///
/// assert!(resolve_policy_value("${aws:PrincipalTag/team}", &ctx).is_none());
/// ```
pub fn resolve_policy_value(input: &str, context: &RequestContext) -> Option<PolicyValue> {
    let mut text = String::with_capacity(input.len());
    let mut glob = Glob::default();
    for resolved in resolve_segments(input, context) {
        match resolved {
            Resolved::Pattern(value) => {
                text.push_str(&value);
                glob.push_pattern(&value);
            }
            Resolved::Literal(value) => {
                text.push_str(value);
                glob.push_literal(value);
            }
            Resolved::Unresolved(_) => return None,
        }
    }
    Some(PolicyValue::with_glob(text, glob))
}

/// Resolve a single variable name to its value.
///
/// Uses the unified context bags lookup. All condition values are stored in
/// the appropriate context bag and looked up via `get_condition_value()`.
fn resolve_variable(var_name: &str, context: &RequestContext) -> Option<String> {
    // Normalize variable name for comparison (but preserve tag key case)
    let lower_name = var_name.to_lowercase();

    // Special handling for dynamic time variables - check context first, then generate
    if lower_name == "aws:currenttime" {
        return context
            .get_condition_value("aws:currenttime")
            .and_then(|v| v.into_iter().next())
            .or_else(|| Some(format_current_time()));
    }
    if lower_name == "aws:epochtime" {
        return context
            .get_condition_value("aws:epochtime")
            .and_then(|v| v.into_iter().next())
            .or_else(|| Some(format_epoch_time()));
    }

    // Special handling for aws:username - derive from principal ARN if not set
    if lower_name == "aws:username" {
        // Try context bags first
        if let Some(values) = context.get_condition_value("aws:username")
            && let Some(first) = values.into_iter().next()
        {
            return Some(first);
        }
        // Fall back to deriving from principal ARN (looked up from bag)
        return context
            .get_condition_value("aws:principalarn")
            .and_then(|v| v.into_iter().next())
            .and_then(|arn| derive_username_from_arn(&arn));
    }

    // Unified lookup via context bags
    context
        .get_condition_value(var_name)
        .and_then(|v| v.into_iter().next())
}

/// Derive aws:username from a principal ARN.
///
/// AWS automatically populates aws:username based on the principal type:
/// - IAM user: the username portion (arn:aws:iam::123456789012:user/[path/]johndoe -> johndoe)
/// - Assumed role: the session name (arn:aws:sts::123456789012:assumed-role/Role/Session -> Session)
/// - Federated user: the user name (arn:aws:sts::123456789012:federated-user/Name -> Name)
///
/// IAM usernames cannot contain `/`, so any slashes after `user/` are path separators.
/// Only the final segment is returned.
fn derive_username_from_arn(arn: &str) -> Option<String> {
    // IAM user: arn:aws:iam::123456789012:user/[path/]johndoe
    // IAM usernames cannot contain '/', so take the last segment after any path components.
    if let Some(user_part) = arn.rsplit_once("user/") {
        let username = user_part
            .1
            .rsplit_once('/')
            .map_or(user_part.1, |(_, last)| last);
        return Some(username.to_string());
    }
    // Assumed role: arn:aws:sts::123456789012:assumed-role/RoleName/SessionName
    if arn.contains("assumed-role/")
        && let Some(role_part) = arn.rsplit_once("assumed-role/")
        && let Some(session_name) = role_part.1.rsplit_once('/')
    {
        return Some(session_name.1.to_string());
    }
    // Federated user: arn:aws:sts::123456789012:federated-user/UserName
    if let Some(fed_part) = arn.rsplit_once("federated-user/") {
        return Some(fed_part.1.to_string());
    }
    None
}

/// Format current time in ISO 8601 format.
fn format_current_time() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Format current epoch time as string.
fn format_epoch_time() -> String {
    jiff::Timestamp::now().as_second().to_string()
}

/// Check if a string contains any policy variables.
pub fn contains_variables(s: &str) -> bool {
    s.contains("${")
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
        let result = resolve_variables("arn:aws:s3:::my-bucket/*", &ctx);
        assert_eq!(result, "arn:aws:s3:::my-bucket/*");
    }

    #[test]
    fn test_principal_account() {
        let ctx = make_context();
        let result = resolve_variables("arn:aws:s3:::bucket-${aws:PrincipalAccount}/*", &ctx);
        assert_eq!(result, "arn:aws:s3:::bucket-123456789012/*");
    }

    #[test]
    fn test_principal_arn() {
        let ctx = make_context();
        let result = resolve_variables("${aws:PrincipalArn}", &ctx);
        assert_eq!(result, "arn:aws:iam::123456789012:user/johndoe");
    }

    #[test]
    fn test_username() {
        let ctx = make_context();
        let result = resolve_variables("users/${aws:username}/*", &ctx);
        assert_eq!(result, "users/johndoe/*");
    }

    #[test]
    fn test_source_ip() {
        let ctx = make_context();
        let result = resolve_variables("${aws:SourceIp}", &ctx);
        assert_eq!(result, "192.168.1.100");
    }

    #[test]
    fn test_secure_transport() {
        let ctx = make_context();
        let result = resolve_variables("${aws:SecureTransport}", &ctx);
        assert_eq!(result, "true");
    }

    #[test]
    fn test_principal_tag() {
        let ctx = make_context();
        let result = resolve_variables("${aws:PrincipalTag/Department}", &ctx);
        assert_eq!(result, "Engineering");
    }

    #[test]
    fn test_resource_tag() {
        let ctx = make_context();
        let result = resolve_variables("${aws:ResourceTag/Environment}", &ctx);
        assert_eq!(result, "Production");
    }

    #[test]
    fn test_request_tag() {
        let ctx = make_context();
        let result = resolve_variables("${aws:RequestTag/CostCenter}", &ctx);
        assert_eq!(result, "12345");
    }

    #[test]
    fn test_multiple_variables() {
        let ctx = make_context();
        let result = resolve_variables(
            "arn:aws:s3:::${aws:PrincipalAccount}-${aws:PrincipalTag/Department}/*",
            &ctx,
        );
        assert_eq!(result, "arn:aws:s3:::123456789012-Engineering/*");
    }

    #[test]
    fn test_unknown_variable() {
        let ctx = make_context();
        let result = resolve_variables("${unknown:variable}", &ctx);
        // Unknown variables are kept as-is
        assert_eq!(result, "${unknown:variable}");
    }

    #[test]
    fn test_partial_variable_syntax() {
        let ctx = make_context();
        // Unclosed variable
        let result = resolve_variables("test-${aws:PrincipalAccount", &ctx);
        assert_eq!(result, "test-${aws:PrincipalAccount");

        // Just dollar sign
        let result = resolve_variables("test$value", &ctx);
        assert_eq!(result, "test$value");
    }

    #[test]
    fn test_case_insensitive() {
        let ctx = make_context();
        // Variables should be case-insensitive
        let result = resolve_variables("${AWS:PRINCIPALACCOUNT}", &ctx);
        assert_eq!(result, "123456789012");
    }

    #[test]
    fn test_contains_variables() {
        assert!(contains_variables(
            "arn:aws:s3:::bucket-${aws:PrincipalAccount}/*"
        ));
        assert!(contains_variables("${aws:username}"));
        assert!(!contains_variables("arn:aws:s3:::bucket/*"));
        assert!(!contains_variables("no variables here"));
    }

    #[test]
    fn test_empty_string() {
        let ctx = make_context();
        let result = resolve_variables("", &ctx);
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

        let result = resolve_variables("${aws:username}", &ctx);
        // Username can't be extracted from role ARN, so variable is preserved
        assert_eq!(result, "${aws:username}");
    }

    #[test]
    fn test_username_from_assumed_role() {
        // When principal is an assumed role, extract the session name
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:sts::123456789012:assumed-role/MyRole/MySessionName")
            .build()
            .unwrap();

        let result = resolve_variables("${aws:username}", &ctx);
        // Should extract the session name from assumed role ARN
        assert_eq!(result, "MySessionName");
    }

    #[test]
    fn test_username_from_federated_user() {
        // When principal is a federated user, extract the username
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:sts::123456789012:federated-user/FederatedUserName")
            .build()
            .unwrap();

        let result = resolve_variables("${aws:username}", &ctx);
        // Should extract the username from federated user ARN
        assert_eq!(result, "FederatedUserName");
    }

    #[test]
    fn test_username_simple_path() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/johndoe")
            .build()
            .unwrap();

        let result = resolve_variables("${aws:username}", &ctx);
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

        let result = resolve_variables("${aws:username}", &ctx);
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

        let result = resolve_variables("${aws:username}", &ctx);
        assert_eq!(result, "alice");
    }

    #[test]
    fn test_tag_case_sensitivity() {
        // Tag keys in AWS are case-sensitive (unlike condition key names which are case-insensitive)
        // The tag was set with "Department" (capital D), so lowercase "department" will NOT match
        let ctx = make_context();
        let result = resolve_variables("${aws:PrincipalTag/department}", &ctx);
        // Variable remains unresolved because tag key "department" != "Department"
        assert_eq!(result, "${aws:PrincipalTag/department}");

        // But the condition key prefix (aws:PrincipalTag) IS case-insensitive
        let result = resolve_variables("${AWS:PRINCIPALTAG/Department}", &ctx);
        assert_eq!(result, "Engineering");
    }

    #[test]
    fn test_special_characters() {
        let ctx = make_context();
        assert_eq!(resolve_variables("${*}", &ctx), "*");
        assert_eq!(resolve_variables("${?}", &ctx), "?");
        assert_eq!(resolve_variables("${$}", &ctx), "$");
        assert_eq!(resolve_variables("a${*}b${?}c${$}d", &ctx), "a*b?c$d");
        // ${$} followed by braces yields literal text, not a variable
        assert_eq!(
            resolve_variables("${$}{aws:username}", &ctx),
            "${aws:username}"
        );
    }

    fn pattern_of(input: &str, ctx: &RequestContext) -> Glob {
        resolve_policy_value(input, ctx).unwrap().glob().clone()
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
            resolve_variables("bucket-${aws:PrincipalTag/team, 'company-wide'}", &ctx),
            "bucket-company-wide"
        );
    }

    #[test]
    fn test_default_ignored_when_resolved() {
        let ctx = make_context();
        assert_eq!(
            resolve_variables("${aws:PrincipalTag/Department, 'none'}", &ctx),
            "Engineering"
        );
    }

    #[test]
    fn test_default_spacing_and_empty() {
        let ctx = make_context();
        // AWS documents ", " as the separator; other spacing is tolerated
        assert_eq!(resolve_variables("${aws:PrincipalTag/team,'x'}", &ctx), "x");
        assert_eq!(
            resolve_variables("${aws:PrincipalTag/team ,  'x'}", &ctx),
            "x"
        );
        assert_eq!(
            resolve_variables("a${aws:PrincipalTag/team, ''}b", &ctx),
            "ab"
        );
    }

    #[test]
    fn test_default_containing_special_characters() {
        let ctx = make_context();
        // A '}' or ',' inside the quoted default does not end the variable
        assert_eq!(
            resolve_variables("${aws:PrincipalTag/team, 'a}b,c'}-end", &ctx),
            "a}b,c-end"
        );
    }

    #[test]
    fn test_default_wildcards_are_patterns() {
        let ctx = make_context();
        assert!(pattern_of("${aws:PrincipalTag/team, 'team-*'}", &ctx).matches("team-anything"));
    }

    #[test]
    fn test_unquoted_default_is_not_a_default() {
        let ctx = make_context();
        // Without quotes there is no default; the variable stays unresolved
        assert_eq!(
            resolve_variables("${aws:PrincipalTag/team, company-wide}", &ctx),
            "${aws:PrincipalTag/team, company-wide}"
        );
    }

    #[test]
    fn test_policy_value_null_when_unresolved() {
        let ctx = make_context();
        // A variable with no value and no default makes the whole value null
        assert!(resolve_policy_value("${unknown:variable}", &ctx).is_none());
        assert!(resolve_policy_value("prefix-${aws:PrincipalTag/team}", &ctx).is_none());
        // A malformed default is no default
        assert!(resolve_policy_value("${aws:PrincipalTag/team, x}", &ctx).is_none());
        // With a default, or an escape, the value is not null
        assert!(resolve_policy_value("${aws:PrincipalTag/team, 'x'}", &ctx).is_some());
        assert!(resolve_policy_value("${*}", &ctx).is_some());
        // An unclosed ${ is plain text
        assert_eq!(
            resolve_policy_value("a-${aws:username", &ctx)
                .unwrap()
                .text(),
            "a-${aws:username"
        );
    }
}
