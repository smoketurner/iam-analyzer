//! The principal a request is evaluated as.

use iam_analyzer::PolicySet;
use iam_analyzer::config::PrincipalContextFile;
use iam_analyzer_resolve::Caller;

/// Who is making a request, and the policies that apply to them: a
/// configured identity, or a role session.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Principal<'a> {
    /// The principal's ARN. For a role session, the session ARN.
    pub(crate) arn: &'a str,
    /// The principal's partition and account.
    pub(crate) caller: &'a Caller,
    /// The policies that apply to the principal.
    pub(crate) policies: &'a PolicySet,
    /// The principal context file, if one is configured.
    pub(crate) context: Option<&'a PrincipalContextFile>,
    /// `aws:userid`, when the proxy knows it apart from the context file.
    pub(crate) userid: Option<&'a str>,
    /// For a role session, the role's ARN, which carries the role's path.
    pub(crate) role_arn: Option<&'a str>,
}
