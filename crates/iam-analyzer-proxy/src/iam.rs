//! Reading roles and managed policies from the upstream's IAM service.
//!
//! Test or infrastructure code that creates a role at run time stores it
//! in the upstream. The proxy reads it back with IAM's own API.

use http::{Method, Request, StatusCode};
use iam_analyzer::config::PolicyLoader;
use iam_analyzer::{NamedPolicy, PolicySet};
use iam_analyzer_resolve::Parameters;

use crate::credentials::UpstreamCredentials;
use crate::policy_fetch::FetchError;
use crate::role::Role;
use crate::upstream::Upstream;

/// An upstream response to one of the reader's calls.
#[derive(Debug)]
struct IamReply {
    operation: &'static str,
    status: StatusCode,
    body: String,
}

impl IamReply {
    /// The text of every element named `element`, in document order.
    fn texts(&self, element: &str) -> Vec<String> {
        let Ok(document) = roxmltree::Document::parse(&self.body) else {
            return Vec::new();
        };
        document
            .descendants()
            .filter(|node| node.tag_name().name() == element)
            .filter_map(|node| node.text())
            .map(str::to_string)
            .collect()
    }

    /// The text of the first element named `element`.
    fn text(&self, element: &str) -> Option<String> {
        self.texts(element).into_iter().next()
    }

    /// A policy document element, decoded.
    ///
    /// > Policies returned by this operation are URL-encoded compliant with
    /// > RFC 3986.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html>
    /// (the same sentence is on `GetRolePolicy` and `GetPolicyVersion`)
    fn policy(&self, element: &str, name: String) -> Result<NamedPolicy, FetchError> {
        let encoded = self.text(element).ok_or_else(|| self.unexpected())?;
        let json =
            Parameters::decode(&encoded).map_err(|e| FetchError::InvalidPolicy(e.to_string()))?;
        PolicyLoader::new()
            .parse(name, &json)
            .map_err(|e| FetchError::InvalidPolicy(e.to_string()))
    }

    /// True for the error IAM documents for a role or policy that does not
    /// exist:
    ///
    /// > NoSuchEntity: The request was rejected because it referenced a
    /// > resource entity that does not exist. ... HTTP Status Code: 404
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html>
    fn is_no_such_entity(&self) -> bool {
        self.text("Code").as_deref() == Some("NoSuchEntity")
    }

    fn unexpected(&self) -> FetchError {
        FetchError::Unexpected {
            operation: self.operation,
            status: self.status,
            detail: self
                .text("Code")
                .map_or_default(|code| format!(" ({code})")),
        }
    }
}

/// Reads roles and managed policies from the upstream for one client
/// request.
#[derive(Debug)]
pub(crate) struct IamReader<'a> {
    upstream: &'a Upstream,
    caller: UpstreamCredentials,
    region: &'a str,
}

impl<'a> IamReader<'a> {
    /// The version of the IAM API the calls are written against.
    const VERSION: &'static str = "2010-05-08";

    /// A reader that calls `upstream`. `caller` signs the calls when the
    /// upstream has no credentials of its own (see [`Upstream::call`]).
    pub(crate) fn new(
        upstream: &'a Upstream,
        caller: UpstreamCredentials,
        region: &'a str,
    ) -> Self {
        Self {
            upstream,
            caller,
            region,
        }
    }

    /// Call one IAM operation in the query protocol.
    async fn call(
        &self,
        operation: &'static str,
        parameters: &[(&str, &str)],
    ) -> Result<IamReply, FetchError> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", operation)
            .append_pair("Version", Self::VERSION)
            .extend_pairs(parameters)
            .finish();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body.into_bytes())
            .map_err(|e| FetchError::Unreachable(e.to_string()))?;
        let response = self
            .upstream
            .call(request, self.region, "iam", &self.caller)
            .await
            .map_err(FetchError::Unreachable)?;
        Ok(IamReply {
            operation,
            status: response.status(),
            body: String::from_utf8_lossy(response.body()).into_owned(),
        })
    }

    /// Call a list operation until it is no longer truncated, and return
    /// the text of every `element`.
    ///
    /// > IsTruncated: A flag that indicates whether there are more items to
    /// > return. If your results were truncated, you can make a subsequent
    /// > pagination request using the Marker request parameter to retrieve
    /// > more items.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRolePolicies.html>
    async fn list(
        &self,
        operation: &'static str,
        role_name: &str,
        element: &str,
    ) -> Result<Vec<String>, FetchError> {
        let mut found = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut parameters = vec![("RoleName", role_name)];
            if let Some(marker) = &marker {
                parameters.push(("Marker", marker));
            }
            let reply = self.call(operation, &parameters).await?;
            if !reply.status.is_success() {
                return Err(reply.unexpected());
            }
            found.extend(reply.texts(element));
            marker = match reply.text("IsTruncated").as_deref() {
                Some("true") => Some(reply.text("Marker").ok_or_else(|| reply.unexpected())?),
                _ => return Ok(found),
            };
        }
    }

    /// Read a role: `GetRole` for its trust policy, ID, maximum session
    /// duration and permissions boundary, `ListRolePolicies` and
    /// `GetRolePolicy` for its inline policies, and
    /// `ListAttachedRolePolicies` for its managed ones. `None` when the
    /// upstream has no role of that name and ARN.
    ///
    /// > Lists the names of the inline policies that are embedded in the
    /// > specified IAM role. An IAM role can also have managed policies
    /// > attached to it. To list the managed policies that are attached to
    /// > a role, use ListAttachedRolePolicies.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRolePolicies.html>
    pub(crate) async fn role(&self, role_arn: &str) -> Result<Option<Role>, FetchError> {
        let Some(name) = Role::name_of(role_arn) else {
            return Ok(None);
        };
        let role = self.call("GetRole", &[("RoleName", name)]).await?;
        if role.is_no_such_entity() {
            return Ok(None);
        }
        if !role.status.is_success() {
            return Err(role.unexpected());
        }
        // The name alone does not say which path the role is under.
        if role.text("Arn").as_deref() != Some(role_arn) {
            return Ok(None);
        }
        let from = |what: &str| format!("{what} of {role_arn} (from the upstream)");
        let trust_policy = role.policy("AssumeRolePolicyDocument", from("trust policy"))?;

        let mut policies = PolicySet::default();
        for policy_name in self.list("ListRolePolicies", name, "member").await? {
            let reply = self
                .call(
                    "GetRolePolicy",
                    &[("RoleName", name), ("PolicyName", &policy_name)],
                )
                .await?;
            if !reply.status.is_success() {
                return Err(reply.unexpected());
            }
            let label = from(&format!("inline policy {policy_name}"));
            policies
                .identity_policies
                .push(reply.policy("PolicyDocument", label)?);
        }
        for policy_arn in self
            .list("ListAttachedRolePolicies", name, "PolicyArn")
            .await?
        {
            policies
                .identity_policies
                .push(self.required_policy(&policy_arn).await?);
        }
        if let Some(boundary) = role.text("PermissionsBoundaryArn") {
            policies
                .permission_boundaries
                .push(self.required_policy(&boundary).await?);
        }

        let max_session_duration = role
            .text("MaxSessionDuration")
            .and_then(|seconds| seconds.parse().ok());
        Role::new(
            role_arn,
            role.text("RoleId"),
            max_session_duration,
            trust_policy,
            policies,
        )
        .map(Some)
        .map_err(FetchError::InvalidPolicy)
    }

    /// A managed policy that something refers to, so it has to exist.
    async fn required_policy(&self, policy_arn: &str) -> Result<NamedPolicy, FetchError> {
        self.managed_policy(policy_arn).await?.ok_or_else(|| {
            FetchError::InvalidPolicy(format!("the upstream has no policy {policy_arn}"))
        })
    }

    /// Read the default version of a managed policy: `GetPolicy` for its
    /// `DefaultVersionId`, then `GetPolicyVersion`. `None` when the
    /// upstream has no such policy.
    ///
    /// > DefaultVersionId: The identifier for the version of the policy
    /// > that is set as the default version.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_Policy.html>
    pub(crate) async fn managed_policy(
        &self,
        policy_arn: &str,
    ) -> Result<Option<NamedPolicy>, FetchError> {
        let policy = self.call("GetPolicy", &[("PolicyArn", policy_arn)]).await?;
        if policy.is_no_such_entity() {
            return Ok(None);
        }
        let version = match policy.text("DefaultVersionId") {
            Some(version) if policy.status.is_success() => version,
            _ => return Err(policy.unexpected()),
        };
        let reply = self
            .call(
                "GetPolicyVersion",
                &[("PolicyArn", policy_arn), ("VersionId", &version)],
            )
            .await?;
        if !reply.status.is_success() {
            return Err(reply.unexpected());
        }
        reply
            .policy("Document", format!("{policy_arn} (from the upstream)"))
            .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(body: &str) -> IamReply {
        IamReply {
            operation: "GetRole",
            status: StatusCode::OK,
            body: body.to_string(),
        }
    }

    #[test]
    fn elements_are_read_whatever_their_namespace() {
        let reply = reply(
            "<GetRoleResponse xmlns=\"https://iam.amazonaws.com/doc/2010-05-08/\">\
             <GetRoleResult><Role><RoleId>AROAEXAMPLE</RoleId>\
             <MaxSessionDuration>7200</MaxSessionDuration></Role></GetRoleResult>\
             </GetRoleResponse>",
        );
        assert_eq!(reply.text("RoleId").as_deref(), Some("AROAEXAMPLE"));
        assert_eq!(reply.text("MaxSessionDuration").as_deref(), Some("7200"));
        assert_eq!(reply.text("PermissionsBoundaryArn"), None);
    }

    #[test]
    fn policy_documents_are_url_decoded() {
        let reply = reply(
            "<R><PolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B\
             %22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AGetObject%22%2C\
             %22Resource%22%3A%22%2A%22%7D%5D%7D</PolicyDocument></R>",
        );
        let policy = reply
            .policy("PolicyDocument", "inline".to_string())
            .unwrap();
        assert_eq!(policy.name, "inline");
    }

    #[test]
    fn a_missing_role_is_told_apart_from_a_failure() {
        let missing = reply(
            "<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchEntity</Code>\
             <Message>The role with name x cannot be found.</Message></Error></ErrorResponse>",
        );
        assert!(missing.is_no_such_entity());
        let denied =
            reply("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>");
        assert!(!denied.is_no_such_entity());
    }
}
