//! Request context for policy evaluation.

use rustc_hash::FxHashMap;

use super::matchers::ResourceMatching;
use super::principal::{PrincipalArn, PrincipalType};

use super::context_bags::{
    ConditionValue, NetworkContext, PrincipalContext, RequestBag, ResourceContext, SessionContext,
};

/// Context for an IAM access request.
///
/// Contains all the information needed to evaluate whether an action
/// should be allowed or denied. Use [`RequestContext::builder()`] to construct.
///
/// # Examples
///
/// ```
/// use iam_analyzer::RequestContext;
///
/// // Minimal context with just action and resource
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:s3:::my-bucket/file.txt")
///     .build()
///     .unwrap();
///
/// assert_eq!(ctx.action, "s3:GetObject");
/// assert_eq!(ctx.resource, "arn:aws:s3:::my-bucket/file.txt");
/// ```
///
/// ```
/// use iam_analyzer::RequestContext;
///
/// // Full context with principal and cross-account detection
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:ec2:us-east-1:222222222222:instance/i-123")
///     .principal_arn("arn:aws:iam::111111111111:user/alice")
///     .build()
///     .unwrap();
///
/// // Cross-account is auto-detected from different account IDs
/// assert!(ctx.is_cross_account);
/// // Principal account is auto-extracted from ARN
/// assert_eq!(ctx.principal_account, Some("111111111111".to_string()));
/// ```
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// How resource patterns are compared with `resource`; the engine tries both ways.
    pub(crate) resource_matching: ResourceMatching,
    /// The IAM action being requested (e.g., "s3:GetObject")
    pub action: String,
    /// The resource ARN being accessed
    pub resource: String,
    /// The principal ARN making the request
    pub principal_arn: Option<String>,
    /// The account ID of the principal
    pub principal_account: Option<String>,
    /// The account ID that owns the resource
    pub resource_account: Option<String>,
    /// Whether this is a cross-account request
    pub is_cross_account: bool,
    /// Whether the principal is from the organization's management account.
    /// Management account principals are not affected by SCPs.
    pub is_management_account: bool,
    /// Organization ID of the principal (for aws:PrincipalOrgID condition)
    pub principal_org_id: Option<String>,
    /// Organization paths of the principal (for aws:PrincipalOrgPaths condition)
    /// Format: o-xxxxx/r-xxxx/ou-xxxx-xxxxx/ou-yyyy-yyyyy/
    pub principal_org_paths: Option<Vec<String>>,
    /// Source ARN (for service-to-service calls, aws:SourceArn condition)
    pub source_arn: Option<String>,
    /// Source account (for service-to-service calls, aws:SourceAccount condition)
    pub source_account: Option<String>,
    /// Whether MFA was used for authentication (aws:MultiFactorAuthPresent condition)
    pub mfa_present: Option<bool>,
    /// The AWS region being requested (aws:RequestedRegion condition)
    pub requested_region: Option<String>,
    /// Whether the request came through an AWS service (aws:ViaAWSService condition)
    pub via_aws_service: Option<bool>,
    /// The unique identifier of the principal (aws:userid condition)
    pub principal_userid: Option<String>,
    /// For a role session, the ARN of its role when the caller stated it
    /// (see [`RequestContextBuilder::session_role_arn`]).
    pub session_role_arn: Option<String>,
    /// Service chain for delegated requests (aws:CalledVia, aws:CalledViaFirst, aws:CalledViaLast)
    pub called_via_chain: Vec<String>,
    /// Whether the principal is a service-linked role (bypasses SCPs)
    pub is_service_linked_role: bool,

    // =========================================================================
    // Additional AWS Global Condition Keys (new fields)
    // =========================================================================
    /// Whether the call is made by an AWS service principal (aws:PrincipalIsAWSService)
    pub principal_is_aws_service: Option<bool>,
    /// Name of the AWS service principal making the request (aws:PrincipalServiceName)
    pub principal_service_name: Option<String>,
    /// When temporary security credentials were issued (aws:TokenIssueTime, ISO 8601)
    pub token_issue_time: Option<String>,
    /// Seconds since MFA was authenticated (aws:MultiFactorAuthAge)
    pub mfa_auth_age: Option<u64>,
    /// Source identity from AssumeRole (aws:SourceIdentity)
    pub source_identity: Option<String>,
    /// Identity provider for federated identity (aws:FederatedProvider)
    pub federated_provider: Option<String>,
    /// VPC ID for requests via VPC endpoint (aws:SourceVpc)
    pub source_vpc: Option<String>,
    /// VPC endpoint ID (aws:SourceVpce)
    pub source_vpce: Option<String>,
    /// Source IP inside VPC (aws:VpcSourceIp)
    pub vpc_source_ip: Option<String>,
    /// Organization ID of the resource owner (aws:ResourceOrgID)
    pub resource_org_id: Option<String>,
    /// Organization paths of the resource owner (aws:ResourceOrgPaths)
    pub resource_org_paths: Option<Vec<String>>,
    /// Source principal's organization ID (aws:SourceOrgID)
    pub source_org_id: Option<String>,
    /// Source principal's organization paths (aws:SourceOrgPaths)
    pub source_org_paths: Option<Vec<String>>,

    /// Condition context keys and values
    pub context_keys: FxHashMap<String, Vec<String>>,
    /// Principal tags
    pub principal_tags: FxHashMap<String, String>,
    /// Resource tags
    pub resource_tags: FxHashMap<String, String>,
    /// Request tags (for tag-on-create)
    pub request_tags: FxHashMap<String, String>,

    // =========================================================================
    // Context Bags (new architecture - AWS-style)
    // =========================================================================
    /// Principal context bag - who is making the request
    pub principal_ctx: PrincipalContext,
    /// Resource context bag - what is being accessed
    pub resource_ctx: ResourceContext,
    /// Request context bag - properties of the request itself
    pub request_ctx: RequestBag,
    /// Network context bag - network properties of the request
    pub network_ctx: NetworkContext,
    /// Session context bag - role session properties
    pub session_ctx: SessionContext,
}

impl RequestContext {
    /// Create a new builder for RequestContext.
    pub fn builder() -> RequestContextBuilder {
        RequestContextBuilder::default()
    }

    /// Get a context key value.
    pub fn get_context_key(&self, key: &str) -> Option<&Vec<String>> {
        // Match the storage normalization used by `context_key`/`context_key_multi`
        // so tag keys (e.g. `aws:PrincipalTag/Department`) round-trip.
        let normalized = Self::normalize_context_key(key);
        self.context_keys.get(&normalized)
    }

    /// Get a principal tag value.
    pub fn get_principal_tag(&self, key: &str) -> Option<&String> {
        self.principal_tags.get(key)
    }

    /// Get a resource tag value.
    pub fn get_resource_tag(&self, key: &str) -> Option<&String> {
        self.resource_tags.get(key)
    }

    /// Get a request tag value.
    pub fn get_request_tag(&self, key: &str) -> Option<&String> {
        self.request_tags.get(key)
    }

    /// Get condition value from context bags (new unified lookup).
    ///
    /// This routes to the appropriate context bag based on the key prefix:
    /// - Principal keys (aws:Principal*, aws:userid, aws:username) -> principal_ctx
    /// - Resource keys (aws:Resource*) -> resource_ctx
    /// - Network keys (aws:SourceIp, aws:SourceVpc*, aws:Vpce*, aws:VpcSourceIp) -> network_ctx
    /// - Session keys (aws:MultiFactorAuth*, aws:Token*, aws:Federated*, aws:SourceIdentity,
    ///   aws:AssumedRoot, aws:Chatbot*, aws:Ec2Instance*) -> session_ctx
    /// - All other keys -> request_ctx
    ///
    /// Note: Tag keys (aws:PrincipalTag/*, aws:ResourceTag/*, aws:RequestTag/*) preserve
    /// case for the tag key portion in storage; lookups fall back to a case-insensitive match.
    pub fn get_condition_value(&self, key: &str) -> Option<Vec<String>> {
        let lower = key.to_lowercase();

        // Tag keys: AWS says "Key names are not case sensitive in policy
        // conditions", including the tag-key part, so fall back to a
        // case-insensitive match on the tag name.
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/access_tags.html
        if let Some(rest) = Self::strip_prefix_case_insensitive(key, "aws:principaltag/") {
            return self
                .principal_ctx
                .get_strings(&format!("aws:principaltag/{}", rest))
                .or_else(|| Self::tag_ignore_case(&self.principal_tags, rest));
        }
        if let Some(rest) = Self::strip_prefix_case_insensitive(key, "aws:resourcetag/") {
            return self
                .resource_ctx
                .get_strings(&format!("aws:resourcetag/{}", rest))
                .or_else(|| Self::tag_ignore_case(&self.resource_tags, rest));
        }
        if let Some(rest) = Self::strip_prefix_case_insensitive(key, "aws:requesttag/") {
            return self
                .request_ctx
                .get_strings(&format!("aws:requesttag/{}", rest))
                .or_else(|| Self::tag_ignore_case(&self.request_tags, rest));
        }

        self.bag_value(&lower).and_then(ConditionValue::to_strings)
    }

    /// True if the request has a list of values for this key, even a list of one:
    /// a multivalued key such as `aws:TagKeys`, or one set with
    /// [`RequestContextBuilder::context_key_multi`].
    pub fn is_multivalued(&self, key: &str) -> bool {
        matches!(
            self.bag_value(&Self::normalize_context_key(key)),
            Some(ConditionValue::StringList(values)) if !values.is_empty()
        )
    }

    /// The value of a key, already normalized, from the bag it belongs to.
    fn bag_value(&self, key: &str) -> Option<&ConditionValue> {
        // Route to appropriate bag based on key prefix
        if key.starts_with("aws:principal") || key == "aws:userid" || key == "aws:username" {
            self.principal_ctx.get(key)
        } else if key.starts_with("aws:resource") {
            self.resource_ctx.get(key)
        } else if key.starts_with("aws:sourceip")
            || key.starts_with("aws:sourcevpc")
            || key.starts_with("aws:vpce")
            || key.starts_with("aws:vpcsourceip")
        {
            self.network_ctx.get(key)
        } else if key.starts_with("aws:multifactorauth")
            || key.starts_with("aws:token")
            || key.starts_with("aws:federated")
            || key.starts_with("aws:chatbot")
            || key.starts_with("aws:ec2instance")
            || key == "aws:assumedroot"
            || key == "aws:sourceidentity"
        {
            self.session_ctx.get(key)
        } else {
            // Default to request bag
            self.request_ctx.get(key)
        }
    }

    /// Look up a tag by name, ignoring case.
    fn tag_ignore_case<'a, I>(tags: I, name: &str) -> Option<Vec<String>>
    where
        I: IntoIterator<Item = (&'a String, &'a String)>,
    {
        tags.into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| vec![v.clone()])
    }

    /// Strip a prefix case-insensitively, returning the remainder with original case.
    fn strip_prefix_case_insensitive<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
        let lower_s = s.to_lowercase();
        let lower_prefix = prefix.to_lowercase();
        if lower_s.starts_with(&lower_prefix) {
            Some(&s[prefix.len()..])
        } else {
            None
        }
    }

    /// Normalize a context key for storage.
    ///
    /// For tag keys (`aws:PrincipalTag/*`, `aws:ResourceTag/*`, `aws:RequestTag/*`), lowercases
    /// only the prefix and preserves the tag key portion as written. All other keys are fully lowercased.
    fn normalize_context_key(key: &str) -> String {
        // These prefixes are stored fully lowercased; the tag key portion after '/' keeps its case.
        const TAG_PREFIXES: &[&str] = &["aws:principaltag/", "aws:resourcetag/", "aws:requesttag/"];
        for prefix in TAG_PREFIXES {
            if let Some(rest) = Self::strip_prefix_case_insensitive(key, prefix) {
                return format!("{}{}", prefix, rest);
            }
        }
        key.to_lowercase()
    }

    /// The same request, with resource patterns compared in this way.
    pub(crate) fn with_resource_matching(&self, matching: ResourceMatching) -> Self {
        Self {
            resource_matching: matching,
            ..self.clone()
        }
    }

    /// True if the caller is an IAM user, not a role or a session.
    pub fn is_iam_user(&self) -> bool {
        self.principal_arn
            .as_deref()
            .is_some_and(|arn| PrincipalArn::new(arn).principal_type() == PrincipalType::User)
    }

    /// True if the caller is an account root user (`arn:...:iam::ACCOUNT:root`).
    pub fn is_root_user(&self) -> bool {
        self.principal_arn
            .as_deref()
            .is_some_and(|arn| PrincipalArn::new(arn).is_root_user())
    }
}

/// Builder for RequestContext.
///
/// # Examples
///
/// Data perimeter context with organization and VPC endpoint:
///
/// ```
/// use iam_analyzer::RequestContext;
///
/// // Configure a request through a VPC endpoint with org context
/// let ctx = RequestContext::builder()
///     .action("s3:GetObject")
///     .resource("arn:aws:s3:::my-bucket/file.txt")
///     .principal_arn("arn:aws:iam::123456789012:user/alice")
///     .principal_org_id("o-myorg12345")
///     .resource_org_id("o-myorg12345")
///     .source_vpc("vpc-12345678")
///     .source_vpce("vpce-1a2b3c4d")
///     .vpce_org_id("o-myorg12345")
///     .build()
///     .unwrap();
///
/// assert_eq!(ctx.principal_org_id, Some("o-myorg12345".to_string()));
/// assert_eq!(ctx.source_vpc, Some("vpc-12345678".to_string()));
/// ```
///
/// Service-specific condition keys for S3 encryption:
///
/// ```
/// use iam_analyzer::RequestContext;
///
/// // Request with encryption header required by S3 policy
/// let ctx = RequestContext::builder()
///     .action("s3:PutObject")
///     .resource("arn:aws:s3:::my-bucket/file.txt")
///     .principal_arn("arn:aws:iam::123456789012:user/alice")
///     .context_key("s3:x-amz-server-side-encryption", "AES256")
///     .secure_transport(true)
///     .build()
///     .unwrap();
///
/// // Service-specific keys are accessible via get_condition_value
/// let value = ctx.get_condition_value("s3:x-amz-server-side-encryption");
/// assert_eq!(value, Some(vec!["AES256".to_string()]));
/// ```
#[derive(Debug, Default)]
pub struct RequestContextBuilder {
    action: Option<String>,
    resource: Option<String>,
    principal_arn: Option<String>,
    principal_account: Option<String>,
    resource_account: Option<String>,
    is_cross_account: bool,
    is_management_account: bool,
    principal_org_id: Option<String>,
    principal_org_paths: Option<Vec<String>>,
    source_arn: Option<String>,
    source_account: Option<String>,
    mfa_present: Option<bool>,
    requested_region: Option<String>,
    via_aws_service: Option<bool>,
    principal_userid: Option<String>,
    session_role_arn: Option<String>,
    called_via_chain: Vec<String>,
    is_service_linked_role: bool,
    // New AWS global condition key fields
    principal_is_aws_service: Option<bool>,
    principal_service_name: Option<String>,
    token_issue_time: Option<String>,
    mfa_auth_age: Option<u64>,
    source_identity: Option<String>,
    federated_provider: Option<String>,
    source_vpc: Option<String>,
    source_vpce: Option<String>,
    vpc_source_ip: Option<String>,
    resource_org_id: Option<String>,
    resource_org_paths: Option<Vec<String>>,
    source_org_id: Option<String>,
    source_org_paths: Option<Vec<String>>,
    // Context keys and tags
    context_keys: FxHashMap<String, Vec<String>>,
    principal_tags: FxHashMap<String, String>,
    resource_tags: FxHashMap<String, String>,
    request_tags: FxHashMap<String, String>,
    // Context bags (new architecture)
    principal_ctx: PrincipalContext,
    resource_ctx: ResourceContext,
    request_ctx: RequestBag,
    network_ctx: NetworkContext,
    session_ctx: SessionContext,
}

impl RequestContextBuilder {
    /// Set the action.
    pub fn action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }

    /// Set the resource ARN.
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Set the principal ARN.
    pub fn principal_arn(mut self, principal: impl Into<String>) -> Self {
        let arn = principal.into();
        self.principal_arn = Some(arn.clone());
        // For a role session, aws:PrincipalArn is the role ARN, not the session ARN.
        let key_arn = match &self.session_role_arn {
            Some(role_arn) => role_arn.clone(),
            None => PrincipalArn::new(&arn).session_role_arn().unwrap_or(arn),
        };
        self.principal_ctx
            .set("aws:principalarn", ConditionValue::String(key_arn));
        self
    }

    /// State the role a role session belongs to. It can be given before or
    /// after the principal ARN.
    ///
    /// A role ARN carries the role's path and a session ARN does not:
    ///
    /// > `arn:aws:iam::account:role/role-name-with-path`
    /// > `arn:aws:sts::account:assumed-role/role-name/role-session-name`
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html>
    ///
    /// So the role ARN cannot be worked out from the session ARN when the
    /// role has a path, and `aws:PrincipalArn` needs it:
    ///
    /// > For IAM roles, the request context returns the ARN of the role,
    /// > not the ARN of the user that assumed the role.
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html>
    ///
    /// With it set, a role named in a `Principal` element covers the
    /// session only if it is this role, path included. Without it, the role
    /// is taken to have no path for `aws:PrincipalArn`, and any role of the
    /// session's role name matches in `Principal`.
    pub fn session_role_arn(mut self, role_arn: impl Into<String>) -> Self {
        let role_arn = role_arn.into();
        self.principal_ctx
            .set("aws:principalarn", ConditionValue::String(role_arn.clone()));
        self.session_role_arn = Some(role_arn);
        self
    }

    /// Set the principal account ID.
    pub fn principal_account(mut self, account: impl Into<String>) -> Self {
        let acct = account.into();
        self.principal_account = Some(acct.clone());
        self.principal_ctx
            .set("aws:principalaccount", ConditionValue::String(acct));
        self
    }

    /// Set the resource account ID.
    pub fn resource_account(mut self, account: impl Into<String>) -> Self {
        let acct = account.into();
        self.resource_account = Some(acct.clone());
        self.resource_ctx
            .set("aws:resourceaccount", ConditionValue::String(acct));
        self
    }

    /// Set whether this is a cross-account request.
    pub fn cross_account(mut self, is_cross: bool) -> Self {
        self.is_cross_account = is_cross;
        self
    }

    /// Set whether the principal is from the organization's management account.
    /// Management account principals are not affected by SCPs.
    pub fn management_account(mut self, is_management: bool) -> Self {
        self.is_management_account = is_management;
        self
    }

    /// Set the organization ID of the principal.
    pub fn principal_org_id(mut self, org_id: impl Into<String>) -> Self {
        let id = org_id.into();
        self.principal_org_id = Some(id.clone());
        self.principal_ctx
            .set("aws:principalorgid", ConditionValue::String(id));
        self
    }

    /// Set the organization paths of the principal (aws:PrincipalOrgPaths).
    pub fn principal_org_paths(mut self, paths: Vec<String>) -> Self {
        self.principal_org_paths = Some(paths.clone());
        self.principal_ctx
            .set("aws:principalorgpaths", ConditionValue::StringList(paths));
        self
    }

    /// Set the source ARN (for service-to-service calls).
    pub fn source_arn(mut self, arn: impl Into<String>) -> Self {
        let a = arn.into();
        self.source_arn = Some(a.clone());
        self.request_ctx
            .set("aws:sourcearn", ConditionValue::String(a));
        self
    }

    /// Set the source account (for service-to-service calls).
    pub fn source_account(mut self, account: impl Into<String>) -> Self {
        let acct = account.into();
        self.source_account = Some(acct.clone());
        self.request_ctx
            .set("aws:sourceaccount", ConditionValue::String(acct));
        self
    }

    /// Set whether MFA was used for authentication.
    pub fn mfa_present(mut self, present: bool) -> Self {
        self.mfa_present = Some(present);
        self.session_ctx
            .set("aws:multifactorauthpresent", ConditionValue::Bool(present));
        self
    }

    /// Set the requested region (aws:RequestedRegion).
    pub fn requested_region(mut self, region: impl Into<String>) -> Self {
        let r = region.into();
        self.requested_region = Some(r.clone());
        self.request_ctx
            .set("aws:requestedregion", ConditionValue::String(r));
        self
    }

    /// Set whether the request came through an AWS service (aws:ViaAWSService).
    pub fn via_aws_service(mut self, via_service: bool) -> Self {
        self.via_aws_service = Some(via_service);
        self.request_ctx
            .set("aws:viaawsservice", ConditionValue::Bool(via_service));
        self
    }

    /// Set the unique identifier of the principal (aws:userid).
    pub fn principal_userid(mut self, userid: impl Into<String>) -> Self {
        let id = userid.into();
        self.principal_userid = Some(id.clone());
        self.principal_ctx
            .set("aws:userid", ConditionValue::String(id));
        self
    }

    /// Add a service to the CalledVia chain.
    pub fn called_via(mut self, service: impl Into<String>) -> Self {
        let svc = service.into();
        self.called_via_chain.push(svc.clone());
        // Update the CalledVia list and derived values
        self.request_ctx.set(
            "aws:calledvia",
            ConditionValue::StringList(self.called_via_chain.clone()),
        );
        if let Some(first) = self.called_via_chain.first() {
            self.request_ctx
                .set("aws:calledviafirst", ConditionValue::String(first.clone()));
        }
        self.request_ctx
            .set("aws:calledvialast", ConditionValue::String(svc));
        self
    }

    /// Set whether the principal is a service-linked role.
    pub fn service_linked_role(mut self, is_slr: bool) -> Self {
        self.is_service_linked_role = is_slr;
        self
    }

    // =========================================================================
    // New AWS Global Condition Key Methods
    // =========================================================================

    /// Set whether the principal is an AWS service (aws:PrincipalIsAWSService).
    pub fn principal_is_aws_service(mut self, is_service: bool) -> Self {
        self.principal_is_aws_service = Some(is_service);
        self.principal_ctx.set(
            "aws:principalisawsservice",
            ConditionValue::Bool(is_service),
        );
        self
    }

    /// Set the AWS service principal name (aws:PrincipalServiceName).
    ///
    /// This also automatically sets `aws:PrincipalIsAWSService` to `true`.
    pub fn principal_service_name(mut self, name: impl Into<String>) -> Self {
        let n = name.into();
        self.principal_service_name = Some(n.clone());
        self.principal_ctx
            .set("aws:principalservicename", ConditionValue::String(n));
        // Auto-set PrincipalIsAWSService when a service name is provided
        self.principal_is_aws_service = Some(true);
        self.principal_ctx
            .set("aws:principalisawsservice", ConditionValue::Bool(true));
        self
    }

    /// Set when temporary credentials were issued (aws:TokenIssueTime, ISO 8601).
    pub fn token_issue_time(mut self, time: impl Into<String>) -> Self {
        let t = time.into();
        self.token_issue_time = Some(t.clone());
        self.session_ctx
            .set("aws:tokenissuetime", ConditionValue::DateTime(t));
        self
    }

    /// Set seconds since MFA authentication (aws:MultiFactorAuthAge).
    pub fn mfa_auth_age(mut self, age_seconds: u64) -> Self {
        self.mfa_auth_age = Some(age_seconds);
        self.session_ctx.set(
            "aws:multifactorauthage",
            ConditionValue::Integer(age_seconds as i64),
        );
        self
    }

    /// Set the source identity from AssumeRole (aws:SourceIdentity).
    pub fn source_identity(mut self, identity: impl Into<String>) -> Self {
        let id = identity.into();
        self.source_identity = Some(id.clone());
        self.session_ctx
            .set("aws:sourceidentity", ConditionValue::String(id));
        self
    }

    /// Set the federated identity provider (aws:FederatedProvider).
    pub fn federated_provider(mut self, provider: impl Into<String>) -> Self {
        let p = provider.into();
        self.federated_provider = Some(p.clone());
        self.session_ctx
            .set("aws:federatedprovider", ConditionValue::String(p));
        self
    }

    /// Set the source VPC ID (aws:SourceVpc).
    pub fn source_vpc(mut self, vpc_id: impl Into<String>) -> Self {
        let id = vpc_id.into();
        self.source_vpc = Some(id.clone());
        self.network_ctx
            .set("aws:sourcevpc", ConditionValue::String(id));
        self
    }

    /// Set the source VPC endpoint ID (aws:SourceVpce).
    pub fn source_vpce(mut self, vpce_id: impl Into<String>) -> Self {
        let id = vpce_id.into();
        self.source_vpce = Some(id.clone());
        self.network_ctx
            .set("aws:sourcevpce", ConditionValue::String(id));
        self
    }

    /// Set the VPC source IP address (aws:VpcSourceIp).
    pub fn vpc_source_ip(mut self, ip: impl Into<String>) -> Self {
        let addr = ip.into();
        self.vpc_source_ip = Some(addr.clone());
        self.network_ctx
            .set("aws:vpcsourceip", ConditionValue::IpAddress(addr));
        self
    }

    /// Set the resource owner's organization ID (aws:ResourceOrgID).
    pub fn resource_org_id(mut self, org_id: impl Into<String>) -> Self {
        let id = org_id.into();
        self.resource_org_id = Some(id.clone());
        self.resource_ctx
            .set("aws:resourceorgid", ConditionValue::String(id));
        self
    }

    /// Set the resource owner's organization paths (aws:ResourceOrgPaths).
    pub fn resource_org_paths(mut self, paths: Vec<impl Into<String>>) -> Self {
        let p: Vec<String> = paths.into_iter().map(|p| p.into()).collect();
        self.resource_org_paths = Some(p.clone());
        self.resource_ctx
            .set("aws:resourceorgpaths", ConditionValue::StringList(p));
        self
    }

    /// Set the source principal's organization ID (aws:SourceOrgID).
    pub fn source_org_id(mut self, org_id: impl Into<String>) -> Self {
        let id = org_id.into();
        self.source_org_id = Some(id.clone());
        self.request_ctx
            .set("aws:sourceorgid", ConditionValue::String(id));
        self
    }

    /// Set the source principal's organization paths (aws:SourceOrgPaths).
    pub fn source_org_paths(mut self, paths: Vec<impl Into<String>>) -> Self {
        let p: Vec<String> = paths.into_iter().map(|p| p.into()).collect();
        self.source_org_paths = Some(p.clone());
        self.request_ctx
            .set("aws:sourceorgpaths", ConditionValue::StringList(p));
        self
    }

    // =========================================================================
    // Additional AWS Global Condition Keys (Phase 4)
    // =========================================================================

    /// Set the list of AWS service principal names (aws:PrincipalServiceNamesList).
    /// Multi-valued version of PrincipalServiceName.
    ///
    /// This also automatically sets `aws:PrincipalIsAWSService` to `true` if the list is non-empty.
    pub fn principal_service_names_list(mut self, names: Vec<impl Into<String>>) -> Self {
        let n: Vec<String> = names.into_iter().map(|s| s.into()).collect();
        // Auto-set PrincipalIsAWSService when service names are provided
        if !n.is_empty() {
            self.principal_is_aws_service = Some(true);
            self.principal_ctx
                .set("aws:principalisawsservice", ConditionValue::Bool(true));
        }
        self.principal_ctx.set(
            "aws:principalservicenameslist",
            ConditionValue::StringList(n),
        );
        self
    }

    /// Set whether this is an assumed root session (aws:AssumedRoot).
    pub fn assumed_root(mut self, is_assumed_root: bool) -> Self {
        self.session_ctx
            .set("aws:assumedroot", ConditionValue::Bool(is_assumed_root));
        self
    }

    /// Set the AWS Chatbot source ARN (aws:ChatbotSourceArn).
    pub fn chatbot_source_arn(mut self, arn: impl Into<String>) -> Self {
        self.session_ctx
            .set("aws:chatbotsourcearn", ConditionValue::String(arn.into()));
        self
    }

    /// Set the VPC where EC2 instance role credentials originated (aws:Ec2InstanceSourceVpc).
    pub fn ec2_instance_source_vpc(mut self, vpc_id: impl Into<String>) -> Self {
        self.session_ctx.set(
            "aws:ec2instancesourcevpc",
            ConditionValue::String(vpc_id.into()),
        );
        self
    }

    /// Set the private IPv4 of the EC2 instance (aws:Ec2InstanceSourcePrivateIPv4).
    pub fn ec2_instance_source_private_ipv4(mut self, ip: impl Into<String>) -> Self {
        self.session_ctx.set(
            "aws:ec2instancesourceprivateipv4",
            ConditionValue::IpAddress(ip.into()),
        );
        self
    }

    /// Set the source IP address (aws:SourceIp).
    pub fn source_ip(mut self, ip: impl Into<String>) -> Self {
        self.network_ctx
            .set("aws:sourceip", ConditionValue::IpAddress(ip.into()));
        self
    }

    /// Set the source VPC ARN (aws:SourceVpcArn).
    pub fn source_vpc_arn(mut self, arn: impl Into<String>) -> Self {
        self.network_ctx
            .set("aws:sourcevpcarn", ConditionValue::String(arn.into()));
        self
    }

    /// Set the VPC endpoint owner account (aws:VpceAccount).
    pub fn vpce_account(mut self, account: impl Into<String>) -> Self {
        self.network_ctx
            .set("aws:vpceaccount", ConditionValue::String(account.into()));
        self
    }

    /// Set the VPC endpoint owner organization ID (aws:VpceOrgID).
    pub fn vpce_org_id(mut self, org_id: impl Into<String>) -> Self {
        self.network_ctx
            .set("aws:vpceorgid", ConditionValue::String(org_id.into()));
        self
    }

    /// Set the VPC endpoint owner organization paths (aws:VpceOrgPaths).
    pub fn vpce_org_paths(mut self, paths: Vec<impl Into<String>>) -> Self {
        let p: Vec<String> = paths.into_iter().map(|s| s.into()).collect();
        self.network_ctx
            .set("aws:vpceorgpaths", ConditionValue::StringList(p));
        self
    }

    /// Set whether the request used HTTPS (aws:SecureTransport).
    pub fn secure_transport(mut self, is_secure: bool) -> Self {
        self.request_ctx
            .set("aws:securetransport", ConditionValue::Bool(is_secure));
        self
    }

    /// Set the current time (aws:CurrentTime, ISO 8601 format).
    pub fn current_time(mut self, time: impl Into<String>) -> Self {
        self.request_ctx
            .set("aws:currenttime", ConditionValue::DateTime(time.into()));
        self
    }

    /// Set the epoch time (aws:EpochTime, seconds since epoch).
    pub fn epoch_time(mut self, epoch: i64) -> Self {
        self.request_ctx
            .set("aws:epochtime", ConditionValue::Integer(epoch));
        self
    }

    /// Set the HTTP referer header (aws:referer).
    pub fn referer(mut self, referer: impl Into<String>) -> Self {
        self.request_ctx
            .set("aws:referer", ConditionValue::String(referer.into()));
        self
    }

    /// Set the HTTP user agent (aws:UserAgent).
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.request_ctx
            .set("aws:useragent", ConditionValue::String(user_agent.into()));
        self
    }

    /// Set whether this is an MCP service action (aws:IsMcpServiceAction).
    pub fn is_mcp_service_action(mut self, is_mcp: bool) -> Self {
        self.request_ctx
            .set("aws:ismcpserviceaction", ConditionValue::Bool(is_mcp));
        self
    }

    /// Add a context key with a single value.
    ///
    /// This also adds the key to the appropriate context bag based on the key prefix.
    ///
    /// Tag keys (`aws:PrincipalTag/*`, `aws:ResourceTag/*`, `aws:RequestTag/*`) are stored
    /// with the prefix lowercased and the tag key portion preserved as-is, because AWS
    /// treats tag keys as case-sensitive.
    pub fn context_key(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key_str = key.into();
        let val_str = value.into();
        let normalized_key = RequestContext::normalize_context_key(&key_str);
        self.context_keys
            .entry(normalized_key.clone())
            .or_default()
            .push(val_str.clone());
        // Also add to appropriate bag
        self.add_to_bag(&normalized_key, ConditionValue::String(val_str));
        self
    }

    /// Add a context key with multiple values.
    ///
    /// Tag keys (`aws:PrincipalTag/*`, `aws:ResourceTag/*`, `aws:RequestTag/*`) are stored
    /// with the prefix lowercased and the tag key portion preserved as-is, because AWS
    /// treats tag keys as case-sensitive.
    pub fn context_key_multi(
        mut self,
        key: impl Into<String>,
        values: Vec<impl Into<String>>,
    ) -> Self {
        let key_str = key.into();
        let vals: Vec<String> = values.into_iter().map(|v| v.into()).collect();
        let normalized_key = RequestContext::normalize_context_key(&key_str);
        let entry = self.context_keys.entry(normalized_key.clone()).or_default();
        entry.extend(vals.clone());
        // Also add to appropriate bag
        self.add_to_bag(&normalized_key, ConditionValue::StringList(vals));
        self
    }

    /// Add a principal tag.
    ///
    /// Condition keys match the tag key case-insensitively.
    pub fn principal_tag(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let k = key.into();
        let v = value.into();
        self.principal_tags.insert(k.clone(), v.clone());
        // Store with original case for tag key
        self.principal_ctx.set(
            &format!("aws:principaltag/{}", k),
            ConditionValue::String(v),
        );
        self
    }

    /// Add a resource tag.
    ///
    /// Condition keys match the tag key case-insensitively.
    pub fn resource_tag(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let k = key.into();
        let v = value.into();
        self.resource_tags.insert(k.clone(), v.clone());
        // Store with original case for tag key
        self.resource_ctx
            .set(&format!("aws:resourcetag/{}", k), ConditionValue::String(v));
        self
    }

    /// Add a request tag.
    ///
    /// Condition keys match the tag key case-insensitively.
    /// Adding a request tag also updates `aws:TagKeys` to include the new key.
    pub fn request_tag(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let k = key.into();
        let v = value.into();
        self.request_tags.insert(k.clone(), v.clone());
        // Store with original case for tag key
        self.request_ctx
            .set(&format!("aws:requesttag/{}", k), ConditionValue::String(v));
        // Also update aws:TagKeys
        let tag_keys = self.request_ctx.get_request_tag_keys();
        self.request_ctx
            .set("aws:tagkeys", ConditionValue::StringList(tag_keys));
        self
    }

    /// Set explicit tag keys for `aws:TagKeys`.
    ///
    /// This merges the provided keys with any keys already derived from
    /// [`request_tag`](Self::request_tag) calls. Duplicates are removed while
    /// preserving original casing.
    ///
    /// Use this when the request declares which tag keys are being set (e.g. a
    /// `CreateTags` call) without supplying tag values in the evaluation context.
    pub fn explicit_tag_keys(mut self, keys: Vec<impl Into<String>>) -> Self {
        let new_keys: Vec<String> = keys.into_iter().map(|k| k.into()).collect();
        // Start from keys already derived from request tags in the bag
        let mut merged = self.request_ctx.get_request_tag_keys();
        for k in new_keys {
            if !merged.contains(&k) {
                merged.push(k);
            }
        }
        self.request_ctx
            .set("aws:tagkeys", ConditionValue::StringList(merged));
        self
    }

    /// Helper to add a value to the appropriate context bag based on key prefix.
    fn add_to_bag(&mut self, key: &str, value: ConditionValue) {
        if key.starts_with("aws:principal") || key == "aws:userid" || key == "aws:username" {
            self.principal_ctx.set(key, value);
        } else if key.starts_with("aws:resource") {
            self.resource_ctx.set(key, value);
        } else if key.starts_with("aws:sourceip")
            || key.starts_with("aws:sourcevpc")
            || key.starts_with("aws:vpce")
            || key.starts_with("aws:vpcsourceip")
        {
            self.network_ctx.set(key, value);
        } else if key.starts_with("aws:multifactorauth")
            || key.starts_with("aws:token")
            || key.starts_with("aws:federated")
            || key.starts_with("aws:chatbot")
            || key.starts_with("aws:ec2instance")
            || key == "aws:assumedroot"
            || key == "aws:sourceidentity"
        {
            self.session_ctx.set(key, value);
        } else {
            // Default to request bag
            self.request_ctx.set(key, value);
        }
    }

    /// Build the RequestContext.
    #[must_use = "building may fail, check the Result"]
    pub fn build(self) -> crate::error::Result<RequestContext> {
        let action = self
            .action
            .ok_or_else(|| crate::error::Error::MissingField("action".to_string()))?;
        let resource = self
            .resource
            .ok_or_else(|| crate::error::Error::MissingField("resource".to_string()))?;

        // Auto-detect principal account from principal ARN if not explicitly set
        let principal_account = self.principal_account.or_else(|| {
            self.principal_arn.as_ref().and_then(|arn| {
                if arn.starts_with("arn:") {
                    crate::arn::Arn::parse(arn)
                        .ok()
                        .and_then(|parsed| parsed.account_id().map(|s| s.to_string()))
                } else {
                    None
                }
            })
        });

        // Auto-detect resource account from resource ARN if not explicitly set
        let resource_account = self.resource_account.or_else(|| {
            // Try to parse the resource as an ARN and extract the account
            if resource.starts_with("arn:") {
                // Only a 12-digit account ID counts. AWS-owned resources carry
                // "aws" in the account field (e.g. arn:aws:iam::aws:contextProvider/...,
                // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html).
                crate::arn::Arn::parse(&resource)
                    .ok()
                    .and_then(|arn| arn.account_id().map(|s| s.to_string()))
                    .filter(|a| a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit()))
            } else {
                None
            }
        });

        // Auto-detect requested region from resource ARN if not explicitly set.
        // This is a convenience ASSUMPTION, not AWS behavior: AWS defines
        // aws:RequestedRegion as "the AWS Region that was called in the request"
        // (global services such as IAM are always us-east-1). Set it explicitly
        // when it matters.
        let requested_region = self.requested_region.or_else(|| {
            if resource.starts_with("arn:") {
                crate::arn::Arn::parse(&resource).ok().and_then(|arn| {
                    if arn.region.is_empty() || arn.region.contains(['*', '?']) {
                        None
                    } else {
                        Some(arn.region)
                    }
                })
            } else {
                None
            }
        });

        // Auto-detect source account from source ARN if not explicitly set
        let source_account = self.source_account.or_else(|| {
            self.source_arn.as_ref().and_then(|arn| {
                if arn.starts_with("arn:") {
                    crate::arn::Arn::parse(arn)
                        .ok()
                        .and_then(|parsed| parsed.account_id().map(|s| s.to_string()))
                } else {
                    None
                }
            })
        });

        // Determine if cross-account based on principal and resource accounts
        let is_cross_account = self.is_cross_account
            || match (&principal_account, &resource_account) {
                (Some(p), Some(r)) => p != r,
                _ => false,
            };

        // Auto-detect service-linked role from principal ARN if not explicitly set
        let is_service_linked_role = self.is_service_linked_role
            || self
                .principal_arn
                .as_ref()
                .is_some_and(|arn| PrincipalArn::new(arn).is_service_linked_role());

        // Populate aws:PrincipalType based on principal ARN
        let mut principal_ctx = self.principal_ctx;
        if let Some(ref arn) = self.principal_arn
            && !principal_ctx.contains("aws:principaltype")
        {
            let principal_type = PrincipalArn::new(arn).principal_type();
            principal_ctx.set(
                "aws:principaltype",
                ConditionValue::String(principal_type.to_string()),
            );
        }

        // Populate aws:PrincipalAccount with auto-detected or explicit value
        if let Some(ref acct) = principal_account {
            principal_ctx.set("aws:principalaccount", ConditionValue::String(acct.clone()));
        }

        // AWS: aws:username "is always included in the request context for IAM
        // users. Anonymous requests and requests that are made using the AWS
        // account root user or IAM roles do not include this key."
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
        if !principal_ctx.contains("aws:username")
            && let Some(name) = self
                .principal_arn
                .as_deref()
                .and_then(|arn| PrincipalArn::new(arn).username())
        {
            principal_ctx.set("aws:username", ConditionValue::String(name.to_string()));
        }

        // AWS: aws:ResourceAccount "is always included in the request context
        // for most service actions." (same page)
        let mut resource_ctx = self.resource_ctx;
        if !resource_ctx.contains("aws:resourceaccount")
            && let Some(ref acct) = resource_account
        {
            resource_ctx.set("aws:resourceaccount", ConditionValue::String(acct.clone()));
        }

        // AWS: aws:PrincipalIsAWSService "is present in the request context for
        // all signed API requests that use AWS credentials" and is "set to
        // false if the service uses the credentials of an IAM principal".
        // (same page)
        if (self.principal_arn.is_some() || principal_account.is_some())
            && !principal_ctx.contains("aws:principalisawsservice")
        {
            principal_ctx.set("aws:principalisawsservice", ConditionValue::Bool(false));
        }

        // Populate request context with auto-detected values
        let mut request_ctx = self.request_ctx;
        // AWS: aws:CurrentTime, aws:EpochTime and aws:ViaAWSService are each
        // "always included in the request context"; aws:ViaAWSService "returns
        // false when the principal makes the call directly". (same page)
        if !request_ctx.contains("aws:currenttime") {
            request_ctx.set(
                "aws:currenttime",
                ConditionValue::DateTime(RequestContext::current_time()),
            );
        }
        if !request_ctx.contains("aws:epochtime") {
            request_ctx.set(
                "aws:epochtime",
                ConditionValue::String(RequestContext::epoch_time()),
            );
        }
        if !request_ctx.contains("aws:viaawsservice") {
            request_ctx.set(
                "aws:viaawsservice",
                ConditionValue::Bool(!self.called_via_chain.is_empty()),
            );
        }
        if let Some(ref region) = requested_region {
            request_ctx.set(
                "aws:requestedregion",
                ConditionValue::String(region.clone()),
            );
        }
        if let Some(ref acct) = source_account {
            request_ctx.set("aws:sourceaccount", ConditionValue::String(acct.clone()));
        }

        Ok(RequestContext {
            resource_matching: ResourceMatching::default(),
            action,
            resource,
            principal_arn: self.principal_arn,
            principal_account,
            resource_account,
            is_cross_account,
            is_management_account: self.is_management_account,
            principal_org_id: self.principal_org_id,
            principal_org_paths: self.principal_org_paths,
            source_arn: self.source_arn,
            source_account,
            mfa_present: self.mfa_present,
            requested_region,
            via_aws_service: self.via_aws_service,
            principal_userid: self.principal_userid,
            session_role_arn: self.session_role_arn,
            called_via_chain: self.called_via_chain,
            is_service_linked_role,
            // New global condition key fields
            principal_is_aws_service: self.principal_is_aws_service,
            principal_service_name: self.principal_service_name,
            token_issue_time: self.token_issue_time,
            mfa_auth_age: self.mfa_auth_age,
            source_identity: self.source_identity,
            federated_provider: self.federated_provider,
            source_vpc: self.source_vpc,
            source_vpce: self.source_vpce,
            vpc_source_ip: self.vpc_source_ip,
            resource_org_id: self.resource_org_id,
            resource_org_paths: self.resource_org_paths,
            source_org_id: self.source_org_id,
            source_org_paths: self.source_org_paths,
            // Context keys and tags
            context_keys: self.context_keys,
            principal_tags: self.principal_tags,
            resource_tags: self.resource_tags,
            request_tags: self.request_tags,
            // Context bags (new architecture)
            principal_ctx,
            resource_ctx,
            request_ctx,
            network_ctx: self.network_ctx,
            session_ctx: self.session_ctx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_minimal_context() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .build()
            .unwrap();

        assert_eq!(ctx.action, "s3:GetObject");
        assert_eq!(ctx.resource, "arn:aws:s3:::my-bucket/file.txt");
        assert!(!ctx.is_cross_account);
    }

    #[test]
    fn test_build_with_principal() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .principal_account("123456789012")
            .build()
            .unwrap();

        assert_eq!(
            ctx.principal_arn,
            Some("arn:aws:iam::123456789012:user/alice".to_string())
        );
        assert_eq!(ctx.principal_account, Some("123456789012".to_string()));
    }

    #[test]
    fn test_cross_account_detection() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .principal_account("111111111111")
            .resource_account("222222222222")
            .build()
            .unwrap();

        assert!(ctx.is_cross_account);
    }

    #[test]
    fn test_same_account() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .principal_account("123456789012")
            .resource_account("123456789012")
            .build()
            .unwrap();

        assert!(!ctx.is_cross_account);
    }

    #[test]
    fn test_auto_detect_resource_account() {
        // Resource ARN with account ID should auto-populate resource_account
        let ctx = RequestContext::builder()
            .action("ec2:DescribeInstances")
            .resource("arn:aws:ec2:us-east-1:222222222222:instance/i-12345")
            .principal_account("111111111111")
            .build()
            .unwrap();

        // Should auto-detect resource account from ARN
        assert_eq!(ctx.resource_account, Some("222222222222".to_string()));
        // Should auto-detect cross-account
        assert!(ctx.is_cross_account);
    }

    #[test]
    fn test_auto_detect_same_account() {
        // When accounts match, should not be cross-account
        let ctx = RequestContext::builder()
            .action("ec2:DescribeInstances")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-12345")
            .principal_account("123456789012")
            .build()
            .unwrap();

        assert_eq!(ctx.resource_account, Some("123456789012".to_string()));
        assert!(!ctx.is_cross_account);
    }

    #[test]
    fn test_auto_detect_service_linked_role() {
        // Service-linked role ARN should auto-set is_service_linked_role
        let ctx = RequestContext::builder()
            .action("rds:CreateDBInstance")
            .resource("arn:aws:rds:us-east-1:123456789012:db:mydb")
            .principal_arn("arn:aws:iam::123456789012:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS")
            .build()
            .unwrap();

        // Should auto-detect service-linked role
        assert!(ctx.is_service_linked_role);
    }

    #[test]
    fn test_regular_role_not_slr() {
        // Regular role should not be detected as service-linked
        let ctx = RequestContext::builder()
            .action("rds:CreateDBInstance")
            .resource("arn:aws:rds:us-east-1:123456789012:db:mydb")
            .principal_arn("arn:aws:iam::123456789012:role/MyRole")
            .build()
            .unwrap();

        assert!(!ctx.is_service_linked_role);
    }

    #[test]
    fn test_s3_bucket_no_account_in_arn() {
        // S3 bucket ARNs don't have account ID
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .principal_account("123456789012")
            .build()
            .unwrap();

        // No account in ARN, so resource_account stays None
        assert_eq!(ctx.resource_account, None);
        // Can't determine cross-account without resource account
        assert!(!ctx.is_cross_account);
    }

    #[test]
    fn test_explicit_resource_account_overrides_arn() {
        // Explicit resource_account should be used even if ARN has an account
        let ctx = RequestContext::builder()
            .action("ec2:DescribeInstances")
            .resource("arn:aws:ec2:us-east-1:222222222222:instance/i-12345")
            .principal_account("111111111111")
            .resource_account("333333333333") // Explicitly set different account
            .build()
            .unwrap();

        // Explicit account takes precedence
        assert_eq!(ctx.resource_account, Some("333333333333".to_string()));
        assert!(ctx.is_cross_account);
    }

    #[test]
    fn test_context_keys() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .context_key("aws:SourceIp", "192.168.1.100")
            .context_key("aws:SecureTransport", "true")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_context_key("aws:sourceip"),
            Some(&vec!["192.168.1.100".to_string()])
        );
    }

    #[test]
    fn test_tags() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .principal_tag("Department", "Engineering")
            .resource_tag("Environment", "Production")
            .request_tag("CostCenter", "12345")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_principal_tag("Department"),
            Some(&"Engineering".to_string())
        );
        assert_eq!(
            ctx.get_resource_tag("Environment"),
            Some(&"Production".to_string())
        );
        assert_eq!(
            ctx.get_request_tag("CostCenter"),
            Some(&"12345".to_string())
        );
    }

    #[test]
    fn test_missing_action() {
        let result = RequestContext::builder()
            .resource("arn:aws:s3:::my-bucket/file.txt")
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_missing_resource() {
        let result = RequestContext::builder().action("s3:GetObject").build();

        assert!(result.is_err());
    }

    // =========================================================================
    // Phase 4 Condition Key Tests
    // =========================================================================

    #[test]
    fn test_network_context_keys() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .source_ip("192.168.1.100")
            .source_vpc("vpc-12345")
            .source_vpc_arn("arn:aws:ec2:us-east-1:123456789012:vpc/vpc-12345")
            .source_vpce("vpce-67890")
            .vpc_source_ip("10.0.0.1")
            .vpce_account("111111111111")
            .vpce_org_id("o-abc123")
            .vpce_org_paths(vec!["o-abc123/r-root/ou-123"])
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:SourceIp"),
            Some(vec!["192.168.1.100".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:SourceVpc"),
            Some(vec!["vpc-12345".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:SourceVpcArn"),
            Some(vec![
                "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-12345".to_string()
            ])
        );
        assert_eq!(
            ctx.get_condition_value("aws:SourceVpce"),
            Some(vec!["vpce-67890".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:VpcSourceIp"),
            Some(vec!["10.0.0.1".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:VpceAccount"),
            Some(vec!["111111111111".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:VpceOrgID"),
            Some(vec!["o-abc123".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:VpceOrgPaths"),
            Some(vec!["o-abc123/r-root/ou-123".to_string()])
        );
    }

    #[test]
    fn test_session_context_keys() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .mfa_present(true)
            .mfa_auth_age(300)
            .token_issue_time("2024-01-15T10:30:00Z")
            .source_identity("john@example.com")
            .federated_provider("arn:aws:iam::123456789012:saml-provider/ADFS")
            .assumed_root(false)
            .chatbot_source_arn("arn:aws:chatbot::123456789012:chat-configuration/slack-channel")
            .ec2_instance_source_vpc("vpc-99999")
            .ec2_instance_source_private_ipv4("172.16.0.50")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:MultiFactorAuthPresent"),
            Some(vec!["true".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:MultiFactorAuthAge"),
            Some(vec!["300".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:TokenIssueTime"),
            Some(vec!["2024-01-15T10:30:00Z".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:SourceIdentity"),
            Some(vec!["john@example.com".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:FederatedProvider"),
            Some(vec![
                "arn:aws:iam::123456789012:saml-provider/ADFS".to_string()
            ])
        );
        assert_eq!(
            ctx.get_condition_value("aws:AssumedRoot"),
            Some(vec!["false".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:ChatbotSourceArn"),
            Some(vec![
                "arn:aws:chatbot::123456789012:chat-configuration/slack-channel".to_string()
            ])
        );
        assert_eq!(
            ctx.get_condition_value("aws:Ec2InstanceSourceVpc"),
            Some(vec!["vpc-99999".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:Ec2InstanceSourcePrivateIPv4"),
            Some(vec!["172.16.0.50".to_string()])
        );
    }

    #[test]
    fn test_request_context_keys() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .requested_region("us-east-1")
            .via_aws_service(true)
            .secure_transport(true)
            .referer("https://console.aws.amazon.com/")
            .user_agent("aws-cli/2.0")
            .is_mcp_service_action(false)
            .current_time("2024-01-15T12:00:00Z")
            .epoch_time(1705320000)
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:RequestedRegion"),
            Some(vec!["us-east-1".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:ViaAWSService"),
            Some(vec!["true".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:SecureTransport"),
            Some(vec!["true".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:referer"),
            Some(vec!["https://console.aws.amazon.com/".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:UserAgent"),
            Some(vec!["aws-cli/2.0".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:IsMcpServiceAction"),
            Some(vec!["false".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:CurrentTime"),
            Some(vec!["2024-01-15T12:00:00Z".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:EpochTime"),
            Some(vec!["1705320000".to_string()])
        );
    }

    #[test]
    fn test_principal_service_names_list() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_service_names_list(vec!["lambda.amazonaws.com", "events.amazonaws.com"])
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:PrincipalServiceNamesList"),
            Some(vec![
                "lambda.amazonaws.com".to_string(),
                "events.amazonaws.com".to_string()
            ])
        );
    }

    #[test]
    fn test_called_via_chain() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .called_via("athena.amazonaws.com")
            .called_via("glue.amazonaws.com")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:CalledVia"),
            Some(vec![
                "athena.amazonaws.com".to_string(),
                "glue.amazonaws.com".to_string()
            ])
        );
        assert_eq!(
            ctx.get_condition_value("aws:CalledViaFirst"),
            Some(vec!["athena.amazonaws.com".to_string()])
        );
        assert_eq!(
            ctx.get_condition_value("aws:CalledViaLast"),
            Some(vec!["glue.amazonaws.com".to_string()])
        );
    }

    // =========================================================================
    // Auto-Detection Feature Tests
    // =========================================================================

    #[test]
    fn test_auto_detect_principal_account_from_arn() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .build()
            .unwrap();

        // Principal account should be auto-detected from principal ARN
        assert_eq!(ctx.principal_account, Some("123456789012".to_string()));
        // Should also be available as condition key
        assert_eq!(
            ctx.get_condition_value("aws:PrincipalAccount"),
            Some(vec!["123456789012".to_string()])
        );
    }

    #[test]
    fn test_explicit_principal_account_overrides_arn() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .principal_account("999999999999")
            .build()
            .unwrap();

        // Explicit principal account should take precedence
        assert_eq!(ctx.principal_account, Some("999999999999".to_string()));
    }

    #[test]
    fn test_auto_detect_requested_region_from_resource_arn() {
        let ctx = RequestContext::builder()
            .action("ec2:RunInstances")
            .resource("arn:aws:ec2:us-west-2:123456789012:instance/*")
            .build()
            .unwrap();

        // Region should be auto-detected from resource ARN
        assert_eq!(ctx.requested_region, Some("us-west-2".to_string()));
        // Should also be available as condition key
        assert_eq!(
            ctx.get_condition_value("aws:RequestedRegion"),
            Some(vec!["us-west-2".to_string()])
        );
    }

    #[test]
    fn test_no_region_for_global_service() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .build()
            .unwrap();

        // S3 bucket ARNs have no region
        assert_eq!(ctx.requested_region, None);
    }

    #[test]
    fn test_explicit_region_overrides_arn() {
        let ctx = RequestContext::builder()
            .action("ec2:RunInstances")
            .resource("arn:aws:ec2:us-west-2:123456789012:instance/*")
            .requested_region("eu-west-1")
            .build()
            .unwrap();

        // Explicit region should take precedence
        assert_eq!(ctx.requested_region, Some("eu-west-1".to_string()));
    }

    #[test]
    fn test_auto_detect_source_account_from_source_arn() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .source_arn("arn:aws:sns:us-east-1:111111111111:topic")
            .build()
            .unwrap();

        // Source account should be auto-detected from source ARN
        assert_eq!(ctx.source_account, Some("111111111111".to_string()));
        // Should also be available as condition key
        assert_eq!(
            ctx.get_condition_value("aws:SourceAccount"),
            Some(vec!["111111111111".to_string()])
        );
    }

    #[test]
    fn test_explicit_source_account_overrides_arn() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .source_arn("arn:aws:sns:us-east-1:111111111111:topic")
            .source_account("222222222222")
            .build()
            .unwrap();

        // Explicit source account should take precedence
        assert_eq!(ctx.source_account, Some("222222222222".to_string()));
    }

    #[test]
    fn test_cross_account_auto_detected_from_principal_and_resource_arns() {
        let ctx = RequestContext::builder()
            .action("ec2:DescribeInstances")
            .resource("arn:aws:ec2:us-east-1:222222222222:instance/i-123")
            .principal_arn("arn:aws:iam::111111111111:user/alice")
            .build()
            .unwrap();

        // Both accounts auto-detected, cross-account should be true
        assert_eq!(ctx.principal_account, Some("111111111111".to_string()));
        assert_eq!(ctx.resource_account, Some("222222222222".to_string()));
        assert!(ctx.is_cross_account);
    }

    #[test]
    fn test_explicit_tag_keys_standalone() {
        // tag_keys set without any request tags
        let ctx = RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0")
            .explicit_tag_keys(vec!["CostCenter", "Project"])
            .build()
            .unwrap();

        let mut keys = ctx
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys should be set");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }

    #[test]
    fn test_explicit_tag_keys_merged_with_request_tags() {
        // explicit tag_keys should merge with keys already derived from request_tag()
        let ctx = RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0")
            .request_tag("CostCenter", "12345")
            .explicit_tag_keys(vec!["Project"])
            .build()
            .unwrap();

        let mut keys = ctx
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys should be set");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }

    #[test]
    fn test_explicit_tag_keys_no_duplicates() {
        // tag key present in both request_tag and explicit_tag_keys should appear once
        let ctx = RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0")
            .request_tag("CostCenter", "12345")
            .explicit_tag_keys(vec!["CostCenter", "Project"])
            .build()
            .unwrap();

        let mut keys = ctx
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys should be set");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }

    #[test]
    fn test_same_account_from_arns() {
        let ctx = RequestContext::builder()
            .action("ec2:DescribeInstances")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-123")
            .principal_arn("arn:aws:iam::123456789012:user/alice")
            .build()
            .unwrap();

        // Both accounts same, not cross-account
        assert_eq!(ctx.principal_account, Some("123456789012".to_string()));
        assert_eq!(ctx.resource_account, Some("123456789012".to_string()));
        assert!(!ctx.is_cross_account);
    }

    // =========================================================================
    // Regression tests for issue #14: context_key() tag-key case preservation
    // =========================================================================

    #[test]
    fn test_context_key_principal_tag_preserves_case() {
        // Regression test for #14: context_key() must preserve case of tag key portion.
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("aws:PrincipalTag/Department", "Engineering")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:PrincipalTag/Department"),
            Some(vec!["Engineering".to_string()])
        );
    }

    #[test]
    fn test_context_key_resource_tag_preserves_case() {
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("aws:ResourceTag/Environment", "Production")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:ResourceTag/Environment"),
            Some(vec!["Production".to_string()])
        );
    }

    #[test]
    fn test_context_key_request_tag_preserves_case() {
        let ctx = RequestContext::builder()
            .action("ec2:RunInstances")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/*")
            .context_key("aws:RequestTag/CostCenter", "12345")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:RequestTag/CostCenter"),
            Some(vec!["12345".to_string()])
        );
    }

    #[test]
    fn test_context_key_tag_prefix_case_insensitive() {
        // The aws:*Tag/ prefix is case-insensitive; only the tag key portion is preserved.
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("AWS:PrincipalTag/MyTag", "val")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:PrincipalTag/MyTag"),
            Some(vec!["val".to_string()])
        );
    }

    #[test]
    fn test_context_key_multi_tag_preserves_case() {
        let ctx = RequestContext::builder()
            .action("s3:PutObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key_multi("aws:RequestTag/Teams", vec!["alpha", "beta"])
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("aws:RequestTag/Teams"),
            Some(vec!["alpha".to_string(), "beta".to_string()])
        );
    }

    #[test]
    fn test_context_key_non_tag_still_lowercased() {
        // Non-tag keys must still be fully lowercased (existing behaviour).
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("s3:x-amz-server-side-encryption", "AES256")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_condition_value("s3:x-amz-server-side-encryption"),
            Some(vec!["AES256".to_string()])
        );
    }

    #[test]
    fn test_get_context_key_tag_round_trip() {
        // get_context_key must use the same normalization as context_key/context_key_multi
        // so case-sensitive tag-key portions round-trip.
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .context_key("aws:PrincipalTag/Department", "Engineering")
            .context_key("aws:RequestTag/Project", "Phoenix")
            .build()
            .unwrap();

        assert_eq!(
            ctx.get_context_key("aws:PrincipalTag/Department"),
            Some(&vec!["Engineering".to_string()])
        );
        // Prefix lookups are case-insensitive; tag-key portion is case-sensitive.
        assert_eq!(
            ctx.get_context_key("AWS:PrincipalTag/Department"),
            Some(&vec!["Engineering".to_string()])
        );
        assert_eq!(
            ctx.get_context_key("aws:principaltag/Department"),
            Some(&vec!["Engineering".to_string()])
        );
        assert_eq!(
            ctx.get_context_key("aws:PrincipalTag/department"),
            None,
            "tag key portion is case-sensitive"
        );
        assert_eq!(
            ctx.get_context_key("aws:RequestTag/Project"),
            Some(&vec!["Phoenix".to_string()])
        );
    }
}
