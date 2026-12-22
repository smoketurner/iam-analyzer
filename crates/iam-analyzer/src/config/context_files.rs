//! Context file definitions for loading request context from JSON files.
//!
//! This module provides struct definitions for loading principal, resource,
//! and request context from JSON files. The format uses human-readable field
//! names that map to AWS global condition keys.

use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};
use crate::eval::RequestContextBuilder;

/// Principal context file format.
///
/// Maps to AWS global condition keys for principal (identity) context:
/// - `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID`
/// - `aws:PrincipalOrgPaths`, `aws:PrincipalTag/*`
/// - `aws:PrincipalType`, `aws:PrincipalIsAWSService`
/// - `aws:PrincipalServiceName`, `aws:PrincipalServiceNamesList`
/// - `aws:userid`, `aws:username`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrincipalContextFile {
    /// Principal ARN (aws:PrincipalArn)
    pub(crate) arn: Option<String>,

    /// Principal account ID (aws:PrincipalAccount)
    pub(crate) account: Option<String>,

    /// Organization ID (aws:PrincipalOrgID)
    pub(crate) org_id: Option<String>,

    /// Organization paths (aws:PrincipalOrgPaths)
    pub(crate) org_paths: Option<Vec<String>>,

    /// Principal's unique identifier (aws:userid)
    pub userid: Option<String>,

    /// Principal's username (aws:username)
    pub(crate) username: Option<String>,

    /// Principal type (aws:PrincipalType)
    /// Values: Account, User, FederatedUser, AssumedRole, Root, etc.
    pub(crate) principal_type: Option<String>,

    /// Whether principal is an AWS service (aws:PrincipalIsAWSService)
    pub(crate) is_aws_service: Option<bool>,

    /// AWS service name if principal is a service (aws:PrincipalServiceName)
    pub(crate) service_name: Option<String>,

    /// List of AWS service names (aws:PrincipalServiceNamesList)
    pub(crate) service_names_list: Option<Vec<String>>,

    /// Whether principal is from management account (bypasses SCPs)
    pub(crate) is_management_account: Option<bool>,

    /// Principal tags (aws:PrincipalTag/*)
    pub(crate) tags: Option<HashMap<String, String>>,
}

/// Resource context file format.
///
/// Maps to AWS global condition keys for resource context:
/// - `aws:ResourceAccount`, `aws:ResourceOrgID`, `aws:ResourceOrgPaths`
/// - `aws:ResourceTag/*`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ResourceContextFile {
    /// Resource account ID (aws:ResourceAccount)
    pub(crate) account: Option<String>,

    /// Resource organization ID (aws:ResourceOrgID)
    pub(crate) org_id: Option<String>,

    /// Resource organization paths (aws:ResourceOrgPaths)
    pub(crate) org_paths: Option<Vec<String>>,

    /// Resource tags (aws:ResourceTag/*)
    pub(crate) tags: Option<HashMap<String, String>>,
}

/// Request context file format.
///
/// Contains network, session, and request context sections that map to
/// AWS global condition keys.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RequestContextFile {
    /// Network context
    pub(crate) network: Option<NetworkContext>,

    /// Session context (role session properties)
    pub(crate) session: Option<SessionContext>,

    /// Request context (request properties)
    pub(crate) request: Option<RequestContext>,

    /// Custom/service-specific condition keys
    /// Use this for keys like `iam:PassedToService`, `sts:ExternalId`, etc.
    pub(crate) custom: Option<HashMap<String, serde_json::Value>>,
}

/// Network context section.
///
/// Maps to AWS global condition keys for network properties:
/// - `aws:SourceIp`, `aws:SourceVpc`, `aws:SourceVpcArn`, `aws:SourceVpce`
/// - `aws:VpcSourceIp`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct NetworkContext {
    /// Source IP address (aws:SourceIp)
    pub(crate) source_ip: Option<String>,

    /// Source VPC ID (aws:SourceVpc)
    pub(crate) source_vpc: Option<String>,

    /// Source VPC ARN (aws:SourceVpcArn)
    pub(crate) source_vpc_arn: Option<String>,

    /// Source VPC endpoint ID (aws:SourceVpce)
    pub(crate) source_vpce: Option<String>,

    /// VPC source IP (aws:VpcSourceIp)
    /// IP address when request comes from VPC endpoint
    pub(crate) vpc_source_ip: Option<String>,

    /// VPC endpoint account (aws:VpceAccount)
    pub(crate) vpce_account: Option<String>,

    /// VPC endpoint organization ID (aws:VpceOrgID)
    pub(crate) vpce_org_id: Option<String>,

    /// VPC endpoint organization paths (aws:VpceOrgPaths)
    pub(crate) vpce_org_paths: Option<Vec<String>>,
}

/// Session context section.
///
/// Maps to AWS global condition keys for role session properties:
/// - `aws:MultiFactorAuthPresent`, `aws:MultiFactorAuthAge`
/// - `aws:TokenIssueTime`, `aws:SourceIdentity`, `aws:FederatedProvider`
/// - `aws:AssumedRoot`, `aws:ChatbotSourceArn`
/// - `aws:Ec2InstanceSourceVpc`, `aws:Ec2InstanceSourcePrivateIPv4`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct SessionContext {
    /// Whether MFA was used (aws:MultiFactorAuthPresent)
    pub(crate) mfa_present: Option<bool>,

    /// Age of MFA in seconds (aws:MultiFactorAuthAge)
    pub(crate) mfa_auth_age: Option<i64>,

    /// Token issue time in ISO 8601 format (aws:TokenIssueTime)
    pub(crate) token_issue_time: Option<String>,

    /// Source identity (aws:SourceIdentity)
    pub(crate) source_identity: Option<String>,

    /// Federated provider ARN (aws:FederatedProvider)
    pub(crate) federated_provider: Option<String>,

    /// Whether session is from an assumed root session (aws:AssumedRoot)
    pub(crate) assumed_root: Option<bool>,

    /// Chatbot source ARN (aws:ChatbotSourceArn)
    pub(crate) chatbot_source_arn: Option<String>,

    /// EC2 instance source VPC (aws:Ec2InstanceSourceVpc)
    pub(crate) ec2_instance_source_vpc: Option<String>,

    /// EC2 instance source private IPv4 (aws:Ec2InstanceSourcePrivateIPv4)
    pub(crate) ec2_instance_source_private_ipv4: Option<String>,
}

/// Request context section.
///
/// Maps to AWS global condition keys for request properties:
/// - `aws:RequestedRegion`, `aws:SecureTransport`, `aws:ViaAWSService`
/// - `aws:CalledVia`, `aws:CalledViaFirst`, `aws:CalledViaLast`
/// - `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:SourceOrgPaths`
/// - `aws:CurrentTime`, `aws:EpochTime`, `aws:referer`, `aws:UserAgent`
/// - `aws:RequestTag/*`, `aws:TagKeys`, `aws:IsMcpServiceAction`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct RequestContext {
    /// Requested region (aws:RequestedRegion)
    pub(crate) region: Option<String>,

    /// Whether request uses HTTPS (aws:SecureTransport)
    pub(crate) secure_transport: Option<bool>,

    /// Whether request came via AWS service (aws:ViaAWSService)
    pub(crate) via_aws_service: Option<bool>,

    /// Services in CalledVia chain (aws:CalledVia)
    pub(crate) called_via: Option<Vec<String>>,

    /// Source ARN for service-to-service (aws:SourceArn)
    pub(crate) source_arn: Option<String>,

    /// Source account (aws:SourceAccount)
    pub(crate) source_account: Option<String>,

    /// Source organization ID (aws:SourceOrgID)
    pub(crate) source_org_id: Option<String>,

    /// Source organization paths (aws:SourceOrgPaths)
    pub(crate) source_org_paths: Option<Vec<String>>,

    /// Current time in ISO 8601 format (aws:CurrentTime)
    pub(crate) current_time: Option<String>,

    /// Epoch time in seconds (aws:EpochTime)
    pub(crate) epoch_time: Option<i64>,

    /// HTTP referer header (aws:referer)
    pub(crate) referer: Option<String>,

    /// User agent string (aws:UserAgent)
    pub(crate) user_agent: Option<String>,

    /// Whether this is an MCP service action (aws:IsMcpServiceAction)
    pub(crate) is_mcp_service_action: Option<bool>,

    /// Request tags (aws:RequestTag/*)
    pub(crate) tags: Option<HashMap<String, String>>,

    /// Tag keys being set in the request (aws:TagKeys)
    pub(crate) tag_keys: Option<Vec<String>>,
}

/// A JSON context file that can be loaded and applied to a request context.
pub trait ContextFile: serde::de::DeserializeOwned {
    /// What the file describes, for error messages (e.g. "principal context").
    const KIND: &'static str;

    /// Load the context from a JSON file.
    fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let content = fs::read_to_string(path).map_err(|e| Error::FileRead {
            path: path.display().to_string(),
            source: e,
        })?;

        serde_json::from_str(&content).map_err(|e| {
            Error::Other(format!(
                "Failed to parse {} '{}': {}",
                Self::KIND,
                path.display(),
                e
            ))
        })
    }

    /// Apply the context to a request context builder.
    fn apply(&self, builder: RequestContextBuilder) -> RequestContextBuilder;
}

impl ContextFile for PrincipalContextFile {
    const KIND: &'static str = "principal context";

    fn apply(&self, mut builder: RequestContextBuilder) -> RequestContextBuilder {
        if let Some(arn) = &self.arn {
            builder = builder.principal_arn(arn);
        }
        if let Some(account) = &self.account {
            builder = builder.principal_account(account);
        }
        if let Some(org_id) = &self.org_id {
            builder = builder.principal_org_id(org_id);
        }
        if let Some(paths) = &self.org_paths {
            builder = builder.principal_org_paths(paths.clone());
        }
        if let Some(userid) = &self.userid {
            builder = builder.principal_userid(userid);
        }
        if let Some(username) = &self.username {
            builder = builder.context_key("aws:username", username);
        }
        if let Some(principal_type) = &self.principal_type {
            builder = builder.context_key("aws:PrincipalType", principal_type);
        }
        if let Some(is_aws_service) = self.is_aws_service {
            builder = builder.principal_is_aws_service(is_aws_service);
        }
        if let Some(service_name) = &self.service_name {
            builder = builder.principal_service_name(service_name);
        }
        if let Some(service_names) = &self.service_names_list {
            builder = builder.principal_service_names_list(service_names.clone());
        }
        if let Some(is_mgmt) = self.is_management_account {
            builder = builder.management_account(is_mgmt);
        }
        if let Some(tags) = &self.tags {
            for (key, value) in tags {
                builder = builder.principal_tag(key, value);
            }
        }
        builder
    }
}

impl ContextFile for ResourceContextFile {
    const KIND: &'static str = "resource context";

    fn apply(&self, mut builder: RequestContextBuilder) -> RequestContextBuilder {
        if let Some(account) = &self.account {
            builder = builder.resource_account(account);
        }
        if let Some(org_id) = &self.org_id {
            builder = builder.resource_org_id(org_id);
        }
        if let Some(paths) = &self.org_paths {
            builder = builder.resource_org_paths(paths.clone());
        }
        if let Some(tags) = &self.tags {
            for (key, value) in tags {
                builder = builder.resource_tag(key, value);
            }
        }
        builder
    }
}

impl ContextFile for RequestContextFile {
    const KIND: &'static str = "request context";

    fn apply(&self, mut builder: RequestContextBuilder) -> RequestContextBuilder {
        // Apply network context
        if let Some(network) = &self.network {
            if let Some(ip) = &network.source_ip {
                builder = builder.source_ip(ip);
            }
            if let Some(vpc) = &network.source_vpc {
                builder = builder.source_vpc(vpc);
            }
            if let Some(vpc_arn) = &network.source_vpc_arn {
                builder = builder.source_vpc_arn(vpc_arn);
            }
            if let Some(vpce) = &network.source_vpce {
                builder = builder.source_vpce(vpce);
            }
            if let Some(ip) = &network.vpc_source_ip {
                builder = builder.vpc_source_ip(ip);
            }
            if let Some(account) = &network.vpce_account {
                builder = builder.vpce_account(account);
            }
            if let Some(org_id) = &network.vpce_org_id {
                builder = builder.vpce_org_id(org_id);
            }
            if let Some(paths) = &network.vpce_org_paths {
                builder = builder.vpce_org_paths(paths.clone());
            }
        }

        // Apply session context
        if let Some(session) = &self.session {
            if let Some(mfa) = session.mfa_present {
                builder = builder.mfa_present(mfa);
            }
            if let Some(age) = session.mfa_auth_age {
                builder = builder.mfa_auth_age(age.cast_unsigned());
            }
            if let Some(time) = &session.token_issue_time {
                builder = builder.token_issue_time(time);
            }
            if let Some(identity) = &session.source_identity {
                builder = builder.source_identity(identity);
            }
            if let Some(provider) = &session.federated_provider {
                builder = builder.federated_provider(provider);
            }
            if let Some(assumed_root) = session.assumed_root {
                builder = builder.assumed_root(assumed_root);
            }
            if let Some(arn) = &session.chatbot_source_arn {
                builder = builder.chatbot_source_arn(arn);
            }
            if let Some(vpc) = &session.ec2_instance_source_vpc {
                builder = builder.ec2_instance_source_vpc(vpc);
            }
            if let Some(ip) = &session.ec2_instance_source_private_ipv4 {
                builder = builder.ec2_instance_source_private_ipv4(ip);
            }
        }

        // Apply request context
        if let Some(request) = &self.request {
            if let Some(region) = &request.region {
                builder = builder.requested_region(region);
            }
            if let Some(secure) = request.secure_transport {
                builder = builder.secure_transport(secure);
            }
            if let Some(via) = request.via_aws_service {
                builder = builder.via_aws_service(via);
            }
            if let Some(called_via) = &request.called_via {
                for service in called_via {
                    builder = builder.called_via(service);
                }
            }
            if let Some(arn) = &request.source_arn {
                builder = builder.source_arn(arn);
            }
            if let Some(account) = &request.source_account {
                builder = builder.source_account(account);
            }
            if let Some(org_id) = &request.source_org_id {
                builder = builder.source_org_id(org_id);
            }
            if let Some(paths) = &request.source_org_paths {
                builder = builder.source_org_paths(paths.clone());
            }
            if let Some(time) = &request.current_time {
                builder = builder.current_time(time);
            }
            if let Some(epoch) = request.epoch_time {
                builder = builder.epoch_time(epoch);
            }
            if let Some(referer) = &request.referer {
                builder = builder.referer(referer);
            }
            if let Some(ua) = &request.user_agent {
                builder = builder.user_agent(ua);
            }
            if let Some(is_mcp) = request.is_mcp_service_action {
                builder = builder.mcp_service_action(is_mcp);
            }
            if let Some(tags) = &request.tags {
                for (key, value) in tags {
                    builder = builder.request_tag(key, value);
                }
            }
            if let Some(tag_keys) = &request.tag_keys {
                builder = builder.explicit_tag_keys(tag_keys.clone());
            }
        }

        // Apply custom/service-specific condition keys
        if let Some(custom) = &self.custom {
            for (key, value) in custom {
                match value {
                    serde_json::Value::String(s) => {
                        builder = builder.context_key(key, s);
                    }
                    serde_json::Value::Bool(b) => {
                        builder = builder.context_key(key, b.to_string());
                    }
                    serde_json::Value::Number(n) => {
                        builder = builder.context_key(key, n.to_string());
                    }
                    serde_json::Value::Array(arr) => {
                        let strings: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect();
                        if !strings.is_empty() {
                            builder = builder.context_key_multi(key, strings);
                        }
                    }
                    _ => {} // Ignore null and object values
                }
            }
        }

        builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval;

    #[test]
    fn test_principal_context_deserialize() {
        let json = r#"{
            "arn": "arn:aws:iam::123456789012:user/alice",
            "account": "123456789012",
            "org_id": "o-abc123def4",
            "org_paths": ["o-abc123def4/r-ab12/ou-ab12-11111111/"],
            "userid": "AIDAEXAMPLEUSERID",
            "username": "alice",
            "is_management_account": false,
            "tags": {
                "Department": "Engineering"
            }
        }"#;

        let ctx: PrincipalContextFile = serde_json::from_str(json).unwrap();
        assert_eq!(
            ctx.arn,
            Some("arn:aws:iam::123456789012:user/alice".to_string())
        );
        assert_eq!(ctx.account, Some("123456789012".to_string()));
        assert_eq!(ctx.org_id, Some("o-abc123def4".to_string()));
        assert_eq!(ctx.is_management_account, Some(false));
        assert!(ctx.tags.is_some());
        assert_eq!(
            ctx.tags.as_ref().unwrap().get("Department"),
            Some(&"Engineering".to_string())
        );
    }

    #[test]
    fn test_resource_context_deserialize() {
        let json = r#"{
            "account": "123456789012",
            "org_id": "o-abc123def4",
            "tags": {
                "Environment": "Production"
            }
        }"#;

        let ctx: ResourceContextFile = serde_json::from_str(json).unwrap();
        assert_eq!(ctx.account, Some("123456789012".to_string()));
        assert_eq!(ctx.org_id, Some("o-abc123def4".to_string()));
    }

    #[test]
    fn test_request_context_deserialize() {
        let json = r#"{
            "network": {
                "source_ip": "192.168.1.100",
                "source_vpc": "vpc-12345678"
            },
            "session": {
                "mfa_present": true,
                "mfa_auth_age": 300
            },
            "request": {
                "region": "us-east-1",
                "via_aws_service": false,
                "called_via": ["athena.amazonaws.com"]
            },
            "custom": {
                "iam:PassedToService": "lambda.amazonaws.com"
            }
        }"#;

        let ctx: RequestContextFile = serde_json::from_str(json).unwrap();
        assert!(ctx.network.is_some());
        assert_eq!(
            ctx.network.as_ref().unwrap().source_ip,
            Some("192.168.1.100".to_string())
        );
        assert!(ctx.session.is_some());
        assert_eq!(ctx.session.as_ref().unwrap().mfa_present, Some(true));
        assert_eq!(ctx.session.as_ref().unwrap().mfa_auth_age, Some(300));
        assert!(ctx.request.is_some());
        assert_eq!(
            ctx.request.as_ref().unwrap().region,
            Some("us-east-1".to_string())
        );
    }

    #[test]
    fn test_empty_context_files() {
        // All fields should be optional
        let empty_principal: PrincipalContextFile = serde_json::from_str("{}").unwrap();
        assert!(empty_principal.arn.is_none());

        let empty_resource: ResourceContextFile = serde_json::from_str("{}").unwrap();
        assert!(empty_resource.account.is_none());

        let empty_request: RequestContextFile = serde_json::from_str("{}").unwrap();
        assert!(empty_request.network.is_none());
    }

    #[test]
    fn test_partial_context() {
        // Test that partial context files work
        let json = r#"{
            "session": {
                "mfa_present": true
            }
        }"#;

        let ctx: RequestContextFile = serde_json::from_str(json).unwrap();
        assert!(ctx.network.is_none());
        assert!(ctx.session.is_some());
        assert_eq!(ctx.session.as_ref().unwrap().mfa_present, Some(true));
        assert!(ctx.request.is_none());
    }

    fn make_rcf_with_tag_keys(
        tag_keys: Option<Vec<String>>,
        tags: Option<HashMap<String, String>>,
    ) -> RequestContextFile {
        RequestContextFile {
            request: Some(RequestContext {
                tag_keys,
                tags,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_apply_request_context_tag_keys_populated() {
        // tag_keys from JSON are wired into aws:TagKeys on the eval context
        let rcf = make_rcf_with_tag_keys(
            Some(vec!["CostCenter".to_string(), "Project".to_string()]),
            None,
        );
        let builder = eval::RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0");

        let built = rcf.apply(builder).build().unwrap();

        let mut keys = built
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys must be set when tag_keys is provided in JSON");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }

    #[test]
    fn test_apply_request_context_tag_keys_merged_with_tags() {
        // tag_keys in JSON must merge with keys auto-derived from the tags section
        let mut tags = HashMap::new();
        tags.insert("CostCenter".to_string(), "12345".to_string());

        let rcf = make_rcf_with_tag_keys(Some(vec!["Project".to_string()]), Some(tags));
        let builder = eval::RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0");

        let built = rcf.apply(builder).build().unwrap();

        let mut keys = built
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys must include both derived and explicit keys");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }
}
