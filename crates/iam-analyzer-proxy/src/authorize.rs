//! Policy evaluation for a resolved request.

use std::net::IpAddr;

use iam_analyzer::config::ContextFile;
use iam_analyzer::eval::PolicyType;
use iam_analyzer::{Decision, EvaluationEngine, EvaluationResult, RequestContext};
use iam_analyzer_resolve::{Permission, ResolvedRequest};

use crate::policy_fetch::FetchedPolicies;
use crate::principal::Principal;
use crate::resources::ResourceStore;

/// Facts about a request that the proxy, not the request, supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionFacts {
    /// The client's address, used as `aws:SourceIp`.
    pub source_ip: IpAddr,
    /// The value of `aws:SecureTransport` (see
    /// [`ProxyConfig::secure_transport`](crate::ProxyConfig::secure_transport)).
    pub secure_transport: bool,
}

/// A permission the policies did not allow.
#[derive(Debug, Clone)]
pub struct Denial {
    principal_arn: String,
    permission: Permission,
    result: EvaluationResult,
}

impl Denial {
    /// The permission that was denied.
    pub fn permission(&self) -> &Permission {
        &self.permission
    }

    /// The engine's decision: explicit or implicit deny.
    pub fn decision(&self) -> Decision {
        self.result.decision
    }

    /// The policy type's name as it appears in AWS access denied messages.
    fn policy_type_phrase(policy_type: PolicyType) -> &'static str {
        match policy_type {
            PolicyType::Scp => "service control policy",
            PolicyType::Rcp => "resource control policy",
            PolicyType::VpcEndpoint => "VPC endpoint policy",
            PolicyType::IdentityBased => "identity-based policy",
            PolicyType::ResourceBased => "resource-based policy",
            PolicyType::PermissionBoundary => "permissions boundary",
            PolicyType::SessionPolicy => "session policy",
        }
    }

    /// The access denied message, in AWS's documented format.
    ///
    /// IAM User Guide, "Troubleshoot access denied error messages":
    ///
    /// > Most access denied error messages appear in the format User user is
    /// > not authorized to perform action on resource because context.
    ///
    /// > When a policy explicitly denies access ... AWS includes the phrase
    /// > with an explicit deny in a type policy ... When the policy
    /// > implicitly denies access, then AWS includes the phrase because no
    /// > type policy allows the action action
    ///
    /// with examples such as "because no permissions boundary allows the
    /// codedeploy:ListDeployments action".
    ///
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html>
    pub fn message(&self) -> String {
        let action = self.permission.action();
        let policy_type = self
            .result
            .deciding_policy_type
            .map_or("identity-based policy", Self::policy_type_phrase);
        let context = match self.result.decision {
            Decision::ExplicitDeny => {
                // AWS writes "in an identity-based policy" and "in a service
                // control policy".
                let article = if policy_type.starts_with('i') {
                    "an"
                } else {
                    "a"
                };
                format!("with an explicit deny in {article} {policy_type}")
            }
            _ => format!("because no {policy_type} allows the {action} action"),
        };
        format!(
            "User: {} is not authorized to perform: {action} on resource: {} {context}",
            self.principal_arn,
            self.permission.resource().as_str()
        )
    }
}

/// Evaluates resolved requests against a principal's policies.
#[derive(Debug, Default)]
pub struct Authorizer {
    engine: EvaluationEngine,
}

impl Authorizer {
    /// A new authorizer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Allow the request only if every permission it needs is allowed.
    /// Returns the first permission that is not. `fetched` holds the
    /// resource-based policies read from the upstream for this request.
    pub fn authorize(
        &self,
        principal: Principal<'_>,
        resources: &ResourceStore,
        fetched: &FetchedPolicies,
        resolved: &ResolvedRequest,
        facts: ConnectionFacts,
    ) -> Result<(), Box<Denial>> {
        for permission in resolved.permissions() {
            let resource = permission.resource().as_str();
            // The caller's policies, plus what is attached to this resource
            // and to the endpoint.
            let mut policies = principal.policies.clone();
            policies
                .vpc_endpoint_policies
                .extend_from_slice(resources.vpc_endpoint_policies());
            for entry in resources.matching(resource) {
                policies
                    .resource_policies
                    .extend_from_slice(entry.policies());
            }
            policies
                .resource_policies
                .extend(fetched.for_resource(resource).cloned());

            // The principal context file goes first, so the configured
            // principal ARN and account below take precedence over it.
            let mut builder = RequestContext::builder();
            if let Some(context) = principal.context {
                builder = context.apply(builder);
            }
            for context in resources
                .matching(resource)
                .filter_map(|entry| entry.context())
            {
                builder = context.apply(builder);
            }
            builder = builder
                .action(permission.action())
                .resource(resource)
                .principal_arn(principal.arn)
                .principal_account(principal.caller.account_id())
                .source_ip(facts.source_ip.to_string())
                .secure_transport(facts.secure_transport);
            if let Some(role_arn) = principal.role_arn {
                builder = builder.session_role_arn(role_arn);
            }
            if let Some(userid) = principal.userid {
                builder = builder.principal_userid(userid);
            }
            for key in resolved.context_keys() {
                builder = match key.name() {
                    "aws:RequestedRegion" => builder.requested_region(key.value()),
                    "aws:UserAgent" => builder.user_agent(key.value()),
                    "aws:referer" => builder.referer(key.value()),
                    name => builder.context_key(name, key.value()),
                };
            }
            let result = match builder.build() {
                Ok(context) => self.engine.evaluate(&context, &policies),
                // A context the engine cannot build is not an allow.
                Err(_) => EvaluationResult::implicit_deny(PolicyType::IdentityBased, Vec::new()),
            };
            if result.decision != Decision::Allow {
                return Err(Box::new(Denial {
                    principal_arn: principal.arn.to_string(),
                    permission: permission.clone(),
                    result,
                }));
            }
        }
        Ok(())
    }
}
