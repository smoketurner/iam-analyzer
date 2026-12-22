//! End to end: a wire request, resolved and evaluated by the policy engine.

#![expect(
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use iam_analyzer::{
    Decision, EvaluationEngine, NamedPolicy, Partition, Policy, PolicySet, RequestContext,
};
use iam_analyzer_resolve::{Caller, HttpRequest, Method, ResolvedRequest, Resolver};

/// A principal with one identity policy.
struct Principal {
    arn: &'static str,
    policies: PolicySet,
}

impl Principal {
    fn with_policy(json: &str) -> Self {
        let policy: Policy = serde_json::from_str(json).unwrap();
        Self {
            arn: "arn:aws:iam::123456789012:user/alice",
            policies: PolicySet {
                identity_policies: vec![NamedPolicy::new("inline", policy)],
                ..Default::default()
            },
        }
    }

    /// The request is allowed only if every permission it needs is allowed.
    fn decide(&self, resolved: &ResolvedRequest) -> Decision {
        let engine = EvaluationEngine::new();
        for permission in resolved.permissions() {
            let context = RequestContext::builder()
                .action(permission.action())
                .resource(permission.resource().as_str())
                .principal_arn(self.arn)
                .build()
                .unwrap();
            let decision = engine.evaluate(&context, &self.policies).decision;
            if decision != Decision::Allow {
                return decision;
            }
        }
        Decision::Allow
    }
}

fn s3(method: Method, target: &str) -> HttpRequest {
    HttpRequest::new(method, "s3.us-east-1.amazonaws.com", target)
        .unwrap()
        .with_header(
            "Authorization",
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, \
         SignedHeaders=host, Signature=00",
        )
        .unwrap()
}

fn resolve(request: &HttpRequest) -> ResolvedRequest {
    Resolver::new()
        .resolve(request, &Caller::new(Partition::Aws, "123456789012"))
        .unwrap()
}

#[test]
fn read_only_policy_allows_get_and_denies_put() {
    let alice = Principal::with_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::reports/*"}
        ]}"#,
    );
    assert_eq!(
        alice.decide(&resolve(&s3(Method::GET, "/reports/2026/q1.csv"))),
        Decision::Allow
    );
    assert_eq!(
        alice.decide(&resolve(&s3(Method::PUT, "/reports/2026/q1.csv"))),
        Decision::ImplicitDeny
    );
    assert_eq!(
        alice.decide(&resolve(&s3(Method::GET, "/other/2026/q1.csv"))),
        Decision::ImplicitDeny
    );
    // A specific version needs s3:GetObjectVersion, which the policy lacks.
    assert_eq!(
        alice.decide(&resolve(&s3(
            Method::GET,
            "/reports/2026/q1.csv?versionId=3"
        ))),
        Decision::ImplicitDeny
    );
}

#[test]
fn a_header_can_require_a_second_action() {
    let alice = Principal::with_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::uploads/*"}
        ]}"#,
    );
    let plain = s3(Method::PUT, "/uploads/a.txt");
    assert_eq!(alice.decide(&resolve(&plain)), Decision::Allow);
    let with_acl = s3(Method::PUT, "/uploads/a.txt")
        .with_header("x-amz-acl", "public-read")
        .unwrap();
    assert_eq!(alice.decide(&resolve(&with_acl)), Decision::ImplicitDeny);
}

#[test]
fn an_action_without_a_resource_type_needs_a_wildcard_resource() {
    let scoped = Principal::with_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"arn:aws:s3:::reports"}
        ]}"#,
    );
    let wildcard = Principal::with_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}
        ]}"#,
    );
    let list = resolve(&s3(Method::GET, "/"));
    assert_eq!(scoped.decide(&list), Decision::ImplicitDeny);
    assert_eq!(wildcard.decide(&list), Decision::Allow);
}
