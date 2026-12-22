//! Regression tests for behaviors checked against the AWS documentation.
//!
//! Every test here pins a sentence from docs.aws.amazon.com; the quote and
//! URL are in the comment at the implementation. Sources (IAM User Guide
//! unless noted):
//! - reference_policies_elements_condition_operators.html (missing keys, ARN operators)
//! - reference_policies_condition-single-vs-multi-valued-context-keys.html (ForAllValues / ForAnyValue)
//! - reference_policies_condition-keys.html (key availability, aws:PrincipalArn for roles)
//! - reference_policies_variables.html#principaltable (aws:username, aws:PrincipalType values)
//! - access_tags.html (tag-key case in condition keys)
//! - reference_policies_elements_principal.html (role and role-session principals)
//! - reference_policies_elements_notprincipal.html (NotPrincipal and permissions boundaries)
//! - reference_identifiers.html (role ARNs carry a path, session ARNs do not)
//! - reference_policies_evaluation-logic_policy-eval-denyallow.html (trust and key policies)
//! - access_policies_boundaries.html (direct resource-policy grants)
//! - id_root-user.html (root user access)
//! - reference_policies_elements_statement.html (Statement object or array)
//! - reference_policies_elements_resource.html (a `*` that ends an ARN segment)
//! - Not AWS documentation: AWS's recorded decisions in `crates/iam-analyzer-conformance`
//!   (other wildcards and colons, wildcards in variable values, lists without a set
//!   operator, boundaries and grants to everyone)
//! - reference_policies_evaluation-logic_policy-eval-denyallow.html (one applicable Deny is enough)
//! - reference-arns.html (incomplete ARNs in identity-based and session policies)
//! - reference-arns.html, the fault-isolation whitepaper's partitions.html, and the
//!   docs.aws.eu / docs.amazonaws.cn editions (partitions, service principal domains)
//! - Not AWS documentation: botocore partitions.json and aws-cdk principals.ts /
//!   region-info default.ts (isolated partitions, which the public docs omit)
//! - Organizations: orgs_manage_policies_scps.html, orgs_manage_policies_rcps.html,
//!   orgs_manage_policies_rcps_evaluation.html (SCP/RCP exemptions, RCPFullAWSAccess)

#![expect(
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use iam_analyzer::config::PolicyLoader;
use iam_analyzer::eval::RequestContextBuilder;
use iam_analyzer::{
    Arn, Decision, EvaluationEngine, NamedPolicy, OrganizationHierarchy, Partition, Policy,
    PolicySet, RequestContext,
};

const USER: &str = "arn:aws:iam::111122223333:user/alice";
const SESSION: &str = "arn:aws:sts::111122223333:assumed-role/R/sess";
const OBJECT: &str = "arn:aws:s3:::b/k";
const ALLOW_ALL: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

fn policy(json: &str) -> NamedPolicy {
    NamedPolicy::new("p", serde_json::from_str::<Policy>(json).unwrap())
}

fn request(action: &str, resource: &str, principal: &str) -> RequestContextBuilder {
    RequestContext::builder()
        .action(action)
        .resource(resource)
        .principal_arn(principal)
}

fn decide(ctx: RequestContextBuilder, policies: PolicySet) -> Decision {
    EvaluationEngine::new()
        .evaluate(&ctx.build().unwrap(), &policies)
        .decision
}

fn identity(jsons: &[&str]) -> PolicySet {
    PolicySet {
        identity_policies: jsons.iter().map(|j| policy(j)).collect(),
        ..Default::default()
    }
}

fn condition(effect: &str, cond: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"{effect}","Action":"*","Resource":"*","Condition":{cond}}}]}}"#
    )
}

#[test]
fn negated_operator_is_true_when_key_absent() {
    for cond in [
        r#"{"StringNotEquals":{"aws:PrincipalOrgID":"o-abc"}}"#,
        r#"{"NotIpAddress":{"aws:SourceIp":"10.0.0.0/8"}}"#,
        r#"{"ArnNotLike":{"aws:SourceArn":"arn:aws:s3:::x"}}"#,
    ] {
        let deny = condition("Deny", cond);
        assert_eq!(
            decide(
                request("s3:GetObject", OBJECT, USER),
                identity(&[ALLOW_ALL, &deny])
            ),
            Decision::ExplicitDeny,
            "{cond}"
        );
    }
}

#[test]
fn for_all_values_is_true_and_for_any_value_false_when_key_absent() {
    let all = condition(
        "Allow",
        r#"{"ForAllValues:StringEquals":{"aws:TagKeys":["a"]}}"#,
    );
    let any = condition(
        "Allow",
        r#"{"ForAnyValue:StringEquals":{"aws:TagKeys":["a"]}}"#,
    );
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, USER), identity(&[&all])),
        Decision::Allow
    );
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, USER), identity(&[&any])),
        Decision::ImplicitDeny
    );
}

#[test]
fn arn_equals_behaves_like_arn_like() {
    let p = condition(
        "Allow",
        r#"{"ArnEquals":{"aws:PrincipalArn":"arn:aws:iam::111122223333:user/*"}}"#,
    );
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, USER), identity(&[&p])),
        Decision::Allow
    );
}

#[test]
fn principal_arn_key_keeps_the_path_of_a_stated_session_role() {
    let with_path = "arn:aws:iam::111122223333:role/team/R";
    let key_is = |role_arn: &str| {
        condition(
            "Allow",
            &format!(r#"{{"ArnEquals":{{"aws:PrincipalArn":"{role_arn}"}}}}"#),
        )
    };
    let stated = || request("s3:GetObject", OBJECT, SESSION).session_role_arn(with_path);
    assert_eq!(
        decide(stated(), identity(&[&key_is(with_path)])),
        Decision::Allow
    );
    // Not the role of that name without the path.
    assert_eq!(
        decide(
            stated(),
            identity(&[&key_is("arn:aws:iam::111122223333:role/R")])
        ),
        Decision::ImplicitDeny
    );
    // The order of the two builder calls does not matter.
    let role_first = RequestContext::builder()
        .action("s3:GetObject")
        .resource(OBJECT)
        .session_role_arn(with_path)
        .principal_arn(SESSION);
    assert_eq!(
        decide(role_first, identity(&[&key_is(with_path)])),
        Decision::Allow
    );
}

#[test]
fn a_role_principal_covers_only_sessions_of_the_stated_role() {
    let with_path = "arn:aws:iam::111122223333:role/team/R";
    let grant_to = |role_arn: &str| PolicySet {
        resource_policies: vec![policy(&format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow",
                "Principal":{{"AWS":"{role_arn}"}},"Action":"s3:GetObject","Resource":"*"}}]}}"#
        ))],
        ..Default::default()
    };
    let stated = || request("s3:GetObject", OBJECT, SESSION).session_role_arn(with_path);
    assert_eq!(decide(stated(), grant_to(with_path)), Decision::Allow);
    assert_eq!(
        decide(stated(), grant_to("arn:aws:iam::111122223333:role/other/R")),
        Decision::ImplicitDeny
    );
}

#[test]
fn principal_arn_key_is_role_arn_for_sessions() {
    let p = condition(
        "Allow",
        r#"{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:role/R"}}"#,
    );
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, SESSION), identity(&[&p])),
        Decision::Allow
    );
}

#[test]
fn principal_is_aws_service_defaults_to_false() {
    let deny = condition("Deny", r#"{"Bool":{"aws:PrincipalIsAWSService":"false"}}"#);
    assert_eq!(
        decide(
            request("s3:GetObject", OBJECT, USER),
            identity(&[ALLOW_ALL, &deny])
        ),
        Decision::ExplicitDeny
    );
}

#[test]
fn tag_key_in_condition_key_is_case_insensitive() {
    let p = condition(
        "Allow",
        r#"{"StringEquals":{"aws:PrincipalTag/department":"eng"}}"#,
    );
    let ctx = request("s3:GetObject", OBJECT, USER).principal_tag("Department", "eng");
    assert_eq!(decide(ctx, identity(&[&p])), Decision::Allow);
}

#[test]
fn role_arn_principal_matches_role_sessions() {
    let deny = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111122223333:role/R"},"Action":"s3:*","Resource":"*"}]}"#;
    let mut policies = identity(&[ALLOW_ALL]);
    policies.resource_policies = vec![policy(deny)];
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, SESSION), policies),
        Decision::ExplicitDeny
    );
}

#[test]
fn trust_and_key_policies_must_allow_within_the_account() {
    let role = "arn:aws:iam::111122223333:role/Target";
    let key = "arn:aws:kms:us-east-1:111122223333:key/abcd";
    let root = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"*","Resource":"*"}]}"#;
    // A real trust policy: no Resource element.
    let trust_alice = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:user/alice"},"Action":"sts:AssumeRole"}]}"#;

    // Identity policy alone is not enough.
    assert_eq!(
        decide(
            request("sts:AssumeRole", role, USER),
            identity(&[ALLOW_ALL])
        ),
        Decision::ImplicitDeny
    );
    assert_eq!(
        decide(request("kms:Decrypt", key, USER), identity(&[ALLOW_ALL])),
        Decision::ImplicitDeny
    );

    // Naming the account only delegates to IAM policies.
    let mut delegated = PolicySet {
        resource_policies: vec![policy(root)],
        ..Default::default()
    };
    assert_eq!(
        decide(request("kms:Decrypt", key, USER), delegated.clone()),
        Decision::ImplicitDeny
    );
    delegated.identity_policies = vec![policy(ALLOW_ALL)];
    assert_eq!(
        decide(request("kms:Decrypt", key, USER), delegated),
        Decision::Allow
    );

    // Naming the caller directly is enough.
    let direct = PolicySet {
        resource_policies: vec![policy(trust_alice)],
        ..Default::default()
    };
    assert_eq!(
        decide(request("sts:AssumeRole", role, USER), direct),
        Decision::Allow
    );
}

#[test]
fn direct_resource_grant_is_not_limited_by_boundary_or_session_policy() {
    let ec2_only = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"}]}"#;
    let grant = |arn: &str| {
        format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{arn}"}},"Action":"s3:GetObject","Resource":"*"}}]}}"#
        )
    };

    let user = PolicySet {
        resource_policies: vec![policy(&grant(USER))],
        permission_boundaries: vec![policy(ec2_only)],
        ..Default::default()
    };
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, USER), user),
        Decision::Allow
    );

    let session = PolicySet {
        resource_policies: vec![policy(&grant(SESSION))],
        session_policies: vec![policy(ec2_only)],
        ..Default::default()
    };
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, SESSION), session),
        Decision::Allow
    );

    // A grant to the role ARN is still limited by the session policy.
    let role = PolicySet {
        resource_policies: vec![policy(&grant("arn:aws:iam::111122223333:role/R"))],
        session_policies: vec![policy(ec2_only)],
        ..Default::default()
    };
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, SESSION), role),
        Decision::ImplicitDeny
    );
}

#[test]
fn scp_deny_does_not_apply_to_management_account_or_service_linked_roles() {
    let deny = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}"#;
    let policies = || PolicySet {
        identity_policies: vec![policy(ALLOW_ALL)],
        scp_hierarchy: Some(OrganizationHierarchy {
            root_policies: vec![policy(ALLOW_ALL), policy(deny)],
            ..Default::default()
        }),
        ..Default::default()
    };
    let slr = "arn:aws:iam::111122223333:role/aws-service-role/x.amazonaws.com/AWSServiceRoleForX";
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, USER), policies()),
        Decision::ExplicitDeny
    );
    assert_eq!(
        decide(
            request("s3:GetObject", OBJECT, USER).management_account(true),
            policies()
        ),
        Decision::Allow
    );
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, slr), policies()),
        Decision::Allow
    );
}

#[test]
fn deny_only_rcp_set_does_not_implicitly_deny() {
    let rcp = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}"#;
    let policies = || PolicySet {
        identity_policies: vec![policy(ALLOW_ALL)],
        rcp_hierarchy: Some(OrganizationHierarchy {
            root_policies: vec![policy(rcp)],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        decide(
            request("s3:GetObject", OBJECT, USER).secure_transport(true),
            policies()
        ),
        Decision::Allow
    );
    assert_eq!(
        decide(
            request("s3:GetObject", OBJECT, USER).secure_transport(false),
            policies()
        ),
        Decision::ExplicitDeny
    );
}

#[test]
fn statement_may_be_a_single_object() {
    let p = r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}"#;
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, USER), identity(&[p])),
        Decision::Allow
    );
}

#[test]
fn root_user_has_full_access_by_default() {
    let root = "arn:aws:iam::111122223333:root";
    assert_eq!(
        decide(
            request("s3:ListAllMyBuckets", "*", root),
            PolicySet::default()
        ),
        Decision::Allow
    );
    // SCPs still limit a member-account root user.
    let deny = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}"#;
    let policies = PolicySet {
        scp_hierarchy: Some(OrganizationHierarchy {
            root_policies: vec![policy(ALLOW_ALL), policy(deny)],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        decide(request("s3:ListAllMyBuckets", "*", root), policies),
        Decision::ExplicitDeny
    );
}

#[test]
fn always_present_keys_are_populated() {
    let p = condition(
        "Allow",
        r#"{"Null":{"aws:CurrentTime":"false","aws:EpochTime":"false","aws:ViaAWSService":"false","aws:username":"false","aws:ResourceAccount":"false"},"StringEquals":{"aws:username":"alice","aws:ResourceAccount":"111122223333","aws:PrincipalType":"User"}}"#,
    );
    let queue = "arn:aws:sqs:us-east-1:111122223333:q";
    assert_eq!(
        decide(request("sqs:SendMessage", queue, USER), identity(&[&p])),
        Decision::Allow
    );
}

#[test]
fn principal_type_uses_aws_values() {
    for (principal, expected) in [
        ("arn:aws:iam::111122223333:root", "Account"),
        (SESSION, "AssumedRole"),
        (USER, "User"),
    ] {
        let p = condition(
            "Allow",
            &format!(r#"{{"StringEquals":{{"aws:PrincipalType":"{expected}"}}}}"#),
        );
        assert_eq!(
            decide(request("s3:GetObject", OBJECT, principal), identity(&[&p])),
            Decision::Allow,
            "{principal}"
        );
    }
}

#[test]
fn username_is_absent_for_role_sessions() {
    let p = condition("Allow", r#"{"Null":{"aws:username":"true"}}"#);
    assert_eq!(
        decide(request("s3:GetObject", OBJECT, SESSION), identity(&[&p])),
        Decision::Allow
    );
}

#[test]
fn aws_owned_resource_is_not_cross_account() {
    let managed = "arn:aws:iam::aws:policy/ReadOnlyAccess";
    assert_eq!(
        decide(
            request("iam:GetPolicy", managed, USER),
            identity(&[ALLOW_ALL])
        ),
        Decision::Allow
    );
}

#[test]
fn trailing_star_in_arn_segment_expands_past_colon() {
    let p = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:sqs:us-*"}]}"#;
    let queue = "arn:aws:sqs:us-east-1:111122223333:q";
    assert_eq!(
        decide(request("sqs:SendMessage", queue, USER), identity(&[p])),
        Decision::Allow
    );
}

/// "If the * wildcard is the last character of a resource ARN segment, it can
/// expand to match beyond the colon boundaries." AWS's recorded decisions are that
/// any wildcard can in the Resource of an Allow, and that otherwise only a `*` at the
/// end of the pattern does.
#[test]
fn wildcards_match_colons_in_the_resource_of_an_allow_only() {
    let group = "arn:aws:logs:us-east-1:111122223333:log-group:app";
    for (pattern, allow, elsewhere) in [
        ("arn:aws:logs:*:log-group:app", true, false),
        ("arn:aws:logs:us-*:log-group:app", true, false),
        ("arn:aws:logs:*3:log-group:app", true, false),
        // Completed to `arn:*:log-group:app:*:*` first.
        ("arn:*:log-group:app", false, false),
        ("arn:aws:logs:us-east-1?111122223333:*:app", true, false),
        ("arn:aws:logs:us-*", true, true),
        ("arn:aws:logs:*:*:log-group:app", true, true),
        ("arn:aws:logs:*:*:log-group?*", true, true),
        ("arn:aws:logs:*:log-group:other", false, false),
    ] {
        let statement = |effect: &str, element: &str| {
            format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"{effect}","Action":"*","{element}":"{pattern}"}}]}}"#
            )
        };
        let decision = |policies: &[&str]| {
            decide(
                request("logs:PutLogEvents", group, USER),
                identity(policies),
            )
        };
        for (effect, element, applies) in [
            ("Allow", "Resource", allow),
            ("Allow", "NotResource", !elsewhere),
            ("Deny", "Resource", elsewhere),
            ("Deny", "NotResource", !elsewhere),
        ] {
            let p = statement(effect, element);
            let expected = match (effect, applies) {
                ("Allow", true) => Decision::Allow,
                ("Allow", _) => Decision::ImplicitDeny,
                (_, true) => Decision::ExplicitDeny,
                (_, false) => Decision::Allow,
            };
            let policies: &[&str] = if effect == "Deny" {
                &[ALLOW_ALL, &p]
            } else {
                &[&p]
            };
            assert_eq!(decision(policies), expected, "{effect} {element} {pattern}");
        }
    }
}

/// "When you specify an incomplete ARN (one with fewer than the standard six
/// fields) in an identity-based policy, AWS automatically completes the ARN by
/// adding wildcard characters (*) to all missing fields." Real requests confirm it,
/// also for a permissions boundary.
#[test]
fn incomplete_arn_is_completed_and_is_a_warning() {
    let queue = "arn:aws:sqs:us-east-1:111122223333:q";
    for (arn, matches) in [
        ("arn:aws", true),
        ("arn:aws:sqs", true),
        ("arn:aws:sqs:us-east-1", true),
        ("arn:aws:sqs:*:111122223333", true),
        ("arn:aws:sqs:us-*", true),
        ("arn:aws:sns", false),
        ("arn:aws:sqs:eu-west-1", false),
        // Completed to `arn:aws:sqs:*q:*:*` and `arn:aws:sqs:*:q:*`.
        ("arn:aws:sqs:*q", false),
        ("arn:aws:sqs:*:q", false),
    ] {
        for (element, allowed) in [("Resource", matches), ("NotResource", !matches)] {
            let json = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"*","{element}":"{arn}"}}]}}"#
            );
            let mut bounded = identity(&[ALLOW_ALL]);
            bounded.permission_boundaries = vec![policy(&json)];
            for policies in [identity(&[&json]), bounded] {
                let decision = decide(request("sqs:SendMessage", queue, USER), policies);
                assert_eq!(decision == Decision::Allow, allowed, "{element} {arn}");
            }
            let issues = serde_json::from_str::<Policy>(&json).unwrap().validate();
            assert!(issues.iter().any(|i| i.message.contains("ARN")), "{arn}");
        }
    }
}

/// "When you specify an AWS account as a principal in a policy, you delegate
/// authority to the account." So its identity policies must allow the request too.
#[test]
fn naming_the_account_only_delegates() {
    let names = |principal: &str| {
        policy(&format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{principal}"}},"Action":"*","Resource":"*"}}]}}"#
        ))
    };
    for (principal, allowed) in [
        ("111122223333", false),
        ("arn:aws:iam::111122223333:root", false),
        (USER, true),
        ("*", true),
    ] {
        for (identities, expected) in [(&[][..], allowed), (&[ALLOW_ALL][..], true)] {
            let mut policies = identity(identities);
            policies.resource_policies = vec![names(principal)];
            let decision = decide(request("s3:GetObject", OBJECT, USER), policies);
            assert_eq!(decision == Decision::Allow, expected, "{principal}");
        }
    }
}

/// "When you use NotPrincipal, you must also specify the account ARN of the
/// not-denied principal." Real requests show that either alone does not exempt.
#[test]
fn not_principal_must_name_the_caller_and_its_account() {
    let root = "arn:aws:iam::111122223333:root";
    let role = "arn:aws:iam::111122223333:role/R";
    for (names, caller, exempt) in [
        (vec![USER, root], USER, true),
        (vec![USER, "111122223333"], USER, true),
        (vec![USER], USER, false),
        (vec![root], USER, false),
        (vec![root], root, true),
        (vec!["*"], USER, true),
        (vec![role, SESSION, root], SESSION, true),
        (vec![role, root], SESSION, false),
        (vec![role, SESSION], SESSION, false),
        (vec![SESSION, root], SESSION, false),
    ] {
        let mut policies = identity(&[ALLOW_ALL]);
        policies.resource_policies = vec![policy(&format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","NotPrincipal":{{"AWS":{names:?}}},"Action":"*","Resource":"*"}}]}}"#
        ))];
        let decision = decide(request("s3:GetObject", OBJECT, caller), policies);
        assert_eq!(decision == Decision::Allow, exempt, "{names:?} {caller}");
    }
}

/// AWS's recorded decisions: a principal tagged `*` does not match every team.
#[test]
fn wildcard_in_a_variable_value_is_literal() {
    let p = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::team-${aws:PrincipalTag/team}/*"}]}"#;
    for (object, expected) in [
        ("arn:aws:s3:::team-x/f", Decision::ImplicitDeny),
        ("arn:aws:s3:::team-*/f", Decision::Allow),
    ] {
        let ctx = request("s3:GetObject", object, USER).principal_tag("team", "*");
        assert_eq!(decide(ctx, identity(&[p])), expected, "{object}");
    }
}

/// "Multivalued context keys require a condition set operator." AWS's recorded
/// decisions: without one the condition is false, even negated.
#[test]
fn multivalued_key_without_a_set_operator_never_matches() {
    let ctx = || request("s3:GetObject", OBJECT, USER).explicit_tag_keys(vec!["a"]);
    for (cond, expected) in [
        (
            r#"{"StringEquals":{"aws:TagKeys":"a"}}"#,
            Decision::ImplicitDeny,
        ),
        (
            r#"{"StringNotEquals":{"aws:TagKeys":"b"}}"#,
            Decision::ImplicitDeny,
        ),
        (
            r#"{"ForAnyValue:StringEquals":{"aws:TagKeys":"a"}}"#,
            Decision::Allow,
        ),
        (r#"{"Null":{"aws:TagKeys":"false"}}"#, Decision::Allow),
    ] {
        let p = condition("Allow", cond);
        assert_eq!(decide(ctx(), identity(&[&p])), expected, "{cond}");
    }
}

/// Real requests: a resource-based policy that names everyone is not limited by a
/// boundary either. One that names the account only delegates to the
/// identity policies, which the boundary limits,
/// and a role is "limited by an implicit deny in a permissions boundary".
#[test]
fn boundary_does_not_limit_a_grant_to_everyone() {
    let ec2_only = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"}]}"#;
    let root = r#"{"AWS":"arn:aws:iam::111122223333:root"}"#;
    let role = r#"{"AWS":"arn:aws:iam::111122223333:role/R"}"#;
    let foreign = "arn:aws:sqs:us-east-1:444455556666:q";
    let key = "arn:aws:kms:us-east-1:111122223333:key/k";
    for (principal, action, resource, caller, expected) in [
        (root, "s3:GetObject", OBJECT, USER, Decision::ImplicitDeny),
        (r#""*""#, "s3:GetObject", OBJECT, USER, Decision::Allow),
        (root, "kms:Decrypt", key, USER, Decision::ImplicitDeny),
        (
            r#""*""#,
            "sqs:SendMessage",
            foreign,
            USER,
            Decision::ImplicitDeny,
        ),
        (
            role,
            "s3:GetObject",
            OBJECT,
            SESSION,
            Decision::ImplicitDeny,
        ),
        (r#""*""#, "s3:GetObject", OBJECT, SESSION, Decision::Allow),
        (
            r#"{"AWS":"*"}"#,
            "s3:GetObject",
            OBJECT,
            SESSION,
            Decision::Allow,
        ),
    ] {
        let mut policies = identity(&[ALLOW_ALL]);
        policies.permission_boundaries = vec![policy(ec2_only)];
        policies.resource_policies = vec![policy(&format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{principal},"Action":"*","Resource":"*"}}]}}"#
        ))];
        assert_eq!(
            decide(request(action, resource, caller), policies),
            expected,
            "{principal} {action} {caller}"
        );
    }
}

/// "Using an incomplete ARN in a session policy will result in a
/// MalformedPolicyDocumentException error."
#[test]
fn incomplete_arn_is_an_error_in_a_session_policy() {
    let loader = PolicyLoader::new();
    for (resource, valid) in [
        ("arn:aws:sqs", false),
        ("arn:aws:sqs:*", false),
        ("arn:aws:sqs:*:*:*", true),
        ("*", true),
    ] {
        for element in ["Resource", "NotResource"] {
            let json = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"*","{element}":"{resource}"}}]}}"#
            );
            assert_eq!(
                loader.parse_session_policy("s", &json).is_ok(),
                valid,
                "{element} {resource}"
            );
            assert!(loader.parse("i", &json).is_ok());
        }
    }
}

/// "If the enforcement code finds even one explicit deny that applies, the
/// enforcement code returns a final decision of Deny." A statement whose
/// condition cannot be evaluated must not hide it, wherever it stands.
#[test]
fn unevaluable_statement_does_not_hide_a_matching_deny() {
    let broken = condition("Deny", r#"{"NumericLessThan":{"s3:max-keys":"ten"}}"#);
    let deny =
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;
    let ctx = || request("s3:ListBucket", OBJECT, USER).context_key("s3:max-keys", "5");
    for order in [[broken.as_str(), deny], [deny, &broken]] {
        assert_eq!(decide(ctx(), identity(&order)), Decision::ExplicitDeny);
    }
    // In another policy type too.
    let mut policies = identity(&[deny]);
    policies.vpc_endpoint_policies = vec![policy(&broken)];
    assert_eq!(decide(ctx(), policies), Decision::ExplicitDeny);
    // With no Deny that matches, the broken one still denies: it might apply.
    assert_eq!(
        decide(ctx(), identity(&[ALLOW_ALL, &broken])),
        Decision::ImplicitDeny
    );
}

/// "Requests must be explicitly allowed by a policy or set of policies": an
/// Allow that cannot be evaluated grants nothing and does not affect another.
#[test]
fn unevaluable_allow_does_not_affect_another_allow() {
    let broken = condition("Allow", r#"{"NumericLessThan":{"s3:max-keys":"ten"}}"#);
    let ctx = || request("s3:ListBucket", OBJECT, USER).context_key("s3:max-keys", "5");
    for order in [[broken.as_str(), ALLOW_ALL], [ALLOW_ALL, &broken]] {
        assert_eq!(decide(ctx(), identity(&order)), Decision::Allow);
    }
    assert_eq!(decide(ctx(), identity(&[&broken])), Decision::ImplicitDeny);
}

/// AWS: "The NotPrincipal element with a Deny effect will always deny any IAM
/// principal that has a permissions boundary policy attached, regardless of the
/// values specified in the NotPrincipal element."
#[test]
fn not_principal_deny_always_applies_to_a_principal_with_a_boundary() {
    let deny = |not_principal: &str, condition: &str| {
        policy(&format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny",
            "NotPrincipal":{{"AWS":["{not_principal}","arn:aws:iam::111122223333:root"]}},
            "Action":"s3:*","Resource":"arn:aws:s3:::b/*"{condition}}}]}}"#
        ))
    };
    let decision = |principal: &str, deny: NamedPolicy, endpoint: bool, boundary: bool| {
        let mut policies = identity(&[ALLOW_ALL]);
        if endpoint {
            policies.vpc_endpoint_policies = vec![policy(ALLOW_ALL), deny];
        } else {
            policies.resource_policies = vec![deny];
        }
        if boundary {
            policies.permission_boundaries = vec![policy(ALLOW_ALL)];
        }
        decide(
            request("s3:GetObject", OBJECT, principal).secure_transport(true),
            policies,
        )
    };
    for (principal, named) in [
        (USER, USER),
        (
            SESSION,
            r#"arn:aws:iam::111122223333:role/R","arn:aws:sts::111122223333:assumed-role/R/sess"#,
        ),
    ] {
        for endpoint in [false, true] {
            let decision = |boundary| decision(principal, deny(named, ""), endpoint, boundary);
            assert_eq!(decision(false), Decision::Allow, "{principal}");
            assert_eq!(decision(true), Decision::ExplicitDeny, "{principal}");
        }
    }

    // Only NotPrincipal is disregarded: an unmet condition still applies.
    let insecure_only = r#","Condition":{"Bool":{"aws:SecureTransport":"false"}}"#;
    assert_eq!(
        decision(USER, deny(USER, insecure_only), false, true),
        Decision::Allow
    );

    // The root user cannot have a boundary.
    let root = "arn:aws:iam::111122223333:root";
    assert_eq!(decision(root, deny(root, ""), false, true), Decision::Allow);
}

#[test]
fn eusc_partition_is_modeled() {
    assert_eq!(Partition::parse("aws-eusc"), Some(Partition::AwsEusc));
    let arn = Arn::parse("arn:aws-eusc:iam::111122223333:role/R").unwrap();
    assert_eq!(arn.known_partition(), Some(Partition::AwsEusc));
    // The EUSC edition of the IAM guide documents service-name.amazonaws.com.
    assert!(Partition::AwsEusc.has_service_principal("ecs.amazonaws.com"));
}

#[test]
fn eusc_account_principal_matches_callers_in_that_account() {
    let bucket_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
        "Principal":{"AWS":"arn:aws-eusc:iam::111122223333:root"},
        "Action":"s3:GetObject","Resource":"arn:aws-eusc:s3:::b/*"}]}"#;
    let ctx = request(
        "s3:GetObject",
        "arn:aws-eusc:s3:::b/k",
        "arn:aws-eusc:sts::111122223333:assumed-role/R/sess",
    )
    .build()
    .unwrap();
    let policies = PolicySet {
        identity_policies: vec![policy(ALLOW_ALL)],
        resource_policies: vec![policy(bucket_policy)],
        ..Default::default()
    };
    assert_eq!(
        EvaluationEngine::new().evaluate(&ctx, &policies).decision,
        Decision::Allow
    );
}

#[test]
fn china_service_principal_domain_is_recognized() {
    assert!(Partition::AwsCn.has_service_principal("ecs.amazonaws.com.cn"));
    assert!(!Partition::Aws.has_service_principal("ecs.amazonaws.com.cn"));
}

#[test]
fn isolated_partitions_are_modeled() {
    for (name, partition) in [
        ("aws-iso", Partition::AwsIso),
        ("aws-iso-b", Partition::AwsIsoB),
        ("aws-iso-e", Partition::AwsIsoE),
        ("aws-iso-f", Partition::AwsIsoF),
    ] {
        let arn = Arn::parse(&format!("arn:{name}:iam::111122223333:role/R")).unwrap();
        assert_eq!(arn.known_partition(), Some(partition));
        assert!(partition.has_service_principal("ec2.amazonaws.com"));
    }
    assert!(Partition::AwsIso.has_service_principal("config.c2s.ic.gov"));
    assert!(Partition::AwsIsoB.has_service_principal("dms.sc2s.sgov.gov"));
}
