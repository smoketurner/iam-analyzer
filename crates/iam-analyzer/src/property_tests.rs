//! Property-based tests: invariants of the documented evaluation flow, checked
//! on generated policies and requests.
//!
//! Each test quotes the AWS sentence its invariant follows from. Sources, in
//! the IAM User Guide unless noted:
//! - reference_policies_evaluation-logic.html (how policy types combine)
//! - reference_policies_evaluation-logic_policy-eval-denyallow.html (deny evaluation)
//! - reference_policies_condition-logic-multiple-context-keys-or-values.html (NOR)
//! - reference_policies_elements_condition_operators.html (IfExists, ARN operators)
//! - reference_policies_elements_action.html (case, wildcards)
//! - reference_policies_elements_resource.html (wildcards in ARN segments)
//! - reference_policies_grammar.html (single value or array)
//! - AWS Organizations: orgs_manage_policies_scps_evaluation.html,
//!   orgs_manage_policies_rcps_evaluation.html
//! - AWS PrivateLink: vpc-endpoints-access.html
//!
//! The generators draw from a small vocabulary, so that statements match often
//! and policies interact. A few values are malformed on purpose. A failure
//! prints a shrunk counter-example; once understood, pin it as a named test in
//! `aws_accuracy_tests.rs` or next to the code it concerns.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    reason = "a test helper that panics fails the test"
)]

use crate::arn::pattern::Glob;
use crate::eval::{OuPolicySet, PolicyType, PolicyUsage, PolicyValue, RequestContextBuilder};
use crate::policy::action::ActionPattern;
use crate::policy::{BaseOperator, ConditionOperator};
use crate::{
    ArnPattern, Decision, Effect, EvaluationEngine, NamedPolicy, OrganizationHierarchy, Policy,
    PolicySet, RequestContext, Statement,
};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;
use serde_json::{Map, Value, json};

/// Every operator except `Null`, which takes neither `IfExists` nor a negation.
const OPERATORS: &[BaseOperator] = &[
    BaseOperator::StringEquals,
    BaseOperator::StringNotEquals,
    BaseOperator::StringEqualsIgnoreCase,
    BaseOperator::StringNotEqualsIgnoreCase,
    BaseOperator::StringLike,
    BaseOperator::StringNotLike,
    BaseOperator::NumericEquals,
    BaseOperator::NumericNotEquals,
    BaseOperator::NumericLessThan,
    BaseOperator::NumericLessThanEquals,
    BaseOperator::NumericGreaterThan,
    BaseOperator::NumericGreaterThanEquals,
    BaseOperator::DateEquals,
    BaseOperator::DateNotEquals,
    BaseOperator::DateLessThan,
    BaseOperator::DateLessThanEquals,
    BaseOperator::DateGreaterThan,
    BaseOperator::DateGreaterThanEquals,
    BaseOperator::Bool,
    BaseOperator::BinaryEquals,
    BaseOperator::IpAddress,
    BaseOperator::NotIpAddress,
    BaseOperator::ArnEquals,
    BaseOperator::ArnNotEquals,
    BaseOperator::ArnLike,
    BaseOperator::ArnNotLike,
];

/// A policy type that limits access and never grants it.
#[derive(Debug, Clone, Copy)]
enum Guardrail {
    Scp,
    Rcp,
    VpcEndpoint,
    Boundary,
    Session,
}

impl Guardrail {
    const ALL: &[Self] = &[
        Self::Scp,
        Self::Rcp,
        Self::VpcEndpoint,
        Self::Boundary,
        Self::Session,
    ];

    /// `set` without any policy of this type.
    fn detached(self, mut set: PolicySet) -> PolicySet {
        match self {
            Self::Scp => set.scp_hierarchy = None,
            Self::Rcp => set.rcp_hierarchy = None,
            Self::VpcEndpoint => set.vpc_endpoint_policies.clear(),
            Self::Boundary => set.permission_boundaries.clear(),
            Self::Session => set.session_policies.clear(),
        }
        set
    }

    /// `set` with `policies` as its policies of this type.
    fn attached(self, mut set: PolicySet, policies: Vec<NamedPolicy>) -> PolicySet {
        let hierarchy = |policies| OrganizationHierarchy {
            root_policies: policies,
            ..Default::default()
        };
        match self {
            Self::Scp => set.scp_hierarchy = Some(hierarchy(policies)),
            Self::Rcp => set.rcp_hierarchy = Some(hierarchy(policies)),
            Self::VpcEndpoint => set.vpc_endpoint_policies = policies,
            Self::Boundary => set.permission_boundaries = policies,
            Self::Session => set.session_policies = policies,
        }
        set
    }
}

/// Strategies for policies, conditions and requests.
struct Gen;

impl Gen {
    fn text(values: &'static [&'static str]) -> impl Strategy<Value = String> {
        select(values).prop_map(str::to_string)
    }

    fn action() -> impl Strategy<Value = String> {
        Self::text(&[
            "s3:GetObject",
            "s3:getobject",
            "s3:PutObject",
            "sqs:SendMessage",
            "kms:Decrypt",
            "sts:AssumeRole",
            "sts:AssumeRoleWithSAML",
        ])
    }

    fn action_pattern() -> impl Strategy<Value = String> {
        prop_oneof![
            2 => Just("*".to_string()),
            2 => Self::text(&["s3:*", "S3:Get*", "s3:?etObject", "sqs:*", "kms:*", "sts:*"]),
            1 => Self::action(),
            1 => Just("malformed".to_string()),
        ]
    }

    fn resource() -> impl Strategy<Value = String> {
        Self::text(&[
            "arn:aws:s3:::b/alice/k",
            "arn:aws:s3:::b",
            "arn:aws:sqs:us-east-1:111122223333:q",
            "arn:aws:sqs:eu-west-1:444455556666:q",
            "arn:aws:kms:us-east-1:111122223333:key/k",
            "arn:aws:iam::111122223333:role/R",
            "arn:aws:logs:us-east-1:111122223333:log-group:app",
            "*",
        ])
    }

    fn resource_pattern() -> impl Strategy<Value = String> {
        prop_oneof![
            3 => Just("*".to_string()),
            3 => Self::text(&[
                "arn:aws:s3:::*",
                "arn:aws:s3:::b/${aws:username}/*",
                "arn:aws:s3:::b/${aws:PrincipalTag/team, 'alice'}/?",
                "arn:aws:s3:::${*}",
                "arn:aws:sqs:*:111122223333:*",
                "arn:aws:logs:*:log-group:app",
                "arn:aws:kms:*",
                "arn:aws:sqs",
            ]),
            1 => Self::resource(),
        ]
    }

    fn caller() -> impl Strategy<Value = String> {
        Self::text(&[
            "arn:aws:iam::111122223333:user/alice",
            "arn:aws:iam::444455556666:user/bob",
            "arn:aws:iam::111122223333:root",
            "arn:aws:iam::111122223333:role/R",
            "arn:aws:sts::111122223333:assumed-role/R/sess",
            "arn:aws:sts::111122223333:federated-user/fred",
            "arn:aws:iam::111122223333:role/aws-service-role/x.amazonaws.com/X",
        ])
    }

    /// A `Principal` or `NotPrincipal` value.
    fn principal() -> impl Strategy<Value = Value> {
        prop_oneof![
            Just(json!("*")),
            Just(json!({"AWS": "111122223333"})),
            Just(json!({"Service": "s3.amazonaws.com"})),
            vec(Self::caller(), 1..3).prop_map(|arns| json!({ "AWS": arns })),
        ]
    }

    /// A value for a condition, in a policy or in a request.
    fn condition_value() -> impl Strategy<Value = String> {
        prop_oneof![
            Self::text(&["alice", "ALICE", "a*", "?lice", "", "${aws:username}"]),
            Self::text(&["1", "2", "1.0", "-3", "NaN"]),
            Self::text(&["true", "false", "maybe"]),
            Self::text(&["2026-01-01", "2026-01-01T00:00:00Z", "2026-13-01"]),
            Self::text(&["10.0.0.1", "10.0.0.0/8", "2001:db8::1", "10.0.0.0/99"]),
            Self::text(&["arn:aws:s3:::b", "arn:aws:s3:::*", "arn:aws:s3"]),
        ]
    }

    /// A value in the form `operator` compares, or now and then in any form.
    fn value_for(operator: BaseOperator) -> BoxedStrategy<String> {
        let name = operator.as_str();
        let typed = if name.starts_with("Numeric") {
            Self::text(&["1", "1.0", "2", "-3"]).boxed()
        } else if name.starts_with("Date") {
            Self::text(&["2026-01-01", "2026-01-01T00:00:00Z", "1767225600", "0"]).boxed()
        } else if name.starts_with("Bool") {
            Self::text(&["true", "false", "TRUE"]).boxed()
        } else if name.contains("IpAddress") {
            Self::text(&["10.0.0.1", "10.0.0.0/8", "192.0.2.7", "2001:db8::1"]).boxed()
        } else if name.starts_with("Arn") {
            Self::text(&["arn:aws:s3:::b", "arn:aws:s3:::*", "arn:aws:s3:::?"]).boxed()
        } else {
            Self::text(&["alice", "ALICE", "bob", "a*", "?lice"]).boxed()
        };
        prop_oneof![5 => typed, 1 => Self::condition_value()].boxed()
    }

    /// Text meant to upset a parser: pieces of ARNs, variables, dates, numbers
    /// and CIDR blocks joined at random, or any characters at all.
    fn hostile_text() -> impl Strategy<Value = String> {
        let piece = Self::text(&[
            "arn:",
            ":",
            "/",
            "*",
            "?",
            "${",
            "}",
            "$",
            "'",
            ", '",
            "aws:",
            "PrincipalTag/",
            "RequestTag/",
            "s3",
            "sts",
            "iam",
            ":root",
            ":user/",
            "assumed-role/",
            "role/",
            "-",
            "+",
            ".",
            "T",
            "Z",
            "2026",
            "12",
            "01",
            "é",
            "İ",
            "\u{212A}",
            "",
            "IfExists",
            "e9",
        ]);
        prop_oneof![
            3 => vec(piece, 0..9).prop_map(|pieces| pieces.concat()),
            1 => any::<String>(),
        ]
    }

    fn operator() -> impl Strategy<Value = BaseOperator> {
        select(OPERATORS)
    }

    /// An operator, a set-operator prefix, and values for policy and request.
    fn comparison() -> impl Strategy<Value = (BaseOperator, String, Vec<String>, Vec<String>)> {
        Self::operator().prop_flat_map(|operator| {
            (
                Just(operator),
                Self::text(&["", "ForAllValues:", "ForAnyValue:"]),
                vec(Self::value_for(operator), 1..4),
                vec(Self::value_for(operator), 1..4),
            )
        })
    }

    /// A `Condition` block with one to three operators.
    fn condition() -> impl Strategy<Value = Value> {
        let key = Self::text(&[
            "test:key",
            "aws:username",
            "aws:PrincipalTag/Team",
            "test:no",
        ]);
        let entry = (Self::comparison(), any::<bool>(), key).prop_map(
            |((operator, prefix, values, _), if_exists, key)| {
                let suffix = if if_exists { "IfExists" } else { "" };
                (
                    format!("{prefix}{operator}{suffix}"),
                    json!({ key: values }),
                )
            },
        );
        let null = Self::text(&["true", "false"])
            .prop_map(|v| ("Null".to_string(), json!({ "test:key": v })));
        vec(prop_oneof![5 => entry, 1 => null], 1..4)
            .prop_map(|entries| Value::Object(entries.into_iter().collect()))
    }

    /// One value or an array: AWS's grammar allows both for one element.
    fn one_or_many(item: impl Strategy<Value = String>) -> impl Strategy<Value = Value> {
        (vec(item, 1..3), any::<bool>()).prop_map(|(items, array)| match items.as_slice() {
            [one] if !array => json!(one),
            _ => json!(items),
        })
    }

    /// A statement as policy JSON. `principal` is for resource-based policies.
    fn statement_json(principal: bool, effects: &'static [&'static str]) -> BoxedStrategy<Value> {
        let principal = if principal {
            Self::principal().prop_map(Some).boxed()
        } else {
            Just(None).boxed()
        };
        (
            Self::text(effects),
            (Self::one_or_many(Self::action_pattern()), 0..6),
            (Self::one_or_many(Self::resource_pattern()), 0..6),
            (principal, 0..6),
            prop::option::weighted(0.4, Self::condition()),
            prop::option::of(Self::text(&["One", "Two"])),
        )
            .prop_map(|(effect, action, resource, principal, condition, sid)| {
                // One time in six, the `Not` form of the element.
                let name = |element: &str, roll: i32| match roll {
                    0 => format!("Not{element}"),
                    _ => element.to_string(),
                };
                let mut statement = Map::new();
                statement.insert("Effect".into(), json!(effect));
                statement.insert(name("Action", action.1), action.0);
                statement.insert(name("Resource", resource.1), resource.0);
                if let (Some(value), roll) = principal {
                    statement.insert(name("Principal", roll), value);
                }
                if let Some(condition) = condition {
                    statement.insert("Condition".into(), condition);
                }
                if let Some(sid) = sid {
                    statement.insert("Sid".into(), json!(sid));
                }
                Value::Object(statement)
            })
            .boxed()
    }

    fn policy_json(principal: bool) -> impl Strategy<Value = Value> {
        const EFFECTS: &[&str] = &["Allow", "Allow", "Deny"];
        (
            prop::option::of(Self::text(&["2012-10-17", "2008-10-17"])),
            prop::option::of(Just("id".to_string())),
            vec(Self::statement_json(principal, EFFECTS), 0..4),
        )
            .prop_map(|(version, id, statements)| {
                let mut policy = Map::new();
                if let Some(version) = version {
                    policy.insert("Version".into(), json!(version));
                }
                if let Some(id) = id {
                    policy.insert("Id".into(), json!(id));
                }
                policy.insert("Statement".into(), json!(statements));
                Value::Object(policy)
            })
    }

    fn policies(principal: bool) -> impl Strategy<Value = Vec<NamedPolicy>> {
        vec(Self::policy_json(principal), 0..3).prop_map(|documents| {
            documents
                .into_iter()
                .map(|json| NamedPolicy::new("p", serde_json::from_value(json).unwrap()))
                .collect()
        })
    }

    /// Policies to attach as a guardrail, half of the time with a full-access
    /// policy so that the request can get past them.
    fn guardrail() -> impl Strategy<Value = Vec<NamedPolicy>> {
        (Self::policies(false), any::<bool>()).prop_map(|(mut policies, full_access)| {
            if full_access {
                let allow_all = json!({"Statement":
                    {"Effect": "Allow", "Action": "*", "Resource": "*"}});
                policies.push(NamedPolicy::new(
                    "FullAccess",
                    serde_json::from_value(allow_all).unwrap(),
                ));
            }
            policies
        })
    }

    fn hierarchy() -> impl Strategy<Value = OrganizationHierarchy> {
        (
            Self::guardrail(),
            vec(Self::guardrail(), 0..2),
            Self::guardrail(),
        )
            .prop_map(
                |(root_policies, ous, account_policies)| OrganizationHierarchy {
                    root_policies,
                    ou_policies: ous
                        .into_iter()
                        .map(|policies| OuPolicySet {
                            ou_id: "ou".to_string(),
                            ou_name: None,
                            policies,
                        })
                        .collect(),
                    account_policies,
                },
            )
    }

    fn policy_set() -> impl Strategy<Value = PolicySet> {
        (
            prop::option::weighted(0.3, Self::hierarchy()),
            prop::option::weighted(0.3, Self::hierarchy()),
            prop::option::weighted(0.3, Self::guardrail()),
            Self::guardrail(),
            Self::policies(true),
            prop::option::weighted(0.3, Self::guardrail()),
            prop::option::weighted(0.3, Self::guardrail()),
        )
            .prop_map(
                |(scps, rcps, endpoint, identity, resource, boundary, session)| PolicySet {
                    scp_hierarchy: scps,
                    rcp_hierarchy: rcps,
                    vpc_endpoint_policies: endpoint.unwrap_or_default(),
                    identity_policies: identity,
                    resource_policies: resource,
                    permission_boundaries: boundary.unwrap_or_default(),
                    session_policies: session.unwrap_or_default(),
                },
            )
    }

    fn context() -> impl Strategy<Value = RequestContext> {
        (
            Self::action(),
            Self::resource(),
            prop::option::weighted(0.9, Self::caller()),
            prop::option::of(vec(Self::condition_value(), 1..3)),
            prop::option::of(Self::condition_value()),
            prop::bool::weighted(0.1),
        )
            .prop_map(|(action, resource, caller, values, team, management)| {
                let mut builder: RequestContextBuilder = RequestContext::builder()
                    .action(action)
                    .resource(resource)
                    .management_account(management)
                    .principal_service_name("s3.amazonaws.com");
                if let Some(caller) = caller {
                    builder = builder.principal_arn(caller);
                }
                if let Some(values) = values {
                    builder = builder.context_key_multi("test:key", values);
                }
                if let Some(team) = team {
                    builder = builder.principal_tag("team", team);
                }
                builder.build().unwrap()
            })
    }
}

/// The policy lists of a set, for tests that change one of them.
struct Lists;

impl Lists {
    fn of(set: &mut PolicySet) -> Vec<&mut Vec<NamedPolicy>> {
        let mut lists = vec![
            &mut set.vpc_endpoint_policies,
            &mut set.identity_policies,
            &mut set.resource_policies,
            &mut set.permission_boundaries,
            &mut set.session_policies,
        ];
        for hierarchy in [&mut set.scp_hierarchy, &mut set.rcp_hierarchy]
            .into_iter()
            .flatten()
        {
            lists.push(&mut hierarchy.root_policies);
            lists.extend(hierarchy.ou_policies.iter_mut().map(|ou| &mut ou.policies));
            lists.push(&mut hierarchy.account_policies);
        }
        lists
    }
}

/// A seeded permutation (xorshift), so that one seed reorders every list.
struct Shuffler(u64);

impl Shuffler {
    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            let choices = u64::try_from(i).unwrap().saturating_add(1);
            items.swap(i, usize::try_from(self.0 % choices).unwrap());
        }
    }
}

/// A slow, obviously correct matcher to compare the real ones against.
struct ReferenceGlob;

impl ReferenceGlob {
    /// `crosses(rest)` says whether the wildcard at the head of `rest` can match
    /// a colon.
    fn matches(pattern: &[char], text: &[char], crosses: &dyn Fn(&[char]) -> bool) -> bool {
        let absorbs = |c: char| c != ':' || crosses(pattern);
        match (pattern, text) {
            ([], text) => text.is_empty(),
            (['*', rest @ ..], text) => {
                Self::matches(rest, text, crosses)
                    || matches!(text, [c, tail @ ..]
                        if absorbs(*c) && Self::matches(pattern, tail, crosses))
            }
            (['?', rest @ ..], [c, tail @ ..]) => absorbs(*c) && Self::matches(rest, tail, crosses),
            ([p, rest @ ..], [c, tail @ ..]) => p == c && Self::matches(rest, tail, crosses),
            (_, []) => false,
        }
    }
}

/// Shorthand for a decision.
struct Evaluate;

impl Evaluate {
    fn decision(context: &RequestContext, set: &PolicySet) -> Decision {
        EvaluationEngine::new().evaluate(context, set).decision
    }

    /// Evaluate one condition; `None` if it cannot be evaluated.
    fn condition(operator: &str, request: Option<&Vec<String>>, policy: &[String]) -> Option<bool> {
        let policy: Vec<_> = policy.iter().map(PolicyValue::new).collect();
        ConditionOperator::parse(operator)
            .matches(request.map(Vec::as_slice), &policy)
            .ok()
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        // Counter-examples are pinned as named tests, not as seed files.
        failure_persistence: None,
        // At least this many; set PROPTEST_CASES for a deeper run.
        cases: ProptestConfig::default().cases.max(1024),
        ..ProptestConfig::default()
    })]

    /// AWS: "An explicit deny overrides an explicit allow."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html>
    #[test]
    fn adding_a_deny_never_grants(
        context in Gen::context(),
        before in Gen::policy_set(),
        deny in Gen::statement_json(true, &["Deny"]),
        list in any::<prop::sample::Index>(),
        in_existing_policy in any::<bool>(),
    ) {
        let deny: Statement = serde_json::from_value(deny).unwrap();
        let mut after = before.clone();
        let mut lists = Lists::of(&mut after);
        let chosen = list.index(lists.len());
        let list = &mut lists[chosen];
        match list.first_mut() {
            Some(policy) if in_existing_policy => policy.policy.statement.push(deny),
            _ => list.push(NamedPolicy::new(
                "deny",
                Policy { version: None, id: None, statement: vec![deny] },
            )),
        }
        if Evaluate::decision(&context, &after) == Decision::Allow {
            prop_assert_eq!(Evaluate::decision(&context, &before), Decision::Allow);
        }
    }

    /// AWS, on SCPs and RCPs: "the resulting permissions are the intersection of
    /// the user's policies, service control policies (SCPs), and resource control
    /// policy (RCP)." On boundaries: "when you add a permissions boundary to a
    /// user with existing identity-based policies, you might reduce the actions
    /// that the user can perform."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html>
    ///
    /// On session policies: "The permissions for a session are the intersection of
    /// the identity-based policies for the IAM entity ... and the session policies."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html>
    ///
    /// On endpoint policies: "The default endpoint policy grants full access to
    /// the endpoint", so any other policy can only narrow it.
    /// <https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html>
    ///
    /// This holds for a type that had no policies. A second SCP at a level that
    /// already has one can widen access, because either may allow.
    #[test]
    fn attaching_a_guardrail_never_grants(
        context in Gen::context(),
        set in Gen::policy_set(),
        guardrail in select(Guardrail::ALL),
        policies in Gen::guardrail(),
    ) {
        let without = guardrail.detached(set);
        let with = guardrail.attached(without.clone(), policies);
        if Evaluate::decision(&context, &with) == Decision::Allow {
            prop_assert_eq!(Evaluate::decision(&context, &without), Decision::Allow);
        }
    }

    /// AWS: "there must be an explicit Allow statement at every level from the
    /// root through each OU in the direct path to the account".
    /// <https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html>
    #[test]
    fn adding_an_scp_level_never_grants(
        context in Gen::context(),
        set in Gen::policy_set(),
        hierarchy in Gen::hierarchy(),
        policies in Gen::guardrail(),
    ) {
        let mut before = set;
        before.scp_hierarchy = Some(hierarchy);
        let mut after = before.clone();
        after.scp_hierarchy.as_mut().unwrap().ou_policies.push(OuPolicySet {
            ou_id: "ou-new".to_string(),
            ou_name: None,
            policies,
        });
        if Evaluate::decision(&context, &after) == Decision::Allow {
            prop_assert_eq!(Evaluate::decision(&context, &before), Decision::Allow);
        }
    }

    /// AWS: "If the enforcement code finds even one explicit deny that applies,
    /// the enforcement code returns a final decision of Deny."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html>
    ///
    /// SCPs do not apply to the management account or service-linked roles, RCPs
    /// do not apply to service-linked roles, and an anonymous caller has no SCPs,
    /// identity policies, boundary or session.
    #[test]
    fn explicit_deny_iff_a_deny_statement_matches(
        context in Gen::context(),
        set in Gen::policy_set(),
    ) {
        let has_principal = context.principal_arn.is_some();
        let service_linked = context.is_service_linked_role;
        let mut applicable: Vec<(PolicyType, &NamedPolicy)> = Vec::new();
        let mut add = |policy_type, policies: Vec<_>| {
            applicable.extend(policies.into_iter().map(|p| (policy_type, p)));
        };
        add(PolicyType::VpcEndpoint, set.vpc_endpoint_policies.iter().collect());
        add(PolicyType::ResourceBased, set.resource_policies.iter().collect());
        if has_principal {
            add(PolicyType::IdentityBased, set.identity_policies.iter().collect());
            add(PolicyType::PermissionBoundary, set.permission_boundaries.iter().collect());
            add(PolicyType::SessionPolicy, set.session_policies.iter().collect());
        }
        if let Some(scps) = &set.scp_hierarchy
            && has_principal && !service_linked && !context.is_management_account
        {
            add(PolicyType::Scp, scps.policies().collect());
        }
        if let Some(rcps) = &set.rcp_hierarchy && !service_linked {
            add(PolicyType::Rcp, rcps.policies().collect());
        }
        let principal_has_boundary = has_principal
            && !context.is_root_user()
            && !set.permission_boundaries.is_empty();
        let denied = applicable.iter().any(|(policy_type, named)| {
            named.policy.statement.iter().any(|statement| {
                statement.effect == Effect::Deny
                    && named
                        .policy
                        .statement_matches(
                            statement,
                            &context,
                            PolicyUsage { policy_type: *policy_type, principal_has_boundary },
                        )
                        .is_ok_and(|result| result.matches)
            })
        });
        prop_assert_eq!(
            Evaluate::decision(&context, &set) == Decision::ExplicitDeny,
            denied
        );
    }

    /// AWS defines the outcome by whether applicable statements exist, not by
    /// their position: "If policies that apply to a request include an Allow
    /// statement and a Deny statement, the Deny statement trumps the Allow
    /// statement."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_AccessPolicyLanguage_Interplay.html>
    #[test]
    fn decision_ignores_statement_and_policy_order(
        context in Gen::context(),
        before in Gen::policy_set(),
        seed in any::<u64>(),
    ) {
        let mut shuffler = Shuffler(seed | 1);
        let mut after = before.clone();
        for list in Lists::of(&mut after) {
            shuffler.shuffle(list);
            for named in list {
                shuffler.shuffle(&mut named.policy.statement);
            }
        }
        let engine = EvaluationEngine::new();
        let (a, b) = (engine.evaluate(&context, &before), engine.evaluate(&context, &after));
        prop_assert_eq!(a.decision, b.decision);
        prop_assert_eq!(a.deciding_policy_type, b.deciding_policy_type);
    }

    /// AWS: "a logical NOR or NOT OR returns true only if all values evaluate to
    /// false". So for a key with one value in the request, the negated operator is
    /// the negation of the positive one, however many values the policy lists.
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html>
    #[test]
    fn negated_operator_is_the_negation_of_its_positive_form(
        (operator, _, policy, request) in Gen::comparison(),
    ) {
        // AWS's recorded decisions: a request value that is not an ARN makes both
        // forms of an ARN operator false.
        prop_assume!(!operator.compares_arns() || crate::Arn::parse(&request[0]).is_ok());
        if operator.is_negated() {
            let positive = BaseOperator::parse(&operator.as_str().replacen("Not", "", 1)).unwrap();
            let request = vec![request[0].clone()];
            prop_assert_eq!(
                Evaluate::condition(operator.as_str(), Some(&request), &policy),
                Evaluate::condition(positive.as_str(), Some(&request), &policy).map(|m| !m)
            );
        }
    }

    /// AWS: "If the condition key is present in the context of the request,
    /// process the key as specified in the policy. If the key is not present,
    /// evaluate the condition element as true."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html>
    #[test]
    fn if_exists_only_matters_when_the_key_is_absent(
        (operator, prefix, policy, request) in Gen::comparison(),
    ) {
        let base = format!("{prefix}{operator}");
        let if_exists = format!("{base}IfExists");
        prop_assert_eq!(
            Evaluate::condition(&if_exists, Some(&request), &policy),
            Evaluate::condition(&base, Some(&request), &policy)
        );
        // AWS's recorded decisions: ForAnyValue is false without the key all the same.
        prop_assert_eq!(
            Evaluate::condition(&if_exists, None, &policy),
            Some(prefix != "ForAnyValue:")
        );
    }

    /// AWS: "The ArnEquals and ArnLike condition operators behave identically",
    /// as do "ArnNotEquals and ArnNotLike".
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html>
    #[test]
    fn arn_equals_and_arn_like_are_the_same(
        policy in vec(Gen::value_for(BaseOperator::ArnLike), 1..4),
        request in vec(Gen::value_for(BaseOperator::ArnLike), 1..4),
    ) {
        for (equals, like) in [("ArnEquals", "ArnLike"), ("ArnNotEquals", "ArnNotLike")] {
            prop_assert_eq!(
                Evaluate::condition(equals, Some(&request), &policy),
                Evaluate::condition(like, Some(&request), &policy)
            );
        }
    }

    /// AWS: "The prefix and the action name are case insensitive. For example,
    /// iam:ListAccessKeys is the same as IAM:listaccesskeys."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html>
    #[test]
    fn action_without_wildcards_matches_only_itself(
        pattern in "[a-cA-C]{1,2}:[a-cA-C]{1,2}",
        action in "[a-cA-C]{1,2}:[a-cA-C]{1,2}",
    ) {
        let matches = |pattern: &str| {
            ActionPattern::parse(pattern)
                .unwrap()
                .matches(&action)
        };
        prop_assert_eq!(matches(&pattern), pattern.eq_ignore_ascii_case(&action));
        prop_assert!(matches("*"));
        prop_assert!(matches(&action));
    }

    /// AWS: "Case-sensitive matching of the ARN. Each of the six colon-delimited
    /// components of the ARN is checked separately".
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html>
    #[test]
    fn arn_without_wildcards_matches_only_itself(
        pattern in "arn:[aA]:[ab]:[ab]?:[12]?:[aA/:]{0,3}",
        arn in "arn:[aA]:[ab]:[ab]?:[12]?:[aA/:]{0,3}",
    ) {
        prop_assert_eq!(ArnPattern::parse(&pattern).unwrap().matches_str(&arn), pattern == arn);
        prop_assert!(ArnPattern::parse(&arn).unwrap().matches_str(&arn));
        prop_assert!(ArnPattern::parse("*").unwrap().matches_str(&arn));
    }

    /// AWS: "Any combination of characters (*)" and "Any single character (?)".
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html>
    #[test]
    fn glob_agrees_with_the_reference_matcher(pattern in "[ab:*?]{0,8}", text in "[ab:]{0,8}") {
        let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
        prop_assert_eq!(
            Glob::new(&pattern).matches(&text),
            ReferenceGlob::matches(&p, &t, &|_| true)
        );
    }

    /// Matching field by field agrees with [`ArnPattern`] on a complete pattern, and
    /// never matches more than matching the ARN as plain text.
    #[test]
    fn matching_arn_fields_is_stricter_than_matching_text(
        pattern in "arn(:[ab*?]{0,2}){0,4}:[ab:*?]{0,4}",
        arn in "arn(:[ab]{1,2}){4}:[ab:]{0,4}",
    ) {
        let glob = Glob::new(&pattern);
        let by_field = glob.matches_arn_fields(&arn);
        prop_assert!(!by_field || glob.matches(&arn));
        if let Ok(complete) = ArnPattern::parse(&pattern) {
            prop_assert_eq!(by_field, complete.matches_str(&arn));
        }
    }

    /// AWS: "If the element takes an array ... but only one value is included, the
    /// brackets are optional", and elements marked `?` in the grammar are optional.
    /// Both must survive a round trip as they were written.
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html>
    #[test]
    fn policy_survives_a_round_trip(document in Gen::policy_json(true)) {
        let policy: Policy = serde_json::from_value(document.clone()).unwrap();
        let written = serde_json::to_string(&policy).unwrap();
        prop_assert_eq!(&serde_json::from_str::<Policy>(&written).unwrap(), &policy);
        prop_assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), document);
    }

    /// Not an AWS rule: no text in a policy or request makes the engine panic.
    #[test]
    fn arbitrary_text_does_not_panic(
        texts in vec(Gen::hostile_text(), 8),
        operator in Gen::operator(),
        prefix in Gen::text(&["", "ForAllValues:", "ForAnyValue:"]),
        effect in Gen::text(&["Allow", "Deny"]),
    ) {
        let [action, resource, principal, key, value, other, caller, tag] = &texts[..] else {
            unreachable!()
        };
        let document = json!({"Version": "2012-10-17", "Statement": [{
            "Effect": effect,
            "Principal": {"AWS": principal, "Service": other},
            "Action": [action, "*"],
            "Resource": [resource, "*"],
            "Condition": {format!("{prefix}{operator}"): {key: [value, other]}, other: {tag: value}},
        }]});
        let policy: Policy = serde_json::from_value(document).unwrap();
        policy.validate();
        let context = RequestContext::builder()
            .action(action)
            .resource(resource)
            .principal_arn(caller)
            .source_arn(other)
            .principal_tag(tag, value)
            .context_key(key, value)
            .build()
            .unwrap();
        for matching in [action.as_str(), "s3:GetObject"] {
            let mut context = context.clone();
            context.action = matching.to_string();
            let set = PolicySet {
                identity_policies: vec![NamedPolicy::new("p", policy.clone())],
                resource_policies: vec![NamedPolicy::new("p", policy.clone())],
                ..Default::default()
            };
            let result = EvaluationEngine::new().evaluate(&context, &set);
            let _ = (result.to_string(), result.summary());
        }
    }
}
