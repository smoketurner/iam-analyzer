//! Random questions for the simulator.

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use serde_json::{Map, Value, json};

use crate::{ContextEntry, ContextType, Simulation};

/// The kind of value a condition key holds, which decides the operators that fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Text,
    Number,
    Date,
    Bool,
    Ip,
    Arn,
}

impl KeyKind {
    fn operators(self) -> &'static [&'static str] {
        match self {
            Self::Text => &[
                "StringEquals",
                "StringNotEquals",
                "StringLike",
                "StringNotLike",
                "StringEqualsIgnoreCase",
                "StringNotEqualsIgnoreCase",
            ],
            Self::Number => &[
                "NumericEquals",
                "NumericNotEquals",
                "NumericLessThan",
                "NumericLessThanEquals",
                "NumericGreaterThan",
                "NumericGreaterThanEquals",
            ],
            Self::Date => &[
                "DateEquals",
                "DateNotEquals",
                "DateLessThan",
                "DateLessThanEquals",
                "DateGreaterThan",
                "DateGreaterThanEquals",
            ],
            Self::Bool => &["Bool"],
            Self::Ip => &["IpAddress", "NotIpAddress"],
            Self::Arn => &["ArnLike", "ArnNotLike", "ArnEquals", "ArnNotEquals"],
        }
    }

    /// Values in a request.
    fn request_values(self) -> &'static [&'static str] {
        match self {
            Self::Text => &["a", "b", "A", "ab", "a*", "", "alice"],
            Self::Number => &["1", "2", "1.0", "-3", "10"],
            Self::Date => &[
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
                "2026-01-01T00:00:00.5Z",
                "2025-12-31T23:00:00Z",
            ],
            Self::Bool => &["true", "false"],
            Self::Ip => &["10.0.0.1", "10.1.2.3", "192.0.2.7", "2001:db8::1"],
            Self::Arn => &[
                "arn:aws:sns:us-east-1:111122223333:t",
                "arn:aws:sns:eu-west-1:111122223333:t",
                "arn:aws:s3:::b",
                "arn:aws:sns:us-east-1:444455556666:t:sub",
            ],
        }
    }

    /// Values in a policy.
    fn policy_values(self) -> &'static [&'static str] {
        match self {
            Self::Text => &[
                "a",
                "b",
                "*",
                "a*",
                "?",
                "a?",
                "",
                "${aws:username}",
                "${aws:PrincipalTag/team}",
                "${aws:PrincipalTag/team, 'a'}",
                "a${*}",
            ],
            Self::Number => &["1", "2", "1.0", "-3", "10"],
            Self::Date => &[
                "2026-01-01T00:00:00Z",
                "2026-01-01",
                "2026-01-01T01:00:00+01:00",
                "1767225600",
                "2026-01-01T00:00:00.5Z",
            ],
            Self::Bool => &["true", "false"],
            Self::Ip => &[
                "10.0.0.0/8",
                "10.0.0.1",
                "10.0.0.1/32",
                "0.0.0.0/0",
                "2001:db8::/32",
                "::/0",
            ],
            Self::Arn => &[
                "arn:aws:sns:us-east-1:111122223333:t",
                "arn:aws:sns:*:111122223333:t",
                "arn:aws:sns:*:*:*",
                "arn:aws:s3:::*",
                "arn:aws:*:*:*:?",
            ],
        }
    }

    fn context_type(self, list: bool) -> ContextType {
        match (self, list) {
            (Self::Text | Self::Arn, false) => ContextType::String,
            (Self::Text | Self::Arn, true) => ContextType::StringList,
            (Self::Number, false) => ContextType::Numeric,
            (Self::Number, true) => ContextType::NumericList,
            (Self::Date, false) => ContextType::Date,
            (Self::Date, true) => ContextType::DateList,
            (Self::Bool, false) => ContextType::Boolean,
            (Self::Bool, true) => ContextType::BooleanList,
            (Self::Ip, false) => ContextType::Ip,
            (Self::Ip, true) => ContextType::IpList,
        }
    }
}

/// A condition key.
#[derive(Debug, Clone, Copy)]
struct Key {
    name: &'static str,
    kind: KeyKind,
}

impl Key {
    const ALL: &[Self] = &[
        Self::new("s3:prefix", KeyKind::Text),
        Self::new("s3:max-keys", KeyKind::Number),
        Self::new("aws:TagKeys", KeyKind::Text),
        Self::new("aws:SourceArn", KeyKind::Arn),
        Self::new("aws:SourceIp", KeyKind::Ip),
        Self::new("aws:CurrentTime", KeyKind::Date),
        Self::new("aws:MultiFactorAuthPresent", KeyKind::Bool),
        Self::new("aws:PrincipalTag/team", KeyKind::Text),
        Self::new("aws:ResourceTag/team", KeyKind::Text),
    ];

    const fn new(name: &'static str, kind: KeyKind) -> Self {
        Self { name, kind }
    }

    /// True if a request for `action` can carry this key. The simulator ignores a
    /// service's key that the action does not support.
    fn fits(self, action: &str) -> bool {
        !self.name.starts_with("s3:") || action == "s3:ListBucket"
    }

    /// An entry for this key in a request: a list for `aws:TagKeys`, and now and
    /// then for any other key but a tag, which has one value.
    fn entry(self) -> impl Strategy<Value = ContextEntry> {
        let list_weight = match self.name {
            "aws:TagKeys" => 1.0,
            name if name.contains("Tag/") => 0.0,
            _ => 0.2,
        };
        (
            proptest::bool::weighted(list_weight),
            vec(select(self.kind.request_values()), 1..=3),
        )
            .prop_map(move |(list, mut values)| {
                if !list {
                    values.truncate(1);
                }
                ContextEntry {
                    key: self.name.to_string(),
                    kind: self.kind.context_type(list),
                    values: values.into_iter().map(str::to_string).collect(),
                }
            })
    }

    /// An operator, this key and the values to compare it with.
    fn condition(self) -> impl Strategy<Value = (String, String, Value)> {
        let operator = (
            select(self.kind.operators()),
            select(&["", "ForAllValues:", "ForAnyValue:"][..]),
            select(&["", "IfExists"][..]),
        )
            .prop_map(|(base, set, exists)| format!("{set}{base}{exists}"));
        let compare = (operator, vec(select(self.kind.policy_values()), 1..=3))
            .prop_map(|(operator, values)| (operator, json!(values)));
        let null =
            select(&["true", "false"][..]).prop_map(|value| ("Null".to_string(), json!(value)));
        prop_oneof![6 => compare, 1 => null]
            .prop_map(move |(operator, values)| (operator, self.name.to_string(), values))
    }
}

/// What a request does, and the patterns that are of interest for it.
#[derive(Debug, Clone, Copy)]
struct Target {
    action: &'static str,
    resource: &'static str,
    /// The owner, if it is not in the ARN and is not the caller's account.
    owner: Option<&'static str>,
}

impl Target {
    // No KMS: the simulator is known not to follow the documentation there.
    const ALL: &[Self] = &[
        Self::new(
            "sqs:SendMessage",
            "arn:aws:sqs:us-east-1:111122223333:q",
            None,
        ),
        Self::new(
            "sqs:SendMessage",
            "arn:aws:sqs:us-east-1:444455556666:q",
            None,
        ),
        Self::new("s3:GetObject", "arn:aws:s3:::b/k", None),
        Self::new("s3:GetObject", "arn:aws:s3:::b/x/y:z", None),
        Self::new("s3:GetObject", "arn:aws:s3:::b/k", Some("444455556666")),
        Self::new("s3:ListBucket", "arn:aws:s3:::b", None),
        Self::new(
            "logs:DeleteLogGroup",
            "arn:aws:logs:us-east-1:111122223333:log-group:app",
            None,
        ),
    ];

    const ACTIONS: &[&str] = &[
        "*",
        "s3:*",
        "s3:Get*",
        "S3:getobject",
        "s3:?istBucket",
        "sqs:*",
        "sqs:SendMessage",
        "logs:*",
        "logs:Delete*",
        "ec2:*",
        "s*:*",
    ];

    const RESOURCES: &[&str] = &[
        "*",
        "arn:aws:sqs:us-east-1:111122223333:q",
        "arn:aws:sqs:*:*:q",
        "arn:aws:sqs:*:444455556666:*",
        "arn:aws:s3:::b",
        "arn:aws:s3:::b/*",
        "arn:aws:s3:::*",
        "arn:aws:s3:::b/${aws:username}",
        "arn:aws:s3:::${aws:PrincipalTag/team}/*",
        "arn:aws:s3:::b/x/*:z",
        "arn:aws:logs:*:*:log-group:*",
        "arn:aws:logs:us-east-1:111122223333:log-group?app",
    ];

    /// Patterns with a wildcard that crosses a colon. Incomplete ARNs are left out:
    /// the simulator is known not to complete them.
    const LOOSE_RESOURCES: &[&str] = &[
        "arn:aws:logs:*:log-group:app",
        "arn:aws:logs:us-*:log-group:app",
        "arn:aws:lo*-1:111122223333:log-group:app",
        "arn:aws:logs:us-east-1?111122223333:log-group:app",
        "arn:aws:logs:*:log-group:other",
    ];

    const fn new(
        action: &'static str,
        resource: &'static str,
        owner: Option<&'static str>,
    ) -> Self {
        Self {
            action,
            resource,
            owner,
        }
    }
}

/// What a generated policy is attached as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attachment {
    Principal,
    /// The simulator is known to evaluate loose patterns in a boundary apart from
    /// the other policies, so it gets none.
    Boundary,
    Resource,
    Organization,
}

/// Generates policies.
struct Policies;

impl Policies {
    const USER: &str = "arn:aws:iam::111122223333:user/alice";

    fn one_or_many(values: &'static [&'static str]) -> impl Strategy<Value = Value> {
        vec(select(values), 1..=2).prop_map(|values| match values.as_slice() {
            [one] => json!(one),
            many => json!(many),
        })
    }

    fn condition() -> impl Strategy<Value = Option<Value>> {
        let some = vec(select(Key::ALL).prop_flat_map(Key::condition), 1..=2);
        option::weighted(0.5, some).prop_map(|conditions| {
            conditions.map(|conditions| {
                let mut block = Map::new();
                for (operator, key, values) in conditions {
                    let keys = block.entry(operator).or_insert_with(|| json!({}));
                    keys[key] = values;
                }
                Value::Object(block)
            })
        })
    }

    /// A statement. `NotPrincipal` and the caller's own account as the principal are
    /// left out: the simulator is known not to follow the documentation there.
    fn statement(attachment: Attachment) -> impl Strategy<Value = Value> {
        let resources = match attachment {
            Attachment::Principal | Attachment::Organization => prop_oneof![
                1 => Self::one_or_many(Target::RESOURCES),
                1 => Self::one_or_many(Target::LOOSE_RESOURCES)
            ]
            .boxed(),
            Attachment::Boundary | Attachment::Resource => {
                Self::one_or_many(Target::RESOURCES).boxed()
            }
        };
        let principals = select(vec![
            json!({"AWS": Self::USER}),
            json!("*"),
            json!({"AWS": "*"}),
            json!({"AWS": "arn:aws:iam::111122223333:user/bob"}),
            json!({"AWS": "444455556666"}),
            json!({"Service": "sns.amazonaws.com"}),
        ]);
        (
            prop_oneof![2 => Just("Allow"), 1 => Just("Deny")],
            prop_oneof![5 => Just("Action"), 1 => Just("NotAction")],
            Self::one_or_many(Target::ACTIONS),
            prop_oneof![4 => Just("Resource"), 1 => Just("NotResource")],
            resources,
            Self::condition(),
            principals,
        )
            .prop_map(
                move |(effect, action, actions, resource, resources, condition, principals)| {
                    let mut statement = json!({
                        "Effect": effect,
                        action: actions,
                        resource: resources,
                    });
                    if let Some(statement) = statement.as_object_mut() {
                        if let Some(condition) = condition {
                            statement.insert("Condition".to_string(), condition);
                        }
                        if attachment == Attachment::Resource {
                            statement.insert("Principal".to_string(), principals);
                        }
                    }
                    statement
                },
            )
    }

    /// A policy. Half of them also allow everything, so that what the other
    /// policies say decides more often.
    fn policy(attachment: Attachment) -> impl Strategy<Value = Value> {
        (
            vec(Self::statement(attachment), 1..=3),
            any::<bool>(),
            prop_oneof![
                6 => Just(Some("2012-10-17")),
                1 => Just(Some("2008-10-17")),
                1 => Just(None)
            ],
        )
            .prop_map(move |(mut statements, allow_all, version)| {
                if allow_all && attachment != Attachment::Resource {
                    statements.push(json!({"Effect": "Allow", "Action": "*", "Resource": "*"}));
                }
                let mut policy = json!({ "Statement": statements });
                if let (Some(version), Some(policy)) = (version, policy.as_object_mut()) {
                    policy.insert("Version".to_string(), json!(version));
                }
                policy
            })
    }
}

impl Simulation {
    /// Random questions. Not all of them can be asked: see [`Simulation::check`].
    pub fn random() -> impl Strategy<Value = Self> {
        let context = subsequence(Key::ALL, 0..=Key::ALL.len()).prop_flat_map(|keys| {
            keys.into_iter()
                .map(|key| (Just(key), key.entry()).boxed())
                .collect::<Vec<_>>()
        });
        (
            select(Target::ALL),
            prop_oneof![5 => Just(Policies::USER), 1 => Just("arn:aws:iam::111122223333:role/R")],
            context,
            vec(Policies::policy(Attachment::Principal), 1..=2),
            option::weighted(0.5, Policies::policy(Attachment::Resource)),
            option::weighted(0.3, Policies::policy(Attachment::Boundary)),
            prop_oneof![
                2 => Just(Vec::new()),
                1 => vec(vec(Policies::policy(Attachment::Organization), 1..=2), 1..=2)
            ],
        )
            .prop_map(
                |(target, caller, mut context, identity, resource_policy, boundary, scps)| {
                    context.retain(|(key, _): &(Key, ContextEntry)| key.fits(target.action));
                    Self {
                        caller: caller.to_string(),
                        action: target.action.to_string(),
                        resource: target.resource.to_string(),
                        resource_owner: target.owner.map(str::to_string),
                        context: context.into_iter().map(|(_, entry)| entry).collect(),
                        identity,
                        // The simulator does not combine a role with a resource policy.
                        resource_policy: resource_policy.filter(|_| caller == Policies::USER),
                        boundary,
                        scps,
                    }
                },
            )
    }
}
