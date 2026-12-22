//! The generated catalog of AWS operations every request is resolved from.
//!
//! `data/catalog.json` is written by the `iam-analyzer-catalog` crate from two AWS
//! sources: the Smithy API models (<https://github.com/aws/api-models-aws>)
//! and the Service Reference
//! (<https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html>).
//! It says, for every operation of every service, how the operation is
//! recognised on the wire, which IAM action authorizes it and which request
//! members name its resources.
//!
//! Facts AWS documents only in prose (an action that depends on a header,
//! a condition key a parameter supplies) are kept in `data/overrides.json`,
//! each with its AWS source, and merged in by the generator. The resolver
//! reads the one merged catalog and treats every service alike.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::error::ResolveError;
use crate::request::Parameters;
use crate::service::Protocol;
use crate::sigv4::CredentialScope;

/// Where an input member is sent in a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MemberLocation {
    /// The body: a top-level JSON member, or a form field in the query
    /// protocols.
    Body,
    /// A `{label}` of the URI path.
    Label,
    /// A query string parameter.
    Query,
    /// An HTTP header.
    Header,
    /// A segment of the request path, by position.
    Path,
}

/// What to take from a member's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MemberPart {
    /// The value itself.
    Whole,
    /// The value is an `http` or `https` URL; take this segment of its
    /// path.
    UrlPathSegment(usize),
}

/// A reference to an input member, such as `b:KeyId` in the catalog.
///
/// `b:` is a body member, `q:` a query parameter, `h:` a header, `l:` a
/// path label and `p:N` the Nth segment of the request path. `[]` marks a
/// list, a trailing `*` any member whose name has that prefix, and
/// `|url-path:N` takes the Nth path segment of a URL value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct MemberRef {
    location: MemberLocation,
    name: String,
    is_list: bool,
    is_prefix: bool,
    part: MemberPart,
}

impl MemberRef {
    /// Where the member is sent.
    pub(crate) fn location(&self) -> MemberLocation {
        self.location
    }

    /// The member's name on the wire, or the name prefix if
    /// [`is_prefix`](Self::is_prefix).
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// True if the member is a list of strings.
    pub(crate) fn is_list(&self) -> bool {
        self.is_list
    }

    /// True if the reference stands for every member whose name starts
    /// with [`name`](Self::name).
    pub(crate) fn is_prefix(&self) -> bool {
        self.is_prefix
    }

    /// True if `candidate` is a member this reference names.
    pub(crate) fn names(&self, candidate: &str) -> bool {
        match self.is_prefix {
            true => candidate.starts_with(&self.name),
            false => candidate == self.name,
        }
    }

    /// The part of a value this reference takes.
    pub(crate) fn part<'v>(&self, value: &'v str) -> Option<&'v str> {
        match self.part {
            MemberPart::Whole => Some(value),
            MemberPart::UrlPathSegment(index) => {
                let (scheme, rest) = value.split_once("://")?;
                if !matches!(scheme, "http" | "https") {
                    return None;
                }
                let (_, path) = rest.split_once('/')?;
                let path = path.split(['?', '#']).next()?;
                path.trim_end_matches('/')
                    .split('/')
                    .nth(index)
                    .filter(|segment| !segment.is_empty())
            }
        }
    }
}

impl TryFrom<String> for MemberRef {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let (location, name) = text
            .split_once(':')
            .ok_or_else(|| format!("member reference '{text}' has no location"))?;
        let location = match location {
            "b" => MemberLocation::Body,
            "l" => MemberLocation::Label,
            "q" => MemberLocation::Query,
            "h" => MemberLocation::Header,
            "p" => MemberLocation::Path,
            other => return Err(format!("unknown member location '{other}'")),
        };
        let (name, part) = match name.split_once("|url-path:") {
            Some((name, index)) => (
                name,
                MemberPart::UrlPathSegment(
                    index
                        .parse()
                        .map_err(|_| format!("'{text}' has no segment number"))?,
                ),
            ),
            None => (name, MemberPart::Whole),
        };
        let (name, is_list) = match name.strip_suffix("[]") {
            Some(name) => (name, true),
            None => (name, false),
        };
        let (name, is_prefix) = match name.strip_suffix('*') {
            Some(name) => (name, true),
            None => (name, false),
        };
        Ok(Self {
            location,
            name: name.to_string(),
            is_list,
            is_prefix,
            part,
        })
    }
}

/// One alternative of a rule's condition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Condition {
    member: MemberRef,
    /// The member must have this value, compared without case.
    #[serde(default)]
    is: Option<String>,
    /// The member must be present with another value than this.
    #[serde(default)]
    not: Option<String>,
}

impl Condition {
    /// The member the condition looks at.
    pub(crate) fn member(&self) -> &MemberRef {
        &self.member
    }

    /// True if the member's values satisfy the condition. `present` says
    /// whether the request carries the member at all.
    pub(crate) fn holds(&self, present: bool, values: &[String]) -> bool {
        let any = |test: &dyn Fn(&str) -> bool| values.iter().any(|value| test(value.trim()));
        match (&self.is, &self.not) {
            (Some(expected), _) => any(&|value| value.eq_ignore_ascii_case(expected)),
            (None, Some(excluded)) => any(&|value| value != excluded),
            (None, None) => present,
        }
    }
}

/// What a request detail changes about an operation's authorization. Each
/// rule comes from `data/overrides.json`, where its AWS source is quoted.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Rule {
    /// The rule applies when any of these holds.
    when: Vec<Condition>,
    /// The operation is authorized by this action instead of its usual one.
    #[serde(default)]
    action: Option<String>,
    /// These actions are needed as well.
    #[serde(default)]
    add: Vec<String>,
    /// AWS does not document what the request needs, so it is refused.
    #[serde(default)]
    refuse: Option<String>,
}

impl Rule {
    /// The conditions, any of which makes the rule apply.
    pub(crate) fn when(&self) -> &[Condition] {
        &self.when
    }

    /// The action that replaces the operation's usual one.
    pub(crate) fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    /// The actions needed in addition.
    pub(crate) fn add(&self) -> &[String] {
        &self.add
    }

    /// Why the request is refused.
    pub(crate) fn refuse(&self) -> Option<&str> {
        self.refuse.as_deref()
    }
}

/// One resource type an action applies to, and where a request names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ResourceBinding(String, BTreeMap<String, Vec<MemberRef>>, Vec<MemberRef>);

impl ResourceBinding {
    /// The resource type's name in the Service Reference, such as `key`.
    pub(crate) fn resource_type(&self) -> &str {
        &self.0
    }

    /// The members that may fill each variable of the type's ARN format,
    /// best match first.
    pub(crate) fn variables(&self) -> &BTreeMap<String, Vec<MemberRef>> {
        &self.1
    }

    /// The members that may carry the resource's whole ARN.
    pub(crate) fn arn_members(&self) -> &[MemberRef] {
        &self.2
    }
}

/// One segment of a REST route's path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    /// `{name}`: exactly one path segment.
    Label(String),
    /// `{name+}`: one or more path segments.
    Greedy(String),
}

/// How a REST operation is recognised: the method and URI pattern of its
/// `smithy.api#http` trait, and the query parameters and headers its input
/// requires. A pattern has literal segments, `{label}` segments, at most
/// one greedy `{label+}` and query string literals such as `?tagging`.
///
/// <https://smithy.io/2.0/spec/http-bindings.html#http-trait>
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "RouteData")]
pub(crate) struct Route {
    method: String,
    segments: Vec<Segment>,
    /// Query literals: `(name, Some(value))` or `(name, None)`.
    literals: Vec<(String, Option<String>)>,
    required_query: Vec<String>,
    required_headers: Vec<String>,
    /// The other query parameters the operation takes; `None` if it takes
    /// any (`smithy.api#httpQueryParams`).
    other_query: Option<Vec<String>>,
}

/// A route as the catalog stores it.
type RouteData = (
    String,
    String,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Option<Vec<String>>,
);

impl From<RouteData> for Route {
    fn from(data: RouteData) -> Self {
        let (method, path, literals, required_query, required_headers, other_query) = data;
        let segments = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(
                |segment| match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    Some(label) => match label.strip_suffix('+') {
                        Some(greedy) => Segment::Greedy(greedy.to_string()),
                        None => Segment::Label(label.to_string()),
                    },
                    None => Segment::Literal(segment.to_string()),
                },
            )
            .collect();
        let literals = literals
            .into_iter()
            .map(|literal| match literal.split_once('=') {
                Some((name, value)) => (name.to_string(), Some(value.to_string())),
                None => (literal, None),
            })
            .collect();
        Self {
            method,
            segments,
            literals,
            required_query,
            required_headers,
            other_query,
        }
    }
}

/// A request path matched against a [`Route`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RouteMatch {
    /// The raw (still percent-encoded) value of each label.
    pub(crate) labels: HashMap<String, String>,
    /// How specific the match is: literal path segments, then query
    /// literals. The most specific route wins.
    pub(crate) specificity: (usize, usize),
}

impl Route {
    /// Match a request against the route.
    ///
    /// `x-id=<Operation>` is a hint SDKs add; a request without it still
    /// matches, and one with another operation's does not.
    pub(crate) fn matches(
        &self,
        method: &str,
        path: &[&str],
        query: &Parameters,
        has_header: impl Fn(&str) -> bool,
    ) -> Option<RouteMatch> {
        if !self.method.eq_ignore_ascii_case(method) {
            return None;
        }
        let mut matched = RouteMatch::default();
        let (mut literal_segments, mut query_literals) = (0_usize, 0_usize);
        let mut rest = path;
        let mut segments = self.segments.as_slice();
        while let [segment, later @ ..] = segments {
            segments = later;
            match segment {
                Segment::Literal(literal) => {
                    let (first, after) = rest.split_first()?;
                    if first != literal {
                        return None;
                    }
                    literal_segments = literal_segments.saturating_add(1);
                    rest = after;
                }
                Segment::Label(name) => {
                    let (value, after) = rest.split_first()?;
                    if value.is_empty() {
                        return None;
                    }
                    matched.labels.insert(name.clone(), value.to_string());
                    rest = after;
                }
                Segment::Greedy(name) => {
                    // Everything but the segments the rest of the route
                    // still needs.
                    let take = rest.len().checked_sub(later.len())?;
                    let (taken, after) = rest.split_at_checked(take)?;
                    let value = taken.join("/");
                    if value.is_empty() {
                        return None;
                    }
                    matched.labels.insert(name.clone(), value);
                    rest = after;
                }
            }
        }
        // A trailing slash does not change which operation is meant.
        if !matches!(rest, [] | [""]) {
            return None;
        }
        for (name, value) in &self.literals {
            match (query.get(name), value) {
                (Some(actual), Some(expected)) if actual == expected => {}
                (Some(_), None) => {}
                (None, Some(_)) if name == "x-id" => continue,
                _ => return None,
            }
            query_literals = query_literals.saturating_add(1);
        }
        let required = self.required_query.iter().all(|name| query.contains(name))
            && self.required_headers.iter().all(|name| has_header(name));
        if !required {
            return None;
        }
        matched.specificity = (
            literal_segments,
            query_literals
                .saturating_add(self.required_query.len())
                .saturating_add(self.required_headers.len()),
        );
        Some(matched)
    }

    /// A query parameter of the request that is not part of the operation.
    /// Such a request may be another operation on the same path, so it is
    /// not resolved as this one.
    pub(crate) fn unknown_query<'q>(&self, query: &'q Parameters) -> Option<&'q str> {
        let other = self.other_query.as_ref()?;
        query.names().find(|name| {
            *name != "x-id"
                && !CredentialScope::is_presign_parameter(name)
                && !self.literals.iter().any(|(literal, _)| literal == name)
                && !self.required_query.iter().any(|known| known == name)
                && !other.iter().any(|known| known == name)
        })
    }
}

/// One operation of a service.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CatalogOperation {
    name: String,
    #[serde(default)]
    route: Option<Route>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    resources: Vec<ResourceBinding>,
    #[serde(default)]
    rules: Vec<Rule>,
    #[serde(default)]
    keys: BTreeMap<String, MemberRef>,
}

impl CatalogOperation {
    /// The operation's shape name in the Smithy model.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The route of a REST operation.
    pub(crate) fn route(&self) -> Option<&Route> {
        self.route.as_ref()
    }

    /// The IAM action that authorizes the operation, as `prefix:Name`, or
    /// `None` when AWS's data does not single one out.
    pub(crate) fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    /// The resource types the action applies to. Empty when the action has
    /// none, which is when IAM policies must use `"Resource": "*"`.
    pub(crate) fn resources(&self) -> &[ResourceBinding] {
        &self.resources
    }

    /// What request details change about the authorization, in order.
    pub(crate) fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The condition keys the request supplies, and the member each comes
    /// from.
    pub(crate) fn keys(&self) -> &BTreeMap<String, MemberRef> {
        &self.keys
    }
}

/// One service's Smithy model.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CatalogService {
    id: String,
    signing_name: String,
    shape: String,
    protocols: Vec<Protocol>,
    operations: Vec<CatalogOperation>,
}

impl CatalogService {
    /// The model's directory name in `api-models-aws`, such as `kms`.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// The SigV4 signing name (`aws.auth#sigv4`).
    pub(crate) fn signing_name(&self) -> &str {
        &self.signing_name
    }

    /// The service shape's name, the first part of `X-Amz-Target`.
    pub(crate) fn shape(&self) -> &str {
        &self.shape
    }

    /// The protocols the service declares.
    pub(crate) fn protocols(&self) -> &[Protocol] {
        &self.protocols
    }

    /// Every operation.
    pub fn operations(&self) -> &[CatalogOperation] {
        &self.operations
    }

    /// The operation with this shape name.
    pub(crate) fn operation(&self, name: &str) -> Option<&CatalogOperation> {
        self.operations.iter().find(|op| op.name == name)
    }
}

/// Every service in the catalog.
#[derive(Debug, Deserialize)]
pub struct Catalog {
    /// ARN formats by IAM prefix, then by resource type.
    resources: HashMap<String, HashMap<String, Vec<String>>>,
    services: Vec<CatalogService>,
}

impl Catalog {
    /// The catalog built into this crate. Parsed on first use.
    pub fn builtin() -> Result<&'static Catalog, ResolveError> {
        static CATALOG: OnceLock<Result<Catalog, serde_json::Error>> = OnceLock::new();
        CATALOG
            .get_or_init(|| Self::from_json(include_str!("../data/catalog.json")))
            .as_ref()
            .map_err(|error| ResolveError::Catalog(error.to_string()))
    }

    /// Parse a catalog, as the generator writes it.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Every service.
    pub fn services(&self) -> &[CatalogService] {
        &self.services
    }

    /// The services that sign with `signing_name`. Several can share one:
    /// DynamoDB and DynamoDB Streams both sign as `dynamodb`.
    pub(crate) fn signed_as(&self, signing_name: &str) -> Vec<&CatalogService> {
        self.services
            .iter()
            .filter(|service| service.signing_name == signing_name)
            .collect()
    }

    /// The ARN formats of a resource type of the action `prefix:Name`.
    pub(crate) fn arn_formats(&self, action: &str, resource_type: &str) -> &[String] {
        let prefix = action.split(':').next().unwrap_or(action);
        self.resources
            .get(prefix)
            .and_then(|types| types.get(resource_type))
            .map_or(&[], Vec::as_slice)
    }
}
