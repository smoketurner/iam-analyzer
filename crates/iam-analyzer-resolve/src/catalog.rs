//! The generated catalog of AWS operations behind derived mappings.
//!
//! `data/catalog.json` is written by `data/generate.py` from two AWS
//! sources: the Smithy API models (<https://github.com/aws/api-models-aws>)
//! and the Service Reference
//! (<https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html>).
//! It says, for every operation of every service, how the operation is
//! recognised on the wire, which IAM action authorizes it and which request
//! members name its resources.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::service::Protocol;

/// Where an input member is sent in a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemberLocation {
    /// The body: a top-level JSON member, or a form field in the query
    /// protocols.
    Body,
    /// A `{label}` of the URI path.
    Label,
    /// A query string parameter.
    Query,
    /// An HTTP header.
    Header,
}

/// A reference to one input member, such as `b:KeyId` in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct MemberRef {
    location: MemberLocation,
    name: String,
    is_list: bool,
}

impl MemberRef {
    /// Where the member is sent.
    pub fn location(&self) -> MemberLocation {
        self.location
    }

    /// The member's name on the wire.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// True if the member is a list of strings.
    pub fn is_list(&self) -> bool {
        self.is_list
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
            other => return Err(format!("unknown member location '{other}'")),
        };
        let (name, is_list) = match name.strip_suffix("[]") {
            Some(name) => (name, true),
            None => (name, false),
        };
        Ok(Self {
            location,
            name: name.to_string(),
            is_list,
        })
    }
}

/// One resource type an action applies to, and where a request names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ResourceBinding(String, BTreeMap<String, Vec<MemberRef>>, Vec<MemberRef>);

impl ResourceBinding {
    /// The resource type's name in the Service Reference, such as `key`.
    pub fn resource_type(&self) -> &str {
        &self.0
    }

    /// The members that may fill each variable of the type's ARN format,
    /// best match first. Matched to the variables by name: this is the
    /// catalog's guess, not AWS data.
    pub fn variables(&self) -> &BTreeMap<String, Vec<MemberRef>> {
        &self.1
    }

    /// The members that may carry the resource's whole ARN.
    pub fn arn_members(&self) -> &[MemberRef] {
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
/// `smithy.api#http` trait. A pattern has literal segments, `{label}`
/// segments, at most one greedy `{label+}` and query string literals such
/// as `?tagging`.
///
/// <https://smithy.io/2.0/spec/http-bindings.html#http-trait>
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "(String, String, Vec<String>)")]
pub struct Route {
    method: String,
    segments: Vec<Segment>,
    /// Query literals: `(name, Some(value))` or `(name, None)`.
    query: Vec<(String, Option<String>)>,
}

impl From<(String, String, Vec<String>)> for Route {
    fn from((method, path, query): (String, String, Vec<String>)) -> Self {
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
        let query = query
            .into_iter()
            .map(|literal| match literal.split_once('=') {
                Some((name, value)) => (name.to_string(), Some(value.to_string())),
                None => (literal, None),
            })
            .collect();
        Self {
            method,
            segments,
            query,
        }
    }
}

/// A request path matched against a [`Route`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteMatch {
    /// The raw (still percent-encoded) value of each label.
    pub labels: HashMap<String, String>,
    /// How specific the match is: literal path segments, then query
    /// literals. The most specific route wins.
    pub specificity: (usize, usize),
}

impl Route {
    /// Match a request's method, raw path segments and query against the
    /// route. `has_query` answers whether a query literal is present.
    pub fn matches(
        &self,
        method: &str,
        path: &[&str],
        has_query: impl Fn(&str, Option<&str>) -> Option<bool>,
    ) -> Option<RouteMatch> {
        if !self.method.eq_ignore_ascii_case(method) {
            return None;
        }
        let mut matched = RouteMatch::default();
        let mut rest = path;
        for (index, segment) in self.segments.iter().enumerate() {
            let after = self.segments.len() - index - 1;
            match segment {
                Segment::Literal(literal) => {
                    if rest.first() != Some(&literal.as_str()) {
                        return None;
                    }
                    matched.specificity.0 += 1;
                    rest = &rest[1..];
                }
                Segment::Label(name) => {
                    let value = rest.first().filter(|value| !value.is_empty())?;
                    matched.labels.insert(name.clone(), value.to_string());
                    rest = &rest[1..];
                }
                Segment::Greedy(name) => {
                    // Everything but the segments the rest of the route
                    // still needs.
                    let take = rest.len().checked_sub(after).filter(|take| *take > 0)?;
                    matched.labels.insert(name.clone(), rest[..take].join("/"));
                    rest = &rest[take..];
                }
            }
        }
        // A trailing slash does not change which operation is meant.
        if !matches!(rest, [] | [""]) {
            return None;
        }
        for (name, value) in &self.query {
            match has_query(name, value.as_deref()) {
                Some(true) => matched.specificity.1 += 1,
                Some(false) => return None,
                // An optional literal that the request does not carry.
                None => {}
            }
        }
        Some(matched)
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
}

impl CatalogOperation {
    /// The operation's shape name in the Smithy model.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The route of a REST operation.
    pub fn route(&self) -> Option<&Route> {
        self.route.as_ref()
    }

    /// The IAM action that authorizes the operation, as `prefix:Name`, or
    /// `None` when AWS's data does not single one out.
    pub fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    /// The resource types the action applies to. Empty when the action has
    /// none, which is when IAM policies must use `"Resource": "*"`.
    pub fn resources(&self) -> &[ResourceBinding] {
        &self.resources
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
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The SigV4 signing name (`aws.auth#sigv4`).
    pub fn signing_name(&self) -> &str {
        &self.signing_name
    }

    /// The service shape's name, the first part of `X-Amz-Target`.
    pub fn shape(&self) -> &str {
        &self.shape
    }

    /// The protocols the service declares.
    pub fn protocols(&self) -> &[Protocol] {
        &self.protocols
    }

    /// Every operation.
    pub fn operations(&self) -> &[CatalogOperation] {
        &self.operations
    }

    /// The operation with this shape name.
    pub fn operation(&self, name: &str) -> Option<&CatalogOperation> {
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
    pub fn builtin() -> &'static Catalog {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        CATALOG.get_or_init(|| {
            serde_json::from_str(include_str!("../data/catalog.json"))
                .expect("data/catalog.json is generated and valid")
        })
    }

    /// Every service.
    pub fn services(&self) -> &[CatalogService] {
        &self.services
    }

    /// The services that sign with `signing_name`. Several can share one:
    /// DynamoDB and DynamoDB Streams both sign as `dynamodb`.
    pub fn signed_as(&self, signing_name: &str) -> Vec<&CatalogService> {
        self.services
            .iter()
            .filter(|service| service.signing_name == signing_name)
            .collect()
    }

    /// The service whose model directory is `id`.
    pub fn service(&self, id: &str) -> Option<&CatalogService> {
        self.services.iter().find(|service| service.id == id)
    }

    /// The ARN formats of a resource type of the action `prefix:Name`.
    pub fn arn_formats(&self, action: &str, resource_type: &str) -> &[String] {
        let prefix = action.split(':').next().unwrap_or(action);
        self.resources
            .get(prefix)
            .and_then(|types| types.get(resource_type))
            .map_or(&[], Vec::as_slice)
    }
}
