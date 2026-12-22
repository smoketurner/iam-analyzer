//! AWS's Smithy API models: how each operation is recognised on the wire
//! and what its input members are.
//!
//! <https://github.com/aws/api-models-aws>

use std::collections::BTreeMap;
use std::path::Path;

use indexmap::IndexMap;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;

use iam_analyzer_resolve::Protocol;

use crate::error::GenerateError;

/// The traits of a shape or member, by trait ID.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Traits {
    /// Read on its own so its resource types keep the model's order.
    #[serde(default, rename = "aws.iam#iamAction")]
    iam_action: Option<IamAction>,
    #[serde(flatten)]
    others: BTreeMap<String, Value>,
}

impl Traits {
    /// Whether the trait is applied.
    pub(crate) fn has(&self, id: &str) -> bool {
        self.others.contains_key(id)
    }

    /// A trait whose value is a string.
    pub(crate) fn string(&self, id: &str) -> Option<&str> {
        self.others.get(id).and_then(Value::as_str)
    }

    /// A string property of a trait whose value is an object.
    pub(crate) fn property(&self, id: &str, property: &str) -> Option<&str> {
        self.others.get(id)?.get(property)?.as_str()
    }

    /// The `aws.iam#iamAction` trait, when the model has one.
    pub(crate) fn iam_action(&self) -> Option<&IamAction> {
        self.iam_action.as_ref()
    }
}

/// The `aws.iam#iamAction` trait of an operation.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct IamAction {
    /// The action's name, when it differs from the operation's.
    pub name: Option<String>,
    /// The resource types, under `required` and `optional`, in the model's
    /// order.
    #[serde(default)]
    resources: IndexMap<String, IndexMap<String, IgnoredAny>>,
}

impl IamAction {
    /// The resource types the model declares for the action, or `None`
    /// when it declares none and the Service Reference's apply.
    pub(crate) fn resource_types(&self) -> Option<Vec<String>> {
        if self.resources.is_empty() {
            return None;
        }
        Some(
            ["required", "optional"]
                .iter()
                .filter_map(|kind| self.resources.get(*kind))
                .flat_map(|types| types.keys().cloned())
                .collect(),
        )
    }
}

/// A reference from one shape to another.
#[derive(Debug, Deserialize)]
pub(crate) struct MemberShape {
    target: String,
    #[serde(default)]
    traits: Traits,
}

/// A shape of a model. Only the parts the generator reads are kept.
#[derive(Debug, Deserialize)]
pub(crate) struct Shape {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    pub traits: Traits,
    #[serde(default)]
    members: BTreeMap<String, MemberShape>,
    member: Option<MemberShape>,
    input: Option<MemberShape>,
}

#[derive(Debug, Deserialize)]
struct ModelFile {
    shapes: BTreeMap<String, Shape>,
}

/// Where a member is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Location {
    Body,
    Label,
    Query,
    Header,
}

impl Location {
    /// The one-letter prefix of a member reference.
    fn prefix(self) -> char {
        match self {
            Self::Body => 'b',
            Self::Label => 'l',
            Self::Query => 'q',
            Self::Header => 'h',
        }
    }
}

/// A top-level input member that can carry a resource name or ARN: a
/// string, or a list of strings.
#[derive(Debug)]
pub(crate) struct Member {
    /// `b:KeyId` is the body member `KeyId`; `b:InstanceId[]` is a list.
    pub reference: String,
    is_arn: bool,
    normalized: String,
}

impl Member {
    fn new(name: &str, location: Location, wire_name: &str, is_arn: bool, is_list: bool) -> Self {
        let mut normalized = Self::normalize(name);
        if is_list && normalized.ends_with('s') {
            normalized.pop();
        }
        let list = if is_list { "[]" } else { "" };
        Self {
            reference: format!("{}:{wire_name}{list}", location.prefix()),
            is_arn,
            normalized,
        }
    }

    /// A name in lower case without punctuation, for comparing.
    pub(crate) fn normalize(name: &str) -> String {
        name.chars()
            .flat_map(char::to_lowercase)
            .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .collect()
    }

    /// The reference without its list marker or value part: what the
    /// operation declares.
    pub(crate) fn declared(&self) -> &str {
        self.reference.trim_end_matches(['[', ']'])
    }

    /// How well this member's name fits an ARN variable (0: not at all).
    ///
    /// `only_variable` says the resource type has no other variable to
    /// fill, and `only_resource` that the action has no other resource
    /// type; the weaker rules apply only then.
    pub(crate) fn score(
        &self,
        variable: &str,
        resource: &str,
        only_variable: bool,
        only_resource: bool,
    ) -> u8 {
        let (v, r, n) = (
            Self::normalize(variable),
            Self::normalize(resource),
            self.normalized.as_str(),
        );
        let suffixed = |base: &str, suffixes: &[&str], name: &str| {
            suffixes
                .iter()
                .any(|suffix| name == format!("{base}{suffix}"))
        };
        if n == v {
            100
        } else if v == "objectname" && n == "key" {
            // S3 calls an object's name its key.
            80
        } else if suffixed(&v, &["name", "id"], n) || suffixed(n, &["name", "id"], &v) {
            90
        } else if v.len() >= 4 && n.len() >= 4 && (n.ends_with(&v) || v.starts_with(n)) {
            70
        } else if only_variable && suffixed(&r, &["name", "id", "identifier"], n) {
            60
        } else if only_variable && only_resource && ["name", "id", "identifier"].contains(&n) {
            40
        } else {
            0
        }
    }

    /// How likely this member is to carry the ARN of a resource type.
    pub(crate) fn arn_score(&self, resource: &str) -> u8 {
        let (r, n) = (Self::normalize(resource), self.normalized.as_str());
        let named = ["arn", "name", "id", "identifier", ""]
            .iter()
            .any(|suffix| n == format!("{r}{suffix}"));
        if named {
            100
        } else if self.is_arn || n.ends_with("arn") || ["resource", "resourceid"].contains(&n) {
            50
        } else {
            0
        }
    }
}

/// How a REST operation is recognised: its method, path, the literal query
/// parameters of its URI, the query parameters and headers it requires,
/// and its other query parameters (`None` when it takes any,
/// `smithy.api#httpQueryParams`).
pub(crate) type Route = (
    String,
    String,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Option<Vec<String>>,
);

/// One Smithy service model.
#[derive(Debug)]
pub(crate) struct Service {
    /// The model's directory name, such as `dynamodb-streams`.
    pub id: String,
    /// The service shape's name, which awsJson targets start with.
    pub shape_name: String,
    /// The protocols the service answers.
    pub protocols: Vec<Protocol>,
    /// The SigV4 signing name.
    pub signing_name: Option<String>,
    /// The service part of its ARNs.
    pub arn_namespace: Option<String>,
    shapes: BTreeMap<String, Shape>,
}

impl Service {
    const PROTOCOLS: [(&str, Protocol); 7] = [
        ("aws.protocols#restJson1", Protocol::RestJson1),
        ("aws.protocols#restXml", Protocol::RestXml),
        ("aws.protocols#awsJson1_0", Protocol::AwsJson1_0),
        ("aws.protocols#awsJson1_1", Protocol::AwsJson1_1),
        ("aws.protocols#awsQuery", Protocol::AwsQuery),
        ("aws.protocols#ec2Query", Protocol::Ec2Query),
        ("smithy.protocols#rpcv2Cbor", Protocol::RpcV2Cbor),
    ];

    /// Load the newest version of the model in `models/<id>`.
    pub(crate) fn load(directory: &Path) -> Result<Self, GenerateError> {
        let id = directory
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        let invalid = |reason: &str| GenerateError::Model(id.clone(), reason.to_string());
        let versions = directory.join("service");
        let version = Self::sorted_entries(&versions)?
            .pop()
            .ok_or_else(|| invalid("no version"))?;
        let path = Self::sorted_entries(&version)?
            .into_iter()
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .ok_or_else(|| invalid("no model file"))?;
        let bytes = std::fs::read(&path).map_err(GenerateError::io(&path))?;
        let file: ModelFile = serde_json::from_slice(&bytes).map_err(GenerateError::json(&path))?;
        let (shape_id, shape) = file
            .shapes
            .iter()
            .find(|(_, shape)| shape.kind == "service")
            .ok_or_else(|| invalid("no service shape"))?;
        let mut protocols: Vec<Protocol> = Self::PROTOCOLS
            .iter()
            .filter(|(id, _)| shape.traits.has(id))
            .map(|(_, protocol)| *protocol)
            .collect();
        // A service that moved from awsQuery to awsJson still answers query
        // requests (aws.protocols#awsQueryCompatible), as Amazon SQS does.
        if shape.traits.has("aws.protocols#awsQueryCompatible")
            && !protocols.contains(&Protocol::AwsQuery)
        {
            protocols.push(Protocol::AwsQuery);
        }
        Ok(Self {
            shape_name: shape_id.split('#').nth(1).unwrap_or(shape_id).to_string(),
            signing_name: shape
                .traits
                .property("aws.auth#sigv4", "name")
                .map(str::to_string),
            arn_namespace: shape
                .traits
                .property("aws.api#service", "arnNamespace")
                .map(str::to_string),
            protocols,
            shapes: file.shapes,
            id,
        })
    }

    /// The entries of a directory, sorted by path.
    pub(crate) fn sorted_entries(
        directory: &Path,
    ) -> Result<Vec<std::path::PathBuf>, GenerateError> {
        let mut entries = std::fs::read_dir(directory)
            .map_err(GenerateError::io(directory))?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(GenerateError::io(directory))?;
        entries.sort();
        Ok(entries)
    }

    fn is_rest(&self) -> bool {
        self.protocols.iter().any(|protocol| protocol.is_rest())
    }

    fn is_query(&self) -> bool {
        self.protocols.iter().any(|protocol| protocol.is_query())
    }

    fn is_json(&self) -> bool {
        self.protocols
            .iter()
            .any(|protocol| matches!(protocol, Protocol::AwsJson1_0 | Protocol::AwsJson1_1))
    }

    /// The service's operations, by name, in the order of their shape IDs.
    pub(crate) fn operations(&self) -> impl Iterator<Item = (&str, &Shape)> {
        self.shapes
            .iter()
            .filter(|(_, shape)| shape.kind == "operation")
            .map(|(id, shape)| (id.split('#').nth(1).unwrap_or(id), shape))
    }

    fn input(&self, operation: &Shape) -> Option<&Shape> {
        self.shapes.get(&operation.input.as_ref()?.target)
    }

    /// Whether a member's target is a string (or a list of strings), and
    /// whether it is marked as an ARN: `(is_list, is_arn)`.
    fn string_like(&self, member: &MemberShape) -> Option<(bool, bool)> {
        const STRING: &str = "smithy.api#String";
        let target = self.shapes.get(&member.target);
        let is_list = target.is_some_and(|shape| shape.kind == "list");
        let (element_id, element) = if is_list {
            let id = target?.member.as_ref()?.target.as_str();
            (id, self.shapes.get(id))
        } else {
            (member.target.as_str(), target)
        };
        let is_string = match element {
            Some(shape) if is_list || element_id != STRING => {
                matches!(shape.kind.as_str(), "string" | "enum")
            }
            _ => element_id == STRING,
        };
        let is_arn = element.is_some_and(|shape| shape.traits.has("aws.api#arnReference"))
            && (is_list || element_id != STRING);
        is_string.then_some((is_list, is_arn))
    }

    /// The input's top-level string members, and lists of strings, and
    /// where each is sent.
    pub(crate) fn members(&self, operation: &Shape) -> Vec<Member> {
        let Some(input) = self.input(operation) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for (name, member) in &input.members {
            let Some((is_list, is_arn)) = self.string_like(member) else {
                continue;
            };
            let traits = &member.traits;
            if traits.has("smithy.api#httpLabel") {
                found.push(Member::new(name, Location::Label, name, is_arn, false));
            } else if let Some(query) = traits.string("smithy.api#httpQuery") {
                found.push(Member::new(name, Location::Query, query, is_arn, is_list));
            } else if let Some(header) = traits.string("smithy.api#httpHeader") {
                let header = header.to_lowercase();
                found.push(Member::new(name, Location::Header, &header, is_arn, false));
            } else if traits.has("smithy.api#httpPayload") {
                continue;
            } else if self.is_query() && !self.is_json() {
                let wire = self.query_name(name, member, is_list);
                found.push(Member::new(name, Location::Body, &wire, is_arn, is_list));
            } else {
                let wire = traits
                    .string("smithy.api#jsonName")
                    .filter(|_| self.is_rest())
                    .unwrap_or(name);
                found.push(Member::new(name, Location::Body, wire, is_arn, is_list));
            }
        }
        found
    }

    /// The form field a member is sent as in the query protocols. A list
    /// `Name` is sent as `Name.1`, `Name.2` (ec2Query, or a flattened
    /// awsQuery list) or `Name.member.1` (awsQuery).
    fn query_name(&self, name: &str, member: &MemberShape, is_list: bool) -> String {
        let traits = &member.traits;
        let name = traits.string("smithy.api#xmlName").unwrap_or(name);
        if self.protocols.contains(&Protocol::Ec2Query) {
            if let Some(explicit) = traits.string("aws.protocols#ec2QueryName") {
                return explicit.to_string();
            }
            let mut chars = name.chars();
            return chars
                .next()
                .map_or_default(|first| first.to_uppercase().chain(chars).collect());
        }
        if is_list && !traits.has("smithy.api#xmlFlattened") {
            let element = self
                .shapes
                .get(&member.target)
                .and_then(|list| list.member.as_ref())
                .and_then(|element| element.traits.string("smithy.api#xmlName"))
                .unwrap_or("member");
            return format!("{name}.{element}");
        }
        name.to_string()
    }

    /// How a REST operation is recognised, or `None` for other protocols.
    pub(crate) fn route(&self, operation: &Shape) -> Option<Route> {
        if !self.is_rest() {
            return None;
        }
        let method = operation.traits.property("smithy.api#http", "method")?;
        let uri = operation.traits.property("smithy.api#http", "uri")?;
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        let mut literals: Vec<String> = query
            .split('&')
            .filter(|literal| !literal.is_empty())
            .map(str::to_string)
            .collect();
        let (mut required_query, mut required_headers, mut other_query) =
            (Vec::new(), Vec::new(), Vec::new());
        let mut any_query = false;
        for member in self
            .input(operation)
            .into_iter()
            .flat_map(|input| input.members.values())
        {
            let traits = &member.traits;
            let required = traits.has("smithy.api#required");
            if traits.has("smithy.api#httpQueryParams") {
                any_query = true;
            } else if let Some(query) = traits.string("smithy.api#httpQuery") {
                let names = if required {
                    &mut required_query
                } else {
                    &mut other_query
                };
                names.push(query.to_string());
            } else if let Some(header) = traits.string("smithy.api#httpHeader").filter(|_| required)
            {
                required_headers.push(header.to_lowercase());
            }
        }
        literals.sort();
        required_query.sort();
        required_headers.sort();
        other_query.sort();
        Some((
            method.to_string(),
            path.to_string(),
            literals,
            required_query,
            required_headers,
            (!any_query).then_some(other_query),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_is_referenced_by_where_it_is_sent() {
        assert_eq!(
            Member::new("KeyId", Location::Body, "KeyId", false, false).reference,
            "b:KeyId"
        );
        let list = Member::new("InstanceIds", Location::Body, "InstanceId", false, true);
        assert_eq!(list.reference, "b:InstanceId[]");
        assert_eq!(list.declared(), "b:InstanceId");
    }

    #[test]
    fn the_same_name_fits_an_arn_variable_best() {
        let table = Member::new("TableName", Location::Body, "TableName", false, false);
        assert_eq!(table.score("TableName", "table", true, true), 100);
        assert_eq!(table.score("Table", "table", true, true), 90);
        assert_eq!(table.score("StreamLabel", "stream", true, true), 0);
    }

    #[test]
    fn weaker_name_matches_need_a_lone_variable() {
        let name = Member::new("Name", Location::Body, "Name", false, false);
        assert_eq!(
            name.score("ParameterNameWithoutLeadingSlash", "parameter", true, true),
            40
        );
        assert_eq!(
            name.score("ParameterNameWithoutLeadingSlash", "parameter", true, false),
            0
        );
        assert_eq!(
            name.score("ParameterNameWithoutLeadingSlash", "parameter", false, true),
            0
        );
    }

    #[test]
    fn s3_object_names_are_keys() {
        let key = Member::new("Key", Location::Label, "Key", false, false);
        assert_eq!(key.score("ObjectName", "object", false, false), 80);
    }

    #[test]
    fn a_list_member_is_compared_in_the_singular() {
        let ids = Member::new("InstanceIds", Location::Body, "InstanceId", false, true);
        assert_eq!(ids.score("InstanceId", "instance", true, true), 100);
    }

    #[test]
    fn arn_members_are_recognised() {
        let named = Member::new("TopicArn", Location::Body, "TopicArn", false, false);
        assert_eq!(named.arn_score("topic"), 100);
        let marked = Member::new("Target", Location::Body, "Target", true, false);
        assert_eq!(marked.arn_score("topic"), 50);
        let other = Member::new("Subject", Location::Body, "Subject", false, false);
        assert_eq!(other.arn_score("topic"), 0);
    }
}
