//! Derived mappings: resolving a request of any service from AWS's
//! published data instead of a hand-written, cited mapping.
//!
//! The [`Catalog`] says which IAM action authorizes an operation and which
//! resource types the action applies to. Both come from the Service
//! Reference (its `Operations`, `Actions` and `Resources` fields):
//! <https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html>
//!
//! ASSUMPTION: AWS publishes nothing that says which request member fills a
//! variable of an ARN format. The catalog pairs them by name (`${KeyId}`
//! with the `KeyId` member), which is this crate's guess. A derived mapping
//! also sets no service-specific condition keys. Results are therefore
//! labeled [`Mapping::Derived`](crate::Mapping), and a hand-written mapping
//! always takes precedence.

use std::collections::HashMap;

use iam_analyzer::ArnPattern;

use crate::catalog::{
    Catalog, CatalogOperation, CatalogService, MemberLocation, MemberRef, ResourceBinding,
};
use crate::error::ResolveError;
use crate::request::{HttpRequest, Parameters};
use crate::resolved::{Caller, Operation, Permission, Resolution, Resource};
use crate::service::{AmzTarget, Protocol};

/// An operation resolved through the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerivedOperation {
    service: &'static str,
    signing_name: &'static str,
    name: &'static str,
    protocol: Protocol,
}

impl DerivedOperation {
    /// The service's model name in `api-models-aws`, such as `kms`.
    pub fn service(self) -> &'static str {
        self.service
    }

    /// The service's SigV4 signing name.
    pub fn signing_name(self) -> &'static str {
        self.signing_name
    }

    /// The operation's name, such as `Encrypt`.
    pub fn name(self) -> &'static str {
        self.name
    }

    /// The protocol the request was sent in.
    pub fn protocol(self) -> Protocol {
        self.protocol
    }
}

/// One piece of an ARN format.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ArnPart {
    Literal(String),
    Variable(String),
}

/// An ARN format from the Service Reference, such as
/// `arn:${Partition}:kms:${Region}:${Account}:key/${KeyId}`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArnFormat {
    parts: Vec<ArnPart>,
}

impl ArnFormat {
    fn parse(format: &str) -> Self {
        let mut parts = Vec::new();
        let mut rest = format;
        while let Some(start) = rest.find("${") {
            let Some(length) = rest[start..].find('}') else {
                break;
            };
            if start > 0 {
                parts.push(ArnPart::Literal(rest[..start].to_string()));
            }
            parts.push(ArnPart::Variable(
                rest[start + 2..start + length].to_string(),
            ));
            rest = &rest[start + length + 1..];
        }
        if !rest.is_empty() {
            parts.push(ArnPart::Literal(rest.to_string()));
        }
        Self { parts }
    }

    /// True if `arn` has this format, with anything in place of a variable.
    fn matches(&self, arn: &str) -> bool {
        let pattern: String = self
            .parts
            .iter()
            .map(|part| match part {
                ArnPart::Literal(text) => text.as_str(),
                ArnPart::Variable(_) => "*",
            })
            .collect();
        ArnPattern::parse(&pattern).is_ok_and(|pattern| pattern.matches_str(arn))
    }

    /// The value a caller gives for a variable, without the part of the
    /// format it repeats.
    ///
    /// ASSUMPTION: callers pass `alias/my-key` for
    /// `...:alias/${Alias}` and `/my/parameter` for
    /// `...:parameter/${ParameterNameWithoutLeadingSlash}`; the repeated
    /// prefix or the leading slash is dropped so the ARN is not doubled.
    fn trimmed<'v>(literal_before: Option<&str>, value: &'v str) -> &'v str {
        let Some((_, prefix)) = literal_before.and_then(|literal| literal.rsplit_once(':')) else {
            return value;
        };
        if prefix.is_empty() {
            return value;
        }
        if let Some(rest) = value.strip_prefix(prefix) {
            return rest;
        }
        match prefix.ends_with('/') {
            true => value.strip_prefix('/').unwrap_or(value),
            false => value,
        }
    }

    /// The ARNs this format gives for a request: one, or one per value when
    /// a variable is filled from a list. `None` if a variable has no value.
    fn fill(
        &self,
        caller: &Caller,
        region: &str,
        values: impl Fn(&str) -> Filling,
    ) -> Option<Vec<String>> {
        let mut arns = vec![String::new()];
        let mut from_request = false;
        let mut needs_request = false;
        let mut literal_before = None;
        for part in &self.parts {
            let fillings = match part {
                ArnPart::Literal(text) => {
                    literal_before = Some(text.as_str());
                    vec![text.clone()]
                }
                ArnPart::Variable(name) => {
                    let before = literal_before.take();
                    match name.as_str() {
                        "Partition" => vec![caller.partition().as_str().to_string()],
                        "Account" => vec![caller.account_id().to_string()],
                        "Region" => vec![region.to_string()],
                        _ => {
                            needs_request = true;
                            match values(name) {
                                Filling::Values(found) if !found.is_empty() => {
                                    from_request = true;
                                    found
                                        .iter()
                                        .map(|value| Self::trimmed(before, value).to_string())
                                        .collect()
                                }
                                Filling::Values(_) => return None,
                                // No request member names this part of
                                // the resource, so any value may be there.
                                Filling::Unknown => vec!["*".to_string()],
                            }
                        }
                    }
                }
            };
            arns = match (arns.len(), fillings.len()) {
                (_, 1) => arns.into_iter().map(|arn| arn + &fillings[0]).collect(),
                (1, _) => fillings
                    .iter()
                    .map(|filling| format!("{}{filling}", arns[0]))
                    .collect(),
                _ => return None,
            };
        }
        (from_request || !needs_request).then_some(arns)
    }
}

/// What a request says about one variable of an ARN format.
enum Filling {
    /// The values of the members bound to the variable; empty if the
    /// request carries none of them.
    Values(Vec<String>),
    /// The catalog binds no member to the variable.
    Unknown,
}

/// A request recognised through the catalog.
#[derive(Debug)]
pub struct DerivedRequest<'r> {
    request: &'r HttpRequest,
    service: &'static CatalogService,
    operation: &'static CatalogOperation,
    protocol: Protocol,
    labels: HashMap<String, String>,
    query: Parameters,
    form: Option<Parameters>,
    json: Option<serde_json::Value>,
}

impl<'r> DerivedRequest<'r> {
    /// Recognise the operation of a request signed for `signing_name`.
    pub fn identify(
        catalog: &'static Catalog,
        request: &'r HttpRequest,
        signing_name: &str,
    ) -> Result<Self, ResolveError> {
        let services: Vec<&'static CatalogService> = catalog.signed_as(signing_name);
        if services.is_empty() {
            return Err(ResolveError::unsupported(format!(
                "service '{signing_name}'"
            )));
        }
        let query = request.query()?;
        let segments: Vec<&str> = request
            .path()
            .strip_prefix('/')
            .unwrap_or(request.path())
            .split('/')
            .collect();

        let (service, operation, protocol, labels, form) =
            if let Some(header) = request.header("x-amz-target") {
                Self::by_target(&services, header)?
            } else if let (true, [.., "service", shape, "operation", name]) =
                (Protocol::is_rpc_v2_cbor(request), segments.as_slice())
            {
                Self::by_rpc_path(&services, shape, name)?
            } else if let Some(found) = Self::by_action(&services, request, &query)? {
                found
            } else {
                Self::by_route(&services, request, &segments, &query)?
            };

        // A REST body may be the operation's payload rather than its
        // members, so one that is not JSON is simply not read.
        let json = match protocol {
            Protocol::AwsJson1_0 | Protocol::AwsJson1_1 if !request.body().is_empty() => Some(
                serde_json::from_slice(request.body())
                    .map_err(|_| ResolveError::malformed("request body is not JSON"))?,
            ),
            Protocol::RestJson1 => serde_json::from_slice(request.body()).ok(),
            _ => None,
        };

        Ok(Self {
            request,
            service,
            operation,
            protocol,
            labels,
            query,
            form,
            json,
        })
    }

    /// The operation named by `X-Amz-Target`.
    ///
    /// > X-Amz-Target ... The value of this header is the shape name of the
    /// > service's Shape ID joined to the shape name of the operation's
    /// > Shape ID, separated by a single period (.) character.
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-json-1_0-protocol.html>
    fn by_target(
        services: &[&'static CatalogService],
        header: &str,
    ) -> Result<Identified, ResolveError> {
        let target = AmzTarget::parse(header)
            .ok_or_else(|| ResolveError::malformed("invalid X-Amz-Target"))?;
        services
            .iter()
            .filter(|service| service.shape() == target.service_shape())
            .find_map(|service| {
                let protocol = service.protocols().iter().find(|p| p.is_json())?;
                let operation = service.operation(target.operation())?;
                Some((*service, operation, *protocol, HashMap::new(), None))
            })
            .ok_or_else(|| ResolveError::unsupported(format!("X-Amz-Target '{header}'")))
    }

    /// The operation named by an RPC v2 path.
    ///
    /// > Every request for the rpcv2Cbor protocol MUST contain a
    /// > Smithy-Protocol header with the value of rpc-v2-cbor.
    ///
    /// > The Smithy RPCv2 CBOR protocol will only use the last four segments
    /// > of the URL when routing requests.
    ///
    /// <https://smithy.io/2.0/additional-specs/protocols/smithy-rpc-v2-cbor.html>
    ///
    /// The body is CBOR, which this crate does not read, so only operations
    /// whose resource does not depend on the input resolve.
    fn by_rpc_path(
        services: &[&'static CatalogService],
        shape: &str,
        name: &str,
    ) -> Result<Identified, ResolveError> {
        services
            .iter()
            .filter(|service| {
                service.shape() == shape && service.protocols().contains(&Protocol::RpcV2Cbor)
            })
            .find_map(|service| {
                let operation = service.operation(name)?;
                Some((
                    *service,
                    operation,
                    Protocol::RpcV2Cbor,
                    HashMap::new(),
                    None,
                ))
            })
            .ok_or_else(|| {
                ResolveError::unsupported(format!("operation '{name}' of service '{shape}'"))
            })
    }

    /// The operation named by the `Action` parameter.
    ///
    /// > Action: The shape name of the operation's Shape ID.
    ///
    /// <https://smithy.io/2.0/aws/protocols/aws-query-protocol.html>
    fn by_action(
        services: &[&'static CatalogService],
        request: &HttpRequest,
        query: &Parameters,
    ) -> Result<Option<Identified>, ResolveError> {
        let speaking: Vec<_> = services
            .iter()
            .filter_map(|service| {
                let protocol = service.protocols().iter().find(|p| p.is_query())?;
                Some((*service, *protocol))
            })
            .collect();
        if speaking.is_empty() {
            return Ok(None);
        }
        let is_form = request
            .header("content-type")
            .is_some_and(|kind| kind.starts_with("application/x-www-form-urlencoded"));
        let form = match is_form {
            true => Parameters::from_form(request.body())?,
            false => Parameters::from_query("")?,
        };
        let Some(action) = form.get("Action").or_else(|| query.get("Action")) else {
            return Ok(None);
        };
        speaking
            .iter()
            .find_map(|(service, protocol)| {
                let operation = service.operation(action)?;
                let found: Identified = (
                    *service,
                    operation,
                    *protocol,
                    HashMap::new(),
                    Some(form.clone()),
                );
                Some(Some(found))
            })
            .ok_or_else(|| ResolveError::unsupported(format!("Action '{action}'")))
    }

    /// The operation whose `smithy.api#http` route the request matches.
    /// The most specific route wins; two operations that match equally
    /// well cannot be told apart, so the request is refused.
    fn by_route(
        services: &[&'static CatalogService],
        request: &HttpRequest,
        segments: &[&str],
        query: &Parameters,
    ) -> Result<Identified, ResolveError> {
        // `x-id` is a hint SDKs may add; without it the route still applies.
        let has_query = |name: &str, value: Option<&str>| match (query.get(name), value) {
            (Some(actual), Some(expected)) => Some(actual == expected),
            (Some(_), None) => Some(true),
            (None, Some(_)) if name == "x-id" => None,
            (None, _) => Some(false),
        };
        let mut best: Option<(Identified, (usize, usize))> = None;
        let mut tied = false;
        for service in services {
            let Some(protocol) = service.protocols().iter().find(|p| p.is_rest()) else {
                continue;
            };
            for operation in service.operations() {
                let Some(matched) = operation.route().and_then(|route| {
                    route.matches(request.method().as_str(), segments, has_query)
                }) else {
                    continue;
                };
                let current = best.as_ref().map(|(found, rank)| (found.1.name(), *rank));
                match current {
                    Some((_, rank)) if rank > matched.specificity => {}
                    Some((name, rank)) if rank == matched.specificity => {
                        tied |= name != operation.name();
                    }
                    _ => {
                        tied = false;
                        let labels = matched
                            .labels
                            .iter()
                            .map(|(name, raw)| Ok((name.clone(), Parameters::decode(raw)?)))
                            .collect::<Result<_, ResolveError>>()?;
                        best = Some((
                            (*service, operation, *protocol, labels, None),
                            matched.specificity,
                        ));
                    }
                }
            }
        }
        let target = format!("{} {}", request.method(), request.path());
        match best {
            Some((found, _)) if !tied => Ok(found),
            Some(_) => Err(ResolveError::unsupported(format!(
                "'{target}' matches more than one operation"
            ))),
            None => Err(ResolveError::unsupported(format!("'{target}'"))),
        }
    }

    /// The operation this request was recognised as.
    pub fn operation(&self) -> DerivedOperation {
        DerivedOperation {
            service: self.service.id(),
            signing_name: self.service.signing_name(),
            name: self.operation.name(),
            protocol: self.protocol,
        }
    }

    /// The values the request gives an input member.
    fn values(&self, member: &MemberRef) -> Vec<String> {
        let name = member.name();
        match member.location() {
            MemberLocation::Label => self.labels.get(name).cloned().into_iter().collect(),
            MemberLocation::Query => self
                .query
                .get(name)
                .map(str::to_string)
                .into_iter()
                .collect(),
            MemberLocation::Header => self
                .request
                .header(name)
                .map(str::to_string)
                .into_iter()
                .collect(),
            MemberLocation::Body => match (&self.json, &self.form) {
                (Some(json), _) => match json.get(name) {
                    Some(serde_json::Value::String(value)) => vec![value.clone()],
                    Some(serde_json::Value::Array(items)) if member.is_list() => items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                },
                (None, Some(form)) => [form, &self.query]
                    .into_iter()
                    .map(|parameters| Self::query_values(parameters, member))
                    .find(|values| !values.is_empty())
                    .unwrap_or_default(),
                (None, None) => Vec::new(),
            },
        }
    }

    /// A member of a query-protocol request: `Name`, or `Name.1`, `Name.2`
    /// for a list.
    fn query_values(parameters: &Parameters, member: &MemberRef) -> Vec<String> {
        if !member.is_list() {
            return parameters
                .get(member.name())
                .map(str::to_string)
                .into_iter()
                .collect();
        }
        parameters
            .names()
            .filter(|name| {
                name.strip_prefix(member.name())
                    .and_then(|rest| rest.strip_prefix('.'))
                    .is_some_and(|index| {
                        !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit())
                    })
            })
            .filter_map(|name| parameters.get(name).map(str::to_string))
            .collect()
    }

    /// The ARNs of one resource type that the request names, and whether
    /// the request names the type at all.
    fn resource_arns(
        &self,
        catalog: &Catalog,
        action: &str,
        binding: &ResourceBinding,
        caller: &Caller,
        region: &str,
    ) -> (Vec<String>, bool) {
        let formats: Vec<ArnFormat> = catalog
            .arn_formats(action, binding.resource_type())
            .iter()
            .map(|format| ArnFormat::parse(format))
            .collect();

        // A member that holds a whole ARN of this type is the resource.
        let members = binding
            .arn_members()
            .iter()
            .chain(binding.variables().values().flatten());
        let given: Vec<String> = members.flat_map(|member| self.values(member)).collect();
        let arns: Vec<String> = given
            .iter()
            .filter(|value| value.starts_with("arn:"))
            .filter(|value| formats.iter().any(|format| format.matches(value)))
            .cloned()
            .collect();
        if !arns.is_empty() {
            return (arns, true);
        }

        let filling = |variable: &str| match binding.variables().get(variable) {
            Some(members) if !members.is_empty() => Filling::Values(
                members
                    .iter()
                    .map(|member| self.values(member))
                    .find(|values| !values.is_empty())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|value| !value.starts_with("arn:"))
                    .collect(),
            ),
            _ => Filling::Unknown,
        };
        let filled = formats
            .iter()
            .find_map(|format| format.fill(caller, region, filling))
            .unwrap_or_default();
        (filled, !given.is_empty())
    }

    /// The action and resources the request needs.
    pub(crate) fn resolution(
        &self,
        catalog: &Catalog,
        caller: &Caller,
        region: &str,
    ) -> Result<Resolution, ResolveError> {
        let described = format!("{} {}", self.service.id(), self.operation.name());
        let action = self.operation.action().ok_or_else(|| {
            ResolveError::unsupported(format!(
                "AWS's Service Reference names no single IAM action for {described}"
            ))
        })?;

        let mut arns: Vec<String> = Vec::new();
        let mut named = false;
        for binding in self.operation.resources() {
            let (found, given) = self.resource_arns(catalog, action, binding, caller, region);
            named |= given;
            for arn in found {
                if !arns.contains(&arn) {
                    arns.push(arn);
                }
            }
        }
        // The Service Reference does not say which resource types an
        // action requires. A request that names none of them is checked
        // against `*`, as IAM does for an action without a resource; one
        // that names a resource this crate cannot turn into an ARN is
        // refused rather than checked against the wrong one.
        let permissions = match (arns.is_empty(), named) {
            (false, _) => arns
                .into_iter()
                .map(|arn| Permission::new(action, Resource::Arn(arn)))
                .collect(),
            (true, false) => vec![Permission::new(action, Resource::Any)],
            (true, true) => {
                return Err(ResolveError::unsupported(format!(
                    "the resource of {described} cannot be derived from this request"
                )));
            }
        };
        Ok(Resolution {
            operation: Operation::Derived(self.operation()),
            permissions,
            context_keys: Vec::new(),
        })
    }
}

/// What identifying a request yields: the service, the operation, the
/// protocol, the path labels and the form body.
type Identified = (
    &'static CatalogService,
    &'static CatalogOperation,
    Protocol,
    HashMap<String, String>,
    Option<Parameters>,
);
