//! Recognising a request and working out what IAM authorizes for it, from
//! the [`Catalog`].
//!
//! 1. **The operation** is found as the service's protocol defines: the
//!    `X-Amz-Target` header, the `Action` parameter, the method and path,
//!    or an rpcv2Cbor path.
//! 2. **The action** is the one the catalog gives the operation, changed or
//!    added to by the operation's rules when the request has the header or
//!    parameter a rule names.
//! 3. **The resource** is built from the ARN formats of the action's
//!    resource types. A request member that holds a whole ARN of a type is
//!    used as it is; otherwise the format's variables are filled from the
//!    members the catalog pairs them with.
//! 4. **Condition keys** are read from the members the catalog names.
//!
//! The catalog pairs a variable with a member by name (`${TableName}` with
//! `TableName`) unless `data/overrides.json` says which member it is.

use std::collections::HashMap;

use iam_analyzer::ArnPattern;

use crate::catalog::{
    Catalog, CatalogOperation, CatalogService, MemberLocation, MemberRef, ResourceBinding,
};
use crate::error::ResolveError;
use crate::request::{HttpRequest, Parameters};
use crate::resolved::{Caller, ContextKey, Operation, Permission, Resolution, Resource};
use crate::service::{AmzTarget, Protocol};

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
        while let Some((literal, variable)) = rest.split_once("${")
            && let Some((name, after)) = variable.split_once('}')
        {
            if !literal.is_empty() {
                parts.push(ArnPart::Literal(literal.to_string()));
            }
            parts.push(ArnPart::Variable(name.to_string()));
            rest = after;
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
    ) -> Option<Filled> {
        let mut arns = vec![String::new()];
        let mut from_request = false;
        let mut needs_request = false;
        let mut padded = false;
        let mut literal_before = None;
        for part in &self.parts {
            let fillings = match part {
                ArnPart::Literal(text) => {
                    literal_before = Some(text.as_str());
                    vec![text.clone()]
                }
                ArnPart::Variable(name) => {
                    let before = literal_before.take();
                    // The partition, account and Region are the caller's
                    // and the signature's unless the request names them.
                    let default = match name.as_str() {
                        "Partition" => Some(caller.partition().as_str()),
                        "Account" => Some(caller.account_id()),
                        "Region" => Some(region),
                        _ => None,
                    };
                    needs_request |= default.is_none();
                    match (values(name), default) {
                        (Filling::Values(found), _) if !found.is_empty() => {
                            from_request = true;
                            found
                                .iter()
                                .map(|value| Self::trimmed(before, value).to_string())
                                .collect()
                        }
                        (_, Some(default)) => vec![default.to_string()],
                        (Filling::Values(_), None) => return None,
                        // No request member names this part of the
                        // resource, so any value may be there.
                        (Filling::Unknown, None) => {
                            padded = true;
                            vec!["*".to_string()]
                        }
                    }
                }
            };
            arns = match (arns.as_slice(), fillings.as_slice()) {
                (_, [filling]) => arns.iter().map(|arn| format!("{arn}{filling}")).collect(),
                ([arn], _) => fillings
                    .iter()
                    .map(|filling| format!("{arn}{filling}"))
                    .collect(),
                _ => return None,
            };
        }
        (from_request || !needs_request).then_some(Filled {
            arns,
            exact: !padded,
        })
    }
}

/// The ARNs of one resource type that a request names.
#[derive(Debug, Default)]
struct Filled {
    arns: Vec<String>,
    /// False if a part of the ARN that no request member names was written
    /// as `*`.
    exact: bool,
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
pub(crate) struct IdentifiedRequest<'r> {
    request: &'r HttpRequest,
    service: &'static CatalogService,
    operation: &'static CatalogOperation,
    protocol: Protocol,
    labels: HashMap<String, String>,
    query: Parameters,
    form: Option<Parameters>,
    json: Option<serde_json::Value>,
    /// The decoded segments of the request path.
    path: Vec<String>,
}

impl<'r> IdentifiedRequest<'r> {
    /// Recognise the operation of a request signed for `signing_name`.
    /// `path` is the request's path, still encoded; for Amazon S3 it is the
    /// path-style form of the address.
    pub(crate) fn identify(
        catalog: &'static Catalog,
        request: &'r HttpRequest,
        signing_name: &str,
        path: &str,
    ) -> Result<Self, ResolveError> {
        let services: Vec<&'static CatalogService> = catalog.signed_as(signing_name);
        if services.is_empty() {
            return Err(ResolveError::unsupported(format!(
                "service '{signing_name}'"
            )));
        }
        let query = request.query()?;
        let segments: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();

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

        let path = segments
            .iter()
            .map(|segment| Parameters::decode(segment))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            request,
            service,
            operation,
            protocol,
            labels,
            query,
            form,
            json,
            path,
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
        let has_header = |name: &str| request.header(name).is_some();
        let mut best: Option<(Identified, (usize, usize))> = None;
        let mut tied = false;
        for service in services {
            let Some(protocol) = service.protocols().iter().find(|p| p.is_rest()) else {
                continue;
            };
            for operation in service.operations() {
                let Some(matched) = operation.route().and_then(|route| {
                    route.matches(request.method().as_str(), segments, query, has_header)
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
            Some((found, _)) if !tied => {
                let unknown = found.1.route().and_then(|route| route.unknown_query(query));
                match unknown {
                    Some(name) => Err(ResolveError::unsupported(format!(
                        "query parameter '{name}' is not part of {} {}",
                        found.0.id(),
                        found.1.name()
                    ))),
                    None => Ok(found),
                }
            }
            Some(_) => Err(ResolveError::unsupported(format!(
                "'{target}' matches more than one operation"
            ))),
            None => Err(ResolveError::unsupported(format!("'{target}'"))),
        }
    }

    /// The operation this request was recognised as.
    pub(crate) fn operation(&self) -> Operation {
        Operation {
            service: self.service.id(),
            signing_name: self.service.signing_name(),
            name: self.operation.name(),
            protocol: self.protocol,
        }
    }

    /// The values the request gives the members a reference names: the
    /// part of each that the reference takes.
    fn values(&self, member: &MemberRef) -> Vec<String> {
        self.raw_values(member)
            .iter()
            .filter_map(|value| member.part(value).map(str::to_string))
            .collect()
    }

    /// The values the request gives the members a reference names, whole.
    fn raw_values(&self, member: &MemberRef) -> Vec<String> {
        match member.location() {
            MemberLocation::Label => self
                .labels
                .iter()
                .filter(|(name, _)| member.names(name))
                .map(|(_, value)| value.clone())
                .collect(),
            MemberLocation::Path => member
                .name()
                .parse::<usize>()
                .ok()
                .and_then(|index| self.path.get(index))
                .filter(|segment| !segment.is_empty())
                .cloned()
                .into_iter()
                .collect(),
            MemberLocation::Query => Self::parameter_values(&self.query, member),
            MemberLocation::Header => self
                .request
                .headers()
                .filter(|(name, _)| member.names(name))
                .filter_map(|(_, value)| value.to_str().ok().map(str::to_string))
                .collect(),
            MemberLocation::Body => match (&self.json, &self.form) {
                (Some(serde_json::Value::Object(json)), _) => json
                    .iter()
                    .filter(|(name, _)| member.names(name))
                    .flat_map(|(_, value)| match value {
                        serde_json::Value::String(value) => vec![value.clone()],
                        serde_json::Value::Array(items) if member.is_list() => items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_string))
                            .collect(),
                        _ => Vec::new(),
                    })
                    .collect(),
                (_, Some(form)) => [form, &self.query]
                    .into_iter()
                    .map(|parameters| Self::parameter_values(parameters, member))
                    .find(|values| !values.is_empty())
                    .unwrap_or_default(),
                _ => Vec::new(),
            },
        }
    }

    /// The values of a query string or form member: `Name`, or `Name.1`,
    /// `Name.2` for a list.
    fn parameter_values(parameters: &Parameters, member: &MemberRef) -> Vec<String> {
        let is_index = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        parameters
            .names()
            .filter(|name| match (member.is_prefix(), member.is_list()) {
                (true, _) => member.names(name),
                (false, false) => *name == member.name(),
                (false, true) => name
                    .strip_prefix(member.name())
                    .and_then(|rest| rest.strip_prefix('.'))
                    .is_some_and(is_index),
            })
            .filter_map(|name| parameters.get(name).map(str::to_string))
            .collect()
    }

    /// True if the request carries a member a reference names, whatever
    /// its type. An empty JSON object, array or string does not count.
    fn has(&self, member: &MemberRef) -> bool {
        if !self.raw_values(member).is_empty() {
            return true;
        }
        match (member.location(), &self.json) {
            (MemberLocation::Body, Some(serde_json::Value::Object(json))) => json
                .iter()
                .filter(|(name, _)| member.names(name))
                .any(|(_, value)| match value {
                    serde_json::Value::Null => false,
                    serde_json::Value::Object(map) => !map.is_empty(),
                    serde_json::Value::Array(items) => !items.is_empty(),
                    serde_json::Value::String(text) => !text.is_empty(),
                    _ => true,
                }),
            _ => false,
        }
    }

    /// The actions the request needs: the operation's own, as its rules
    /// change it for this request.
    fn actions(&self) -> Result<Vec<&'static str>, ResolveError> {
        let described = format!("{} {}", self.service.id(), self.operation.name());
        let mut base = self.operation.action();
        let mut added: Vec<&'static str> = Vec::new();
        for rule in self.operation.rules() {
            let applies = rule.when().iter().any(|condition| {
                let member = condition.member();
                condition.holds(self.has(member), &self.values(member))
            });
            if !applies {
                continue;
            }
            if let Some(reason) = rule.refuse() {
                return Err(ResolveError::unsupported(format!("{described}: {reason}")));
            }
            base = rule.action().or(base);
            added.extend(rule.add().iter().map(String::as_str));
        }
        let base = base.ok_or_else(|| {
            ResolveError::unsupported(format!(
                "AWS's Service Reference names no single IAM action for {described}"
            ))
        })?;
        let mut actions = vec![base];
        for action in added {
            if !actions.contains(&action) {
                actions.push(action);
            }
        }
        Ok(actions)
    }

    /// The condition keys the request supplies.
    fn context_keys(&self) -> Result<Vec<ContextKey>, ResolveError> {
        let mut keys = Vec::new();
        for (key, member) in self.operation.keys() {
            match self.values(member).as_slice() {
                [] => {}
                [value] => keys.push(ContextKey::new(key.as_str(), value.trim())),
                // Only one value can be the condition key, and this
                // resolver and the service could each pick another.
                _ => {
                    return Err(ResolveError::malformed(format!(
                        "'{}' is repeated",
                        member.name()
                    )));
                }
            }
        }
        Ok(keys)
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
    ) -> (Filled, bool) {
        let formats: Vec<ArnFormat> = catalog
            .arn_formats(action, binding.resource_type())
            .iter()
            .map(|format| ArnFormat::parse(format))
            .collect();

        // A member that holds a whole ARN of this type is the resource.
        let members = || {
            binding
                .arn_members()
                .iter()
                .chain(binding.variables().values().flatten())
        };
        // A member with a value that cannot be read still names a resource.
        let named = members().any(|member| self.has(member));
        let given: Vec<String> = members().flat_map(|member| self.values(member)).collect();
        let arns: Vec<String> = given
            .iter()
            .filter(|value| value.starts_with("arn:"))
            .filter(|value| formats.iter().any(|format| format.matches(value)))
            .cloned()
            .collect();
        if !arns.is_empty() {
            return (Filled { arns, exact: true }, true);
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
        (filled, named)
    }

    /// The resources the request names, for an action.
    fn resources(
        &self,
        catalog: &Catalog,
        action: &str,
        caller: &Caller,
        region: &str,
    ) -> Result<Vec<Resource>, ResolveError> {
        let mut found: Vec<Filled> = Vec::new();
        let mut named = false;
        for binding in self.operation.resources() {
            let (filled, given) = self.resource_arns(catalog, action, binding, caller, region);
            named |= given;
            found.push(filled);
        }
        // A type the request names in full is the resource. One with a
        // part written as `*` is used only when no type is named in full.
        let exact = found
            .iter()
            .any(|filled| filled.exact && !filled.arns.is_empty());
        let mut arns: Vec<String> = Vec::new();
        for arn in found
            .into_iter()
            .filter(|filled| filled.exact || !exact)
            .flat_map(|filled| filled.arns)
        {
            if !arns.contains(&arn) {
                arns.push(arn);
            }
        }
        // The Service Reference does not say which resource types an
        // action requires. A request that names none of them is checked
        // against `*`, as IAM does for an action without a resource; one
        // that names a resource that cannot be turned into an ARN is
        // refused rather than checked against the wrong one.
        match (arns.is_empty(), named) {
            (false, _) => Ok(arns.into_iter().map(Resource::Arn).collect()),
            (true, false) => Ok(vec![Resource::Any]),
            (true, true) => Err(ResolveError::unsupported(format!(
                "the resource of {} {} cannot be worked out from this request",
                self.service.id(),
                self.operation.name()
            ))),
        }
    }

    /// The actions, resources and condition keys the request needs.
    pub(crate) fn resolution(
        &self,
        catalog: &Catalog,
        caller: &Caller,
        region: &str,
    ) -> Result<Resolution, ResolveError> {
        let actions = self.actions()?;
        let Some(first) = actions.first() else {
            return Err(ResolveError::unsupported(format!(
                "{} {} has no known action",
                self.service.id(),
                self.operation.name()
            )));
        };
        let resources = self.resources(catalog, first, caller, region)?;
        let permissions = actions
            .iter()
            .flat_map(|action| {
                resources
                    .iter()
                    .map(|resource| Permission::new(*action, resource.clone()))
            })
            .collect();
        Ok(Resolution {
            operation: self.operation(),
            permissions,
            context_keys: self.context_keys()?,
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
