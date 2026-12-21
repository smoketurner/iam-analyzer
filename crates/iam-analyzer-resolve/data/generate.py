#!/usr/bin/env python3
"""Generate catalog.json, the data the resolver resolves every request from.

Sources (both published by AWS):
  - Smithy API models: a local clone of https://github.com/aws/api-models-aws
  - Service Reference: https://servicereference.us-east-1.amazonaws.com/
    documented at https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html

The Smithy model says how an operation is recognised on the wire and what
its input members are. The Service Reference says which IAM action
authorizes the operation, which resource types the action applies to and
each type's ARN format. An ARN variable such as ${KeyId} is paired with the
request member of the same name; where the names differ, overrides.json
says which member to use.

Usage:
  git clone --depth 1 https://github.com/aws/api-models-aws /path/to/api-models-aws
  python3 generate.py /path/to/api-models-aws [/path/to/service-reference-cache]

Reads overrides.json, next to this file, and merges it in: the facts AWS
documents only in prose (an action that depends on a header, a condition
key a parameter supplies, a field that holds the resource under another
name). Each entry there quotes its AWS source.

Writes catalog.json next to this file. Never edit catalog.json by hand.
"""

import concurrent.futures
import json
import pathlib
import re
import subprocess
import sys
import urllib.request

HERE = pathlib.Path(__file__).parent
REFERENCE_INDEX = "https://servicereference.us-east-1.amazonaws.com/"
# ARN variables the resolver fills from the caller and the credential scope.
STANDARD_VARIABLES = {"Partition", "Region", "Account"}
PROTOCOLS = {
    "aws.protocols#restJson1": "restJson1",
    "aws.protocols#restXml": "restXml",
    "aws.protocols#awsJson1_0": "awsJson1_0",
    "aws.protocols#awsJson1_1": "awsJson1_1",
    "aws.protocols#awsQuery": "awsQuery",
    "aws.protocols#ec2Query": "ec2Query",
    "smithy.protocols#rpcv2Cbor": "rpcv2Cbor",
}


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def load_reference(cache):
    """Every Service Reference file, by IAM service prefix."""
    if cache and cache.is_dir():
        return {p.stem: json.loads(p.read_bytes()) for p in sorted(cache.glob("*.json"))}
    index = json.loads(fetch(REFERENCE_INDEX))
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        bodies = pool.map(lambda entry: fetch(entry["url"]), index)
    return {entry["service"]: json.loads(body) for entry, body in zip(index, bodies)}


def normalize(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


class Reference:
    """One service's Service Reference file."""

    def __init__(self, prefix, data):
        self.prefix = prefix
        self.operations = {op["Name"]: op for op in data.get("Operations", [])}
        self.actions = {action["Name"]: action for action in data.get("Actions", [])}
        self.resources = {res["Name"]: res.get("ARNFormats", []) for res in data.get("Resources", [])}

    def action_for(self, operation, smithy_action):
        """The action that authorizes an operation, or None when the data
        does not single one out."""
        if smithy_action and smithy_action in self.actions:
            return smithy_action
        entry = self.operations.get(operation)
        if entry is None:
            return None
        own = [a["Name"] for a in entry.get("AuthorizedActions", []) if a["Service"] == self.prefix]
        if len(entry.get("AuthorizedActions", [])) == 1 and own:
            return own[0]
        return operation if operation in own else None


class Member:
    """A top-level input member that can carry a resource name or ARN: a
    string, or a list of strings."""

    # Where a member is sent, as the one-letter prefix of its reference.
    LOCATIONS = {"body": "b", "label": "l", "query": "q", "header": "h"}

    def __init__(self, name, location, wire_name, is_arn, is_list):
        self.name = name
        # "b:KeyId" is the body member KeyId; "b:InstanceId[]" is a list.
        self.ref = f"{self.LOCATIONS[location]}:{wire_name}{'[]' if is_list else ''}"
        self.is_arn = is_arn
        self.norm = normalize(name)
        if is_list and self.norm.endswith("s"):
            self.norm = self.norm[:-1]

    def score(self, variable, resource, only_variable, only_resource):
        """How well this member's name fits an ARN variable (0: not at all).

        `only_variable` says the resource type has no other variable to
        fill, and `only_resource` that the action has no other resource
        type; the weaker rules apply only then.
        """
        v, r, n = normalize(variable), normalize(resource), self.norm
        if n == v:
            return 100
        # S3 calls an object's name its key.
        if v == "objectname" and n == "key":
            return 80
        if n in (v + "name", v + "id") or v in (n + "name", n + "id"):
            return 90
        if len(v) >= 4 and len(n) >= 4 and (n.endswith(v) or v.startswith(n)):
            return 70
        if only_variable and n in (r + "name", r + "id", r + "identifier"):
            return 60
        if only_variable and only_resource and n in ("name", "id", "identifier"):
            return 40
        return 0

    def arn_score(self, resource):
        """How likely this member is to carry the ARN of a resource type."""
        r, n = normalize(resource), self.norm
        if n in (r + "arn", r + "name", r + "id", r + "identifier", r):
            return 100
        if self.is_arn or n.endswith("arn") or n in ("resource", "resourceid"):
            return 50
        return 0


class Service:
    """One Smithy service model."""

    def __init__(self, directory):
        versions = sorted((directory / "service").iterdir())
        path = next(versions[-1].glob("*.json"))
        self.id = directory.name
        self.shapes = json.loads(path.read_bytes())["shapes"]
        self.shape_id, self.shape = next(
            (key, value) for key, value in self.shapes.items() if value["type"] == "service"
        )
        self.traits = self.shape.get("traits", {})
        self.protocols = [name for trait, name in PROTOCOLS.items() if trait in self.traits]
        # A service that moved from awsQuery to awsJson still answers query
        # requests (aws.protocols#awsQueryCompatible), as Amazon SQS does.
        if "aws.protocols#awsQueryCompatible" in self.traits and "awsQuery" not in self.protocols:
            self.protocols.append("awsQuery")
        self.signing_name = self.traits.get("aws.auth#sigv4", {}).get("name")
        self.arn_namespace = self.traits.get("aws.api#service", {}).get("arnNamespace")

    def is_rest(self):
        return any(p.startswith("rest") for p in self.protocols)

    def is_query(self):
        return any(p.endswith("Query") for p in self.protocols)

    def operations(self):
        for shape_id, shape in sorted(self.shapes.items()):
            if shape["type"] == "operation":
                yield shape_id.split("#")[1], shape

    def members(self, operation):
        """The input's top-level string members, and lists of strings, and
        where each is sent."""
        target = operation.get("input", {}).get("target")
        shape = self.shapes.get(target, {})
        found = []
        for name, member in sorted(shape.get("members", {}).items()):
            target_shape = self.shapes.get(member["target"], {})
            is_list = target_shape.get("type") == "list"
            element = target_shape
            if is_list:
                element_id = target_shape["member"]["target"]
                element = self.shapes.get(element_id, {"type": "string"} if element_id == "smithy.api#String" else {})
            elif member["target"] == "smithy.api#String":
                element = {"type": "string"}
            if element.get("type") not in ("string", "enum"):
                continue
            traits = member.get("traits", {})
            is_arn = "aws.api#arnReference" in element.get("traits", {})
            if "smithy.api#httpLabel" in traits:
                found.append(Member(name, "label", name, is_arn, False))
            elif "smithy.api#httpQuery" in traits:
                found.append(Member(name, "query", traits["smithy.api#httpQuery"], is_arn, is_list))
            elif "smithy.api#httpHeader" in traits:
                found.append(Member(name, "header", traits["smithy.api#httpHeader"].lower(), is_arn, False))
            elif "smithy.api#httpPayload" in traits:
                continue
            elif self.is_query() and "awsJson" not in "".join(self.protocols):
                found.append(Member(name, "body", self.query_name(member, target_shape, is_list), is_arn, is_list))
            else:
                wire = traits.get("smithy.api#jsonName", name) if self.is_rest() else name
                found.append(Member(name, "body", wire, is_arn, is_list))
        return found

    def route(self, operation):
        """How a REST operation is recognised: `[method, path, literals,
        required query names, required header names, other query names]`.
        The last is None when the operation takes any query parameter
        (smithy.api#httpQueryParams)."""
        http = operation.get("traits", {}).get("smithy.api#http")
        if not http or not self.is_rest():
            return None
        path, _, query = http["uri"].partition("?")
        required_query, required_headers, other_query, any_query = [], [], [], False
        target = operation.get("input", {}).get("target")
        for member in self.shapes.get(target, {}).get("members", {}).values():
            traits = member.get("traits", {})
            required = "smithy.api#required" in traits
            if "smithy.api#httpQueryParams" in traits:
                any_query = True
            elif "smithy.api#httpQuery" in traits:
                (required_query if required else other_query).append(traits["smithy.api#httpQuery"])
            elif "smithy.api#httpHeader" in traits and required:
                required_headers.append(traits["smithy.api#httpHeader"].lower())
        return [
            http["method"],
            path,
            sorted(filter(None, query.split("&"))),
            sorted(required_query),
            sorted(required_headers),
            None if any_query else sorted(other_query),
        ]

    def query_name(self, member, target_shape, is_list):
        """The form field a member is sent as in the query protocols. A list
        `Name` is sent as `Name.1`, `Name.2` (ec2Query, or a flattened
        awsQuery list) or `Name.member.1` (awsQuery)."""
        traits = member.get("traits", {})
        name = traits.get("smithy.api#xmlName") or next(
            key for key, value in self.shapes[self.input_of(member)]["members"].items() if value is member
        )
        if "ec2Query" in self.protocols:
            return traits.get("aws.protocols#ec2QueryName") or name[:1].upper() + name[1:]
        if is_list and "smithy.api#xmlFlattened" not in traits:
            element = target_shape["member"].get("traits", {}).get("smithy.api#xmlName", "member")
            return f"{name}.{element}"
        return name

    def input_of(self, member):
        for shape_id, shape in self.shapes.items():
            if any(value is member for value in shape.get("members", {}).values()):
                return shape_id
        raise KeyError("member without a structure")


class Overrides:
    """overrides.json: facts about operations that AWS documents in prose
    and publishes in neither the Smithy models nor the Service Reference.
    They are merged into the generated entries, so every operation of every
    service is described and resolved the same way."""

    OPERATION_KEYS = {"source", "action", "rules", "keys", "resources", "unroutable"}

    def __init__(self, path):
        data = json.loads(path.read_text())
        self.services = {key: value for key, value in data.items() if not key.startswith("_")}
        self.used = set()

    def service(self, service_id):
        return self.services.get(service_id, {})

    def bindings(self, service_id, resource_type, members):
        """A service-wide binding for a resource type, limited to the
        members this operation declares, so a field the service would
        ignore can never name the resource."""
        binding = self.service(service_id).get("resources", {}).get(resource_type)
        if binding is None:
            return None
        declared = {m.ref.rstrip("[]").split("|")[0] for m in members}

        def kept(refs):
            # A request-path reference stands in for the member before it,
            # so it goes when that member does.
            result, previous = [], False
            for ref in refs:
                previous = previous if ref.startswith("p:") else ref.split("|")[0] in declared
                if previous:
                    result.append(ref)
            return result

        variables = {var: kept(refs) for var, refs in binding.get("variables", {}).items()}
        return [resource_type, variables, kept(binding.get("arns", []))]

    def operation(self, service_id, name):
        entry = self.service(service_id).get("operations", {}).get(name)
        if entry is not None:
            self.used.add((service_id, name))
            unknown = set(entry) - self.OPERATION_KEYS
            if unknown:
                raise SystemExit(f"overrides: {service_id} {name} has unknown keys {sorted(unknown)}")
        return entry or {}

    def check_used(self):
        for service_id, service in self.services.items():
            for name in service.get("operations", {}):
                if (service_id, name) not in self.used:
                    raise SystemExit(f"overrides: {service_id} has no operation {name}")


class Catalog:
    def __init__(self, models, reference):
        self.models = models
        self.overrides = Overrides(HERE / "overrides.json")
        self.reference = {prefix: Reference(prefix, data) for prefix, data in reference.items()}
        self.counts = {}
        # ARN formats by IAM prefix and resource type, for the types in use.
        self.formats = {}

    def count(self, key):
        self.counts[key] = self.counts.get(key, 0) + 1

    def references_for(self, service):
        names = [service.arn_namespace, service.signing_name, service.id]
        return [self.reference[name] for name in dict.fromkeys(names) if name in self.reference]

    def resource(self, reference, name, members, only_resource):
        """One resource type of an action: `[type, variables, arns]`, where
        `variables` lists the members that may fill each ARN variable and
        `arns` the members that may carry a whole ARN."""
        formats = reference.resources.get(name, [])
        if not formats:
            return None
        self.formats.setdefault(reference.prefix, {})[name] = formats
        names = [
            variable
            for variable in dict.fromkeys(re.findall(r"\$\{([^}]+)\}", formats[0]))
            if variable not in STANDARD_VARIABLES
        ]
        variables = {}
        for variable in names:
            scored = sorted(
                ((m.score(variable, name, len(names) == 1, only_resource), m) for m in members),
                key=lambda pair: -pair[0],
            )
            variables[variable] = [m.ref for score, m in scored if score > 0][:3]
        arns = sorted(((m.arn_score(name), m) for m in members), key=lambda pair: -pair[0])
        return [name, variables, [m.ref for score, m in arns if score > 0][:4]]

    def operation(self, service, name, shape):
        self.count("operations")
        entry = {"name": name}
        override = self.overrides.operation(service.id, name)
        route = service.route(shape)
        if route and "unroutable" not in override:
            entry["route"] = route
        for key in ("rules", "keys"):
            if key in override:
                entry[key] = override[key]
        iam = shape.get("traits", {}).get("aws.iam#iamAction", {})
        members = service.members(shape)
        for reference in self.references_for(service):
            action = reference.action_for(name, iam.get("name"))
            if "action" in override:
                prefix, _, action = override["action"].partition(":")
                if prefix != reference.prefix:
                    continue
            if action is None:
                continue
            self.check_actions(reference, service, name, action, override)
            types = [r["Name"] for r in reference.actions.get(action, {}).get("Resources", [])]
            declared = iam.get("resources", {})
            if declared:
                types = list(declared.get("required", {})) + list(declared.get("optional", {}))
            resources = [
                self.overrides.bindings(service.id, t, members)
                or self.resource(reference, t, members, len(types) == 1)
                for t in types
            ]
            for binding in filter(None, resources):
                self.formats.setdefault(reference.prefix, {})[binding[0]] = reference.resources[binding[0]]
            entry["action"] = f"{reference.prefix}:{action}"
            entry["resources"] = override.get("resources", [r for r in resources if r])
            self.count("with_action")
            if not entry["resources"]:
                self.count("resource_any")
            elif any(r[2] or all(r[1].values()) for r in entry["resources"]):
                self.count("resource_bindable")
            else:
                self.count("resource_unbound")
            break
        else:
            self.count("without_action")
        return entry

    def check_actions(self, reference, service, name, action, override):
        """Every action an override names must be one the Service Reference
        lists for the operation, so a typo cannot invent a permission."""
        listed = {
            a["Name"]
            for a in reference.operations.get(name, {}).get("AuthorizedActions", [])
            if a["Service"] == reference.prefix
        }
        named = [action] if "action" in override else []
        for rule in override.get("rules", []):
            named += [a.split(":")[1] for a in rule.get("add", [])]
            named += [rule["action"].split(":")[1]] if "action" in rule else []
        for candidate in named:
            if candidate not in listed:
                raise SystemExit(
                    f"overrides: {reference.prefix}:{candidate} is not an authorized action of {service.id} {name}"
                )

    def service(self, directory):
        service = Service(directory)
        if not service.signing_name or not service.protocols:
            self.count("services_skipped")
            return None
        self.count("services")
        return {
            "id": service.id,
            "signing_name": service.signing_name,
            "shape": service.shape_id.split("#")[1],
            "protocols": service.protocols,
            "operations": [self.operation(service, name, shape) for name, shape in service.operations()],
        }

    def build(self):
        commit = subprocess.run(
            ["git", "-C", str(self.models), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
        services = [self.service(d) for d in sorted((self.models / "models").iterdir())]
        self.overrides.check_used()
        return {
            "sources": {
                "smithy": f"https://github.com/aws/api-models-aws/tree/{commit}",
                "service_reference": REFERENCE_INDEX,
            },
            "resources": self.formats,
            "services": [s for s in services if s],
        }


def main():
    models = pathlib.Path(sys.argv[1])
    cache = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None
    catalog = Catalog(models, load_reference(cache))
    built = catalog.build()
    compact = {"separators": (",", ":"), "sort_keys": True}
    lines = ["{", f'"sources": {json.dumps(built["sources"])},', '"resources": {']
    lines.append(",\n".join(f"{json.dumps(k)}:{json.dumps(v, **compact)}" for k, v in sorted(built["resources"].items())))
    lines += ["},", '"services": [']
    lines.append(",\n".join(json.dumps(s, separators=(",", ":")) for s in built["services"]))
    lines += ["]", "}"]
    (HERE / "catalog.json").write_text("\n".join(lines) + "\n")
    print(json.dumps(catalog.counts))


if __name__ == "__main__":
    main()
