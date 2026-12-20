#!/usr/bin/env python3
"""Regenerate the AWS data extracts that tests/aws_data_tests.rs checks against.

Sources (both published by AWS):
  - Service Reference:  https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json
    documented at https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html
  - Smithy API models:  https://github.com/aws/api-models-aws

The extracts keep only the fields the tests read. Nothing is edited by hand.

Usage: python3 refresh.py   (writes service-reference.json and smithy.json next to this file)
"""

import datetime
import json
import pathlib
import urllib.request

SERVICES = {
    "s3": "s3/service/2006-03-01/s3-2006-03-01.json",
    "dynamodb": "dynamodb/service/2012-08-10/dynamodb-2012-08-10.json",
    "sqs": "sqs/service/2012-11-05/sqs-2012-11-05.json",
}
REFERENCE_URL = "https://servicereference.us-east-1.amazonaws.com/v1/{0}/{0}.json"
SMITHY_URL = "https://raw.githubusercontent.com/aws/api-models-aws/main/models/"
HERE = pathlib.Path(__file__).parent


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


def service_reference(name):
    url = REFERENCE_URL.format(name)
    data = fetch(url)
    return {
        "source": url,
        "operations": {
            op["Name"]: sorted(f"{a['Service']}:{a['Name']}" for a in op.get("AuthorizedActions", []))
            for op in data["Operations"]
        },
        "action_resources": {
            a["Name"]: sorted(r["Name"] for r in a.get("Resources", [])) for a in data["Actions"]
        },
        "resource_arn_formats": {r["Name"]: r["ARNFormats"] for r in data["Resources"]},
    }


def smithy(path):
    url = SMITHY_URL + path
    shapes = fetch(url)["shapes"]
    service_id, service = next((k, v) for k, v in shapes.items() if v["type"] == "service")
    traits = service["traits"]
    operations = {}
    for shape_id, shape in shapes.items():
        if shape["type"] != "operation":
            continue
        entry = {}
        http = shape.get("traits", {}).get("smithy.api#http")
        if http:
            members = shapes[shape["input"]["target"]]["members"] if "input" in shape else {}
            query, required_query, required_headers = [], [], []
            for member in members.values():
                member_traits = member.get("traits", {})
                required = "smithy.api#required" in member_traits
                if "smithy.api#httpQuery" in member_traits:
                    query.append(member_traits["smithy.api#httpQuery"])
                    if required:
                        required_query.append(member_traits["smithy.api#httpQuery"])
                if "smithy.api#httpHeader" in member_traits and required:
                    required_headers.append(member_traits["smithy.api#httpHeader"])
            entry = {
                "method": http["method"],
                "uri": http["uri"],
                "query": query,
                "required_query": required_query,
                "required_headers": required_headers,
            }
        operations[shape_id.split("#")[1]] = entry
    return {
        "source": url,
        "service_shape": service_id.split("#")[1],
        "version": service["version"],
        "protocols": sorted(t for t in traits if t.startswith("aws.protocols#")),
        "signing_name": traits["aws.auth#sigv4"]["name"],
        "arn_namespace": traits["aws.api#service"]["arnNamespace"],
        "iam_traits": sorted(
            {
                t
                for shape in shapes.values()
                for t in shape.get("traits", {})
                if t.startswith("aws.iam#") or t in ("aws.api#arn", "aws.api#arnReference")
            }
        ),
        "operations": dict(sorted(operations.items())),
    }


def write(name, services):
    document = {"retrieved": datetime.date.today().isoformat(), "services": services}
    (HERE / name).write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")


write("service-reference.json", {name: service_reference(name) for name in SERVICES})
write("smithy.json", {name: smithy(path) for name, path in SERVICES.items()})
