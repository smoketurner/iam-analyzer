# iam-analyzer-conformance

Checks that `iam-analyzer` decides what AWS decides.

- `suites/*.json`: policies and requests, each with the AWS sentence it checks.
- `recordings/*.json`: AWS's answer to each request, with exactly what was asked.
- `tests/replay_tests.rs`: replays the recordings against the engine. It needs no
  AWS access and runs with the workspace tests.

A request with no recording is not checked, and the test does not fail for it.
`compare` shows how many there are:

```bash
cargo run -p iam-analyzer-conformance -- compare
```

## Recording

```bash
cargo run -p iam-analyzer-conformance -- record --account <your account ID>
```

This asks AWS about every request without a current recording. `--refresh` asks
about all of them again, `--profile` picks an AWS profile, and naming suites limits
the run to those. Credentials come from the usual AWS places. Commit the changed
files in `recordings/`.

The credentials need one permission:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "iam:SimulateCustomPolicy", "Resource": "*" }
  ]
}
```

Nothing is created or changed in the account: ["The simulation does not perform the
API operations; it only checks the authorization"][api], and "You can simulate
resources that don't exist in your account."

The suites use the placeholder account `111122223333`. `--account` sends yours in
its place and puts the placeholder back in what is recorded.

## Results

| `compare` says | Meaning |
|---|---|
| same | The engine and AWS agree |
| DIFFERENT | They do not. Fix the engine, or set `known_difference` on the request to the reason it is accepted |
| known difference | They still differ, as the request says |
| NO LONGER DIFFERENT | `known_difference` is out of date; remove it |
| STALE | The case or a fixture it uses changed; record it again |
| rejected by AWS | AWS refused the input, so there is no decision. Read the message: either AWS would not accept such a policy, or the case is wrong |
| not recorded | AWS has not been asked |

Never write or edit a recording by hand.

## What the simulator can answer

The source is IAM's [`SimulateCustomPolicy`][api]: identity-based policies, one
resource-based policy, one permissions boundary, and SCPs. Its `allowed`,
`explicitDeny` and `implicitDeny` map one to one onto `Decision`. Which policy type
decided is not compared.

It is AWS's answer, but not a live request: "The policy simulator results can differ
from your live AWS environment." If a recording contradicts the AWS documentation,
the engine follows the documentation and the request gets a `known_difference`, unless
a second AWS source agrees with the recording. A real request settles it.

It cannot answer these, so they are still checked only against the documentation:

| Not covered | AWS says |
|---|---|
| RCPs | the simulator ["does not support resource control policies (RCPs)"][guide] |
| VPC endpoint policies, role chaining, several resource policies | "Simulation results can still differ from live behavior for some advanced configurations, such as VPC endpoint policies, role chaining, or multiple resource-based policies on a single resource" |
| Session policies | ["The policies cannot be "scope-down" policies"][api] |
| Role sessions, federated users and services as the caller | "You cannot specify the ARN of an assumed role, federated user, or a service principal" |
| Role trust policies, and resource policies with a role as the caller | "Simulation of resource-based policies isn't supported for IAM roles" |

Loading a suite refuses a case the simulator cannot answer. It also refuses one that
would ask the two sides different questions: a policy that uses a key the engine
always has, such as `aws:SecureTransport`, must send that key in `context`, and a key
the simulator fills in with its own value, such as `aws:userid`, cannot be used.

Access Analyzer's custom policy checks are not used. `CheckAccessNotGranted` takes a
single policy and no request context, and answers whether access "might" be allowed.

## Adding a case

```json
{
  "case-name": {
    "source": "The AWS sentence this checks and its URL, or what AWS leaves unsaid.",
    "policies": {
      "identity": ["identity/allow-s3-read.json"],
      "resource": null,
      "boundary": null,
      "scps": [["scp/full-aws-access.json"]]
    },
    "requests": {
      "request-name": {
        "action": "s3:GetObject",
        "resource": "arn:aws:s3:::bucket/key",
        "context": { "aws:SourceIp": { "ip": "10.0.0.1" } }
      }
    }
  }
}
```

A policy is a document or the path of a file in `crates/iam-analyzer/tests/fixtures`.
`scps` lists the levels from the organization root to the account. `caller` defaults
to the user `alice`; `resource_owner` is the account that owns a resource whose ARN
does not say. In `context`, booleans, numbers, strings and arrays of them get the
matching type; `{"date": ...}` and `{"ip": ...}` give the two types JSON lacks.

[api]: https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html
[guide]: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html
