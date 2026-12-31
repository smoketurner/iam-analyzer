# iam-analyzer-conformance

Checks that `iam-analyzer` decides what AWS decides.

- `suites/*.json`: policies and requests, each with the AWS sentence it checks.
- `recordings/*.json`: AWS's answer to each request, with exactly what was asked.
- `tests/replay_tests.rs`: replays the recordings against the engine. It needs no
  AWS access and runs with the workspace tests.
- `validation/`: policies, and what IAM Access Analyzer finds wrong with them.
- `live/`: questions for real requests in a throwaway account.
- `tests/proxy_tests.rs`: sends the `live/` requests through `iam-analyzer-proxy` and
  compares what it does with AWS's recorded answers. It needs no AWS access either.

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
from your live AWS environment." Real requests (`live/`) show that it does: it does not
complete incomplete ARNs, treats a resource policy that names the account as a grant to
its users, ignores the special rules of key policies, and applies a `Deny` with
`NotPrincipal` to everyone. If a recording contradicts the AWS documentation or a real
request, the engine follows those and the request gets a `known_difference`.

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

It also answers a different question in these cases, so a suite refuses them or
`fuzz` does not generate them:

- Across accounts without a resource-based policy, it decides on the caller's side
  alone.
- It ignores a condition key that the action does not support, such as `s3:prefix`
  for `s3:GetObject`.
- If the SCPs do not allow the request, it reports an implicit deny, even if another
  policy explicitly denies the request.

Access Analyzer's custom policy checks are not used. `CheckAccessNotGranted` takes a
single policy and no request context, and answers whether access "might" be allowed.

## Random questions

```bash
cargo run --release -p iam-analyzer-conformance -- fuzz --count 5000
```

This makes up policies and requests, asks the simulator, and prints each question the
engine answers differently, reduced to the smallest one that still differs and written
as a case. Give it a name and a source, add it to a suite, and record it. `--seed`
repeats a run. It needs the same permission as `record`.

## Policy validation

```bash
cargo run -p iam-analyzer-conformance -- validate            # compare
cargo run -p iam-analyzer-conformance -- validate --record   # ask AWS first
```

`validation/policies.json` holds valid and broken policies, and `findings.json` what
Access Analyzer's `ValidatePolicy` reports. The engine must report an error or a
warning for each policy with an `ERROR` finding, and must not refuse a policy without
one. It need not refuse every one, because Access Analyzer is stricter than IAM.
Recording needs `access-analyzer:ValidatePolicy`.

## Real requests

```bash
cargo run -p iam-analyzer-conformance -- live --account <throwaway account ID>
```

**Use an account that holds nothing else.** For each case in `live/cases.json` this
creates an IAM user or role, and a queue, KMS key or second role, sends real requests until the
answer settles, and deletes them again. It stops if the credentials are for another
account. The names all start with `iam-analyzer-conformance-`; `--clean-up` deletes
what an interrupted run left, except keys. A key is scheduled for deletion after 7
days. A case takes about half a minute, and eight run at once (`--jobs`). Answers go to `live/recordings.json`, which the
tests replay.

It covers what the simulator cannot answer or is suspected to get wrong: wildcards in a
`Deny`, boundaries, `NotPrincipal`, key policies, role trust policies, and role sessions
with a session policy. RCPs and VPC endpoint policies are not covered; they need an organization and a
VPC.

### The proxy against real answers

`tests/proxy_tests.rs` sets up a proxy with each case's policies and sends it the request
that was sent to AWS, with the same SDK call. That also checks what replaying against the
engine does not: the signature, the resolver, role sessions and the error response.

| Real answers | Count |
|---|---|
| The proxy did the same | 73 of 74 |
| Known difference (`condition-deny-bool-not-a-bool`) | 1 of 74 |

Not counted are 3 cases whose identity policy IAM refused to store, so no request was
possible, and the 6 `trust-names-*` cases, which are not recorded yet. For those the test
only checks that the proxy does what the engine says. To see the current numbers:

```bash
cargo test -p iam-analyzer-conformance --test proxy_tests -- --nocapture
```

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
matching type; `{"date": ...}`, `{"ip": ...}` and `{"binary": ...}` give the types JSON lacks.

[api]: https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html
[guide]: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html
