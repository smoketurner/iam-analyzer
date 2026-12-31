# iam-analyzer-proxy

An HTTP proxy that enforces IAM policies in front of an AWS-compatible
endpoint that does not enforce them, such as a local emulator. Point an AWS
SDK or the AWS CLI at the proxy instead of the endpoint; requests the
caller's policies allow are forwarded unchanged, and the rest get the error
AWS would send.

This is phase 2 of [issue #30](https://github.com/smoketurner/iam-analyzer/issues/30).
It is a testing tool: it holds secret keys in a plain file and is not a
security boundary for real AWS credentials.

## What happens to a request

1. **Verify the signature.** The access key in the `Authorization` header is
   looked up in the configuration, and among the role sessions the proxy
   has issued, and the SigV4 signature is checked by signing the request
   again with AWS's own signer (`aws-sigv4`).
2. **Resolve.** `iam-analyzer-resolve` turns the request into the IAM
   actions, resource ARNs and condition keys it needs. See
   [Which requests it understands](#which-requests-it-understands).
3. **Evaluate.** `iam-analyzer` evaluates each action against the caller's
   policies. Every action must be allowed.
4. **Forward or reject.** Allowed requests go to the upstream with their
   original headers, including `Host` and `Authorization`. Anything else is
   answered by the proxy and never reaches the upstream.

STS is the exception: the proxy answers `AssumeRole` and `GetCallerIdentity`
itself. See [Roles and STS](#roles-and-sts).

The proxy fails closed: a request it cannot verify, resolve or authorize is
not forwarded.

## Usage

```bash
cargo run -p iam-analyzer-proxy -- --config proxy.yaml --listen 127.0.0.1:4577
aws --endpoint-url http://127.0.0.1:4577 s3 cp s3://allowed-bucket/file.txt -
```

```yaml
# proxy.yaml. Policy paths are relative to this file.
upstream: http://localhost:4566

identities:
  - access_key_id: AKIAIOSFODNN7EXAMPLE
    secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    principal_arn: arn:aws:iam::123456789012:user/alice
    identity_policies: [policies/alice.json]
    permission_boundaries: []     # optional
    session_policies: []          # optional
    # Optional: SCP and RCP hierarchies of the principal's account, in the
    # format of the CLI's --organization-config.
    organization_config: org/organization.yaml
    # Optional: organization, tags and other principal condition keys, in the
    # format of the CLI's --principal-context.
    principal_context: alice-context.json
```

### Resources and the endpoint

Resource-based policies and resource context are attached by resource ARN.
An entry applies to a request when the request's resource matches one of its
`arns`; every matching entry applies.

```yaml
resources:
  - arns: ["arn:aws:s3:::reports", "arn:aws:s3:::reports/*"]
    resource_policies: [policies/reports-bucket.json]
    # Account, organization and tags of the resource, in the format of the
    # CLI's --resource-context.
    resource_context: contexts/reports-bucket.json

# Evaluate every request as arriving through a VPC endpoint with these
# policies.
vpc_endpoint_policies: [policies/endpoint.json]
```

List a bucket and its objects as two ARNs, as above: a bucket policy covers
both. An S3 ARN has no account ID, so set `account` in the resource context
when it matters whether the bucket is in the caller's account.

### Which requests it understands

Requests of any AWS service. Every service is resolved the same way, from
a catalog generated from AWS's API models and Service Reference: about
19,900 operations. A request the catalog cannot resolve is rejected, never
forwarded. `iam-analyzer-resolve`'s README says how a request is resolved
and lists the known gaps.

### Resource policies stored in the upstream

A policy that test code attaches at run time (`PutBucketPolicy`, the SQS
`Policy` attribute, DynamoDB `PutResourcePolicy`) is stored in the upstream,
not in the config. The proxy reads it back before evaluating each request
and evaluates it for the real caller:

| Resource | Read with |
|---|---|
| S3 bucket and its objects | `GetBucketPolicy` |
| SQS queue | `GetQueueUrl`, then `GetQueueAttributes` for `Policy` |
| DynamoDB table, its indexes, or a stream | `GetResourcePolicy` |
| KMS key | `GetKeyPolicy` (the `default` policy) |

- A resource whose `resources` entry lists `resource_policies` uses those and
  is not read from the upstream.
- The read is signed with the upstream credentials, or with the caller's own
  keys when there are none.
- Nothing is cached: each request reads the policy again, so a change takes
  effect on the next request. That is one extra upstream call per request
  (two for SQS).
- If the read fails, or the policy is not valid, the request is rejected. A
  missing policy, bucket, queue or table is not a failure.
- For an upstream that does not implement these operations, turn the reads
  off with `fetch_resource_policies: false`; otherwise every request for
  such a resource is rejected.
- DynamoDB's `GetResourcePolicy` is eventually consistent, so a table policy
  may not be seen for a moment after it is attached.
- AWS Emulator only stores a policy whose principals exist, so create the
  IAM user or role in the emulator first.

### Roles and STS

The proxy answers two STS operations itself and forwards neither:

- **`GetCallerIdentity`** returns the caller's principal from the config, or
  the session ARN for a role session. AWS requires no permission for it.
- **`AssumeRole`** is evaluated like any other request, with the role's
  trust policy as the resource-based policy. If it is allowed, the proxy
  issues temporary credentials of its own (`ASIA...`, with a session token)
  and remembers the session in memory.

`AssumeRole` is not forwarded because an upstream judges it for the wrong
caller: AWS Emulator checks the trust policy against its own user, so a role
that trusts only `user/ci` could not be assumed, and one that trusts the
emulator's user could be assumed by anyone.

A request signed with a session's credentials is evaluated as
`arn:aws:sts::<account>:assumed-role/<role>/<session-name>` with the role's
policies, narrowed by any session policy passed to `AssumeRole`, and then
forwarded like any other request.

A role may have a path (`role/team/deployer`). The session ARN leaves the
path out, as in AWS, while `aws:PrincipalArn` and a role named in a
`Principal` element use the role's full ARN.

A role comes from the `roles` section of the config, or else from the
upstream's IAM:

```yaml
roles:
  - arn: arn:aws:iam::123456789012:role/deployer
    trust_policy: policies/deployer-trust.json
    identity_policies: [policies/deployer.json]
    permission_boundaries: []          # optional
    organization_config: org.yaml      # optional
    max_session_duration: 3600         # optional, seconds
```

- A role not in the config is read from the upstream with `GetRole`,
  `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`,
  `GetPolicy` and `GetPolicyVersion`: its trust policy, inline and managed
  policies, permissions boundary and maximum session duration. This is what
  makes a role created by Terraform or CDK in the emulator assumable.
- Nothing is cached. A fetched role is read again for every request of its
  sessions, so a change to the role applies at once, at the cost of several
  IAM calls per request. List a role in the config to avoid them.
- `fetch_roles: false` turns the reads off, for an upstream with no IAM
  service. Then only configured roles exist.
- Supported `AssumeRole` parameters: `RoleArn`, `RoleSessionName`,
  `DurationSeconds`, `ExternalId` (as `sts:ExternalId`), `Policy` and
  `PolicyArns`. A request with any other parameter (`Tags`,
  `TransitiveTagKeys`, `SourceIdentity`, `SerialNumber`, `TokenCode`,
  `ProvidedContexts`) is rejected, not answered without it.
- `PolicyArns` are read from the upstream's IAM, so they need `fetch_roles`.
- Sessions expire after `DurationSeconds` (default one hour, or the role's
  maximum if that is shorter) and are lost when the proxy restarts.
- A session can assume another role. Such a chained session is limited to
  one hour, as in AWS.

Optional top-level settings:

| Setting | Default | Meaning |
|---|---|---|
| `upstream_credentials` | a detected emulator's, else none | Credentials to sign forwarded requests with. See [Upstream signing](#upstream-signing). |
| `upstream_ca_bundle` | a detected emulator's, else none | PEM file of extra root certificates to trust for an HTTPS upstream. |
| `fetch_resource_policies` | `true` | Read resource-based policies from the upstream. See [Resource policies stored in the upstream](#resource-policies-stored-in-the-upstream). |
| `fetch_roles` | `true` | Read roles that are not in `roles` from the upstream's IAM. See [Roles and STS](#roles-and-sts). |
| `s3_endpoint_host` | the request's own host | Host that is the S3 endpoint. Set it to use virtual-hosted-style bucket addressing; by default every S3 request is read as path-style. |
| `secure_transport` | `true` | Value of `aws:SecureTransport`. The proxy listens on plain HTTP, so this states what the real request would use. |
| `max_body_bytes` | 67108864 | Largest request body the proxy buffers. |

Clients must use path-style S3 addressing unless `s3_endpoint_host` is set
(`force_path_style(true)` in the SDKs).

## Using it with AWS Emulator

[AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/what-is-service.html)
serves HTTPS with its own certificate authority and only accepts requests
signed with keys it generates at startup. It writes both to
`~/.aws/emulator/<port>/`. The proxy finds them by itself: when `upstream`
is `https` on a loopback address and that directory exists for its port, the
proxy reads both files and signs each forwarded request with the emulator's
keys:

```bash
aws-emulator --telemetry off
```

```yaml
upstream: https://127.0.0.1:9297
identities:
  - access_key_id: AKIAIOSFODNN7EXAMPLE
    secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    # The emulator's account ID is always 000000000000.
    principal_arn: arn:aws:iam::000000000000:user/alice
    identity_policies: [policies/alice.json]
```

The emulator makes new keys each time it starts and deletes its files when
it stops. The proxy reads them once, so start the emulator first and restart
the proxy with it. The startup line says `signing upstream requests` when
the emulator's keys were found.

Detection is the proxy's own convenience. A proxy started before the
emulator finds no directory and comes up without the emulator's files.
An emulator started with `--auth off` writes no credentials file, and the
proxy then forwards without signing.

If the emulator's files are somewhere else, for example when it runs in a
container as another user, name them instead:

```yaml
upstream: https://127.0.0.1:9297
upstream_ca_bundle: /srv/emulator/9297/ca.pem
upstream_credentials:
  file: /srv/emulator/9297/emulator_credentials
```

Either setting also overrides what detection would find.

## Upstream signing

Without `upstream_credentials` or a detected emulator the proxy forwards the client's `Host` and
`Authorization` headers unchanged. That suits an upstream that ignores
signatures.

With `upstream_credentials` the proxy removes the client's signature and
signs the request again with `aws-sigv4`, in the region and service of the
client's credential scope. The credentials are either a shared credentials
file or keys in the config:

```yaml
upstream_credentials:
  file: emulator_credentials   # AWS shared credentials file
  profile: default             # optional
```

```yaml
upstream_credentials:
  access_key_id: EXAMPLEKEY
  secret_access_key: example-secret
  session_token: example-token # optional
```

Limits of upstream signing:

- The `Host` header becomes the upstream's, so S3 requests must be
  path-style.
- An upload whose chunks are each signed by the client
  (`x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) is rejected,
  because the chunk signatures are chained from the client's signature.
  Uploads with an unsigned or single-piece payload work.

Secret keys in the config and the credentials file are held in memory as
`secrecy::SecretString`: they are redacted from debug output and zeroized
when dropped.

## Tests

`cargo test` runs the unit tests and `tests/e2e_tests.rs`, which use a fake
upstream and need nothing installed.

The proxy is also compared with AWS: it does the same as AWS did for 73 of the 74 real
requests recorded in `iam-analyzer-conformance`, and the other is a known difference. See
that crate's [README](../iam-analyzer-conformance/README.md#the-proxy-against-real-answers).

`tests/emulator_tests.rs` runs the same SDK clients through the proxy to a
real AWS Emulator and checks the emulator's state afterwards: an allowed
write is stored, a denied one is not. These tests are ignored by default.
With `aws-emulator` installed, run them with:

```bash
crates/iam-analyzer-proxy/tests/run-emulator-tests.sh
```

CI runs them in the `Emulator Tests` job on Linux, against a pinned emulator
version.

## Error responses

Every error the proxy generates itself carries the header
`x-iam-analyzer-proxy: rejected`. Its STS answers carry
`x-iam-analyzer-proxy: answered`.

The format follows the protocol of the service the request is signed for:

| Case | S3 | awsJson (DynamoDB, SQS, KMS, ...) | awsQuery, ec2Query, other restXml | restJson1, rpcv2Cbor (Lambda, ...) |
|---|---|---|---|---|
| Policies deny | `AccessDenied` 403 | `AccessDeniedException` 400 | `AccessDeniedException` 400 | `AccessDeniedException` 403 |
| Unknown access key | `InvalidAccessKeyId` 403 | `UnrecognizedClientException` 400 | `InvalidClientTokenId` 403 | `AccessDeniedException` 403 |
| Bad signature | `SignatureDoesNotMatch` 403 | `UnrecognizedClientException` 400 | `AccessDeniedException` 400 | `AccessDeniedException` 403 |
| Request not supported by the resolver | `NotImplemented` 501 | `AccessDeniedException` 400 | `AccessDeniedException` 400 | `AccessDeniedException` 403 |

Three more cases come with role sessions:

- **Expired session credentials:** `ExpiredToken` 400 for S3; elsewhere the
  code for an unknown access key, because the other lists name none.
- **A session policy that does not parse, or has an ARN with fewer than six
  fields:** `MalformedPolicyDocument` 400,
  as `AssumeRole` documents.
- **An invalid `AssumeRole` parameter:** `ValidationError` 400, the proxy's
  own choice.

The codes were chosen from the S3, DynamoDB and SQS error lists. For other
services they are the proxy's choice: each service documents its own codes,
and the proxy does not carry a list per service.

The access denied message follows the format in the IAM User Guide, for
example `User: arn:aws:iam::123456789012:user/alice is not authorized to
perform: s3:GetObject on resource: arn:aws:s3:::bucket/key because no
identity-based policy allows the s3:GetObject action`.

Sources:

- S3 codes and statuses: <https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html>
- DynamoDB: <https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.Errors.html>
- SQS: <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/CommonErrors.html>
- Message format: <https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html>
- Wire formats: the Smithy restXml, restJson1, awsJson1_0, awsQuery and rpcv2Cbor protocol specifications.

Two rows are the proxy's choice, not documented AWS behavior: SQS names no
error code for a signature that does not match, and "not supported by the
resolver" is the proxy failing closed where AWS would process the request.

## Known gaps

- **Fetched resource policies** cover S3 buckets, SQS queues, DynamoDB
  tables and streams and KMS keys only, and are read on every request with
  no cache. Other resource-based policies (Lambda permissions, SNS topic
  policies) come from the `resources` config or not at all. Role trust
  policies are covered by [Roles and STS](#roles-and-sts).
- **KMS grants** are not read, and a key named by alias is rejected because
  the request does not say which key it is.
- **The upstream's own checks still apply.** AWS Emulator evaluates a bucket
  policy itself, for the user its keys belong to, and can deny a request the
  proxy allowed.
- **Operations.** About 1,000 operations have no single IAM action in AWS's
  data and are rejected; see `iam-analyzer-resolve`'s README.
- **Presigned URLs** (signature in the query string) and **SigV4A** are
  rejected.
- **STS.** Only `AssumeRole` and `GetCallerIdentity`. The other operations
  (`AssumeRoleWithWebIdentity`, `AssumeRoleWithSAML`, `GetSessionToken`,
  `GetFederationToken`, ...) are rejected, and so are session tags and
  source identity. Temporary credentials issued by the upstream or by real
  AWS are not accepted: only the proxy's own.
- **Role sessions** carry no principal tags. The role ID of a configured
  role is made up unless `role_id` is set.
- **Clock skew.** The request date is not compared with the current time.
- **Streaming uploads.** For `aws-chunked` bodies the header signature is
  verified but the per-chunk signatures are not.
- **Bodies are buffered** in memory up to `max_body_bytes`.
- **HTTP/1.1 only**, and the listener is plain HTTP.
