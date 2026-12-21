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
   looked up in the configuration and the SigV4 signature is checked by
   signing the request again with AWS's own signer (`aws-sigv4`).
2. **Resolve.** `iam-analyzer-resolve` turns the request into the IAM
   actions, resource ARNs and condition keys it needs.
3. **Evaluate.** `iam-analyzer` evaluates each action against the caller's
   policies. Every action must be allowed.
4. **Forward or reject.** Allowed requests go to the upstream with their
   original headers, including `Host` and `Authorization`. Anything else is
   answered by the proxy and never reaches the upstream.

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

Optional top-level settings:

| Setting | Default | Meaning |
|---|---|---|
| `upstream_ca_bundle` | none | PEM file of extra root certificates to trust for an HTTPS upstream, such as AWS Emulator's `ca.pem`. |
| `s3_endpoint_host` | the request's own host | Host that is the S3 endpoint. Set it to use virtual-hosted-style bucket addressing; by default every S3 request is read as path-style. |
| `secure_transport` | `true` | Value of `aws:SecureTransport`. The proxy listens on plain HTTP, so this states what the real request would use. |
| `max_body_bytes` | 67108864 | Largest request body the proxy buffers. |

Clients must use path-style S3 addressing unless `s3_endpoint_host` is set
(`force_path_style(true)` in the SDKs).

## Using it with AWS Emulator

[AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/what-is-service.html)
serves HTTPS with its own certificate authority and, by default, only
accepts requests signed with keys it generates at startup. The proxy forwards
the client's signature unchanged, so start the emulator with authentication
off and let the proxy be the authentication layer:

```bash
aws-emulator --telemetry off --auth off
```

```yaml
upstream: https://127.0.0.1:9297
upstream_ca_bundle: /home/me/.aws/emulator/9297/ca.pem
identities:
  - access_key_id: AKIAIOSFODNN7EXAMPLE
    secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    # The emulator's account ID is always 000000000000.
    principal_arn: arn:aws:iam::000000000000:user/alice
    identity_policies: [policies/alice.json]
```

With `--auth off` the emulator serves any request that reaches it, so keep
it bound to `127.0.0.1` and send clients to the proxy's port only.

## Tests

`cargo test` runs the unit tests and `tests/e2e_tests.rs`, which use a fake
upstream and need nothing installed.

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

Every response the proxy generates itself carries the header
`x-iam-analyzer-proxy: rejected`.

| Case | S3 | DynamoDB, SQS (JSON) | SQS (query) |
|---|---|---|---|
| Policies deny | `AccessDenied` 403 | `AccessDeniedException` 400 | `AccessDeniedException` 400 |
| Unknown access key | `InvalidAccessKeyId` 403 | `UnrecognizedClientException` 400 | `InvalidClientTokenId` 403 |
| Bad signature | `SignatureDoesNotMatch` 403 | `UnrecognizedClientException` 400 | `AccessDeniedException` 400 |
| Request not supported by the resolver | `NotImplemented` 501 | `AccessDeniedException` 400 | `AccessDeniedException` 400 |

The access denied message follows the format in the IAM User Guide, for
example `User: arn:aws:iam::123456789012:user/alice is not authorized to
perform: s3:GetObject on resource: arn:aws:s3:::bucket/key because no
identity-based policy allows the s3:GetObject action`.

Sources:

- S3 codes and statuses: <https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html>
- DynamoDB: <https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.Errors.html>
- SQS: <https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/CommonErrors.html>
- Message format: <https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html>
- Wire formats: the Smithy restXml, awsJson1_0 and awsQuery protocol specifications.

Two rows are the proxy's choice, not documented AWS behavior: SQS names no
error code for a signature that does not match, and "not supported by the
resolver" is the proxy failing closed where AWS would process the request.

## Known gaps

- **Policy types.** Identity-based policies, permissions boundaries,
  session policies and the SCP and RCP hierarchies. Resource-based policies,
  VPC endpoint policies and the resource context file are not loaded yet:
  they belong to a resource or an endpoint, not to a caller, and the config
  has no place for them. Without a resource context, RCPs see only what the
  resource ARN shows.
- **Operations.** Only those `iam-analyzer-resolve` supports; see its README.
- **Presigned URLs** (signature in the query string) and **SigV4A** are
  rejected.
- **Upstream signing.** The proxy does not sign requests for the upstream,
  so an upstream that checks signatures against its own keys (AWS Emulator
  with authentication on) rejects them.
- **Temporary credentials.** Session tokens are not modeled.
- **Clock skew.** The request date is not compared with the current time.
- **Streaming uploads.** For `aws-chunked` bodies the header signature is
  verified but the per-chunk signatures are not.
- **Bodies are buffered** in memory up to `max_body_bytes`.
- **HTTP/1.1 only**, and the listener is plain HTTP.
