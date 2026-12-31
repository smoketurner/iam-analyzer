# iam-analyzer-resolve

Turns an AWS wire request into what IAM authorizes: the action(s), the resource ARN(s) and the condition keys the request supplies. The output is what `iam-analyzer`'s `EvaluationEngine` takes as input.

```rust
use iam_analyzer::Partition;
use iam_analyzer_resolve::{Caller, HttpRequest, Method, Resolver};

let request = HttpRequest::new(Method::GET, "s3.us-east-1.amazonaws.com", "/reports/q1.csv?versionId=3").unwrap()
    .with_header(
        "Authorization",
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, \
         SignedHeaders=host, Signature=00",
    ).unwrap();

let resolved = Resolver::new()
    .resolve(&request, &Caller::new(Partition::Aws, "123456789012"))
    .unwrap();

assert_eq!(resolved.permissions()[0].action(), "s3:GetObjectVersion");
assert_eq!(resolved.permissions()[0].resource().as_str(), "arn:aws:s3:::reports/q1.csv");
```

A request is allowed only if **every** returned permission is allowed.

`HttpRequest` wraps `http::Request<Vec<u8>>`, so a server built on the `http` crate (hyper, axum) converts with `HttpRequest::from(request)`.

## How a request is resolved

Every service goes through the same path, driven by one generated catalog (`data/catalog.json`, built into the crate). It covers about 19,900 of the 20,900 operations in AWS's models.

1. **Find the operation** as the service's protocol defines: `X-Amz-Target` (awsJson), the `Action` parameter (awsQuery, ec2Query), the method, path and query (restJson1, restXml), or the path of an rpcv2Cbor request.
2. **Take the action** the catalog lists for it, then apply the operation's rules: a header or parameter can replace the action (`GetObject` with `versionId` needs `s3:GetObjectVersion`), add one (`PutObject` with `x-amz-tagging` also needs `s3:PutObjectTagging`), or refuse the request.
3. **Build the resource.** A request field that holds a whole ARN of one of the action's resource types is used as it is. Otherwise the type's ARN format is filled in: partition and account from the caller, Region from the signature, and the other variables from the request fields the catalog lists for them. A list gives one ARN per entry. When the action has no resource types, or the request names none, the resource is `*`.
4. **Set condition keys** the catalog lists for the operation (`s3:prefix` from the `prefix` parameter), plus `aws:RequestedRegion`, `aws:UserAgent` and `aws:referer`.

For S3 only, the bucket is first read from the host or the path, so virtual-hosted and path-style requests resolve alike.

A request is refused with `ResolveError::Unsupported` when:

- the service or operation is not in the catalog, or AWS's data names no single action for it (about 1,000 operations);
- an operation's rule refuses it (the list is under [Known gaps](#known-gaps));
- it names a resource that cannot be turned into an ARN. `kms:Encrypt` with an alias is the common case: IAM checks the key the alias points to, which the request does not say;
- it carries a query parameter the operation does not declare, or two REST operations match it equally well.

Signatures are not verified. Only the SigV4 credential scope is read, to find the service, the Region and the access key ID.

## Where the catalog comes from

The `iam-analyzer-catalog` crate builds `catalog.json` from three inputs:

| Input | What it supplies |
|---|---|
| AWS's Smithy models, <https://github.com/aws/api-models-aws> | Each operation's protocol, route and input fields; signing names |
| AWS's Service Reference, <https://servicereference.us-east-1.amazonaws.com/> ([documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)) | The action that authorizes each operation, each action's resource types and their ARN formats |
| `data/overrides.json`, kept by hand | What AWS states only in its documentation: an action that depends on a header or parameter, the parameter behind a condition key, a request field that names the resource differently from the ARN format. Each entry quotes its AWS source. |

The generator pairs each ARN variable with the request field of the same name (`${TableName}` with `TableName`). Where the names differ, an entry in `overrides.json` says which field to use (an SQS queue's account and name come from the `QueueUrl`).

To regenerate:

```bash
git clone --depth 1 https://github.com/aws/api-models-aws /tmp/api-models-aws
cargo run -p iam-analyzer-catalog -- /tmp/api-models-aws
```

The Service Reference is fetched from AWS; `--reference <dir>` reads saved files instead. `catalog.json` records the models commit it was built from, and the generator checks that the resolver can load what it wrote. Change the generator or `overrides.json`, never `catalog.json`. The generator fails if an override names an operation the models do not have, or an action the Service Reference does not list for the operation.

`overrides.json` has entries today for S3 (`ListObjects`, `ListObjectsV2`, `GetObject`, `HeadObject`, `PutObject`, `DeleteObject`, `CreateBucket`), DynamoDB (`Query`, `Scan`) and SQS (the queue binding, `CreateQueue`).

### What the Smithy models say about IAM

The public models carry IAM traits for some services only (S3, DynamoDB and SQS have none), so they cannot be the source of
actions and resources on their own. Counted on 2026-12-31 in all 458 models (20,872
operations), at commit `88ab1a9`:

| Trait | Where it is |
|---|---|
| `aws.iam#iamAction` | 1,859 operations (9%), in 63 models |
| `aws.api#arn` | 434 resources, in 96 models |
| `aws.iam#conditionKeys` | 482 operations and 193 resources, in 62 models |
| `aws.iam#requiredActions` | 76 operations, in 9 models |

That is why the action, resource types and ARN formats come from the Service Reference,
and the models supply the wire format; `iamAction` is used where a model has it. What
neither says is written by hand in `overrides.json`.

## Known gaps

Refused:

- **DynamoDB `Query` and `Scan` with `IndexName`.** No AWS sentence was found that says whether the request is authorized against the table ARN, the index ARN or both.
- **S3 `HeadObject` and `DeleteObject` with `versionId`**, and `PutObject` with Object Lock headers. The API pages do not state the exact permission set.
- **S3 `ListObjects` and `ListObjectsV2` with `x-amz-optional-object-attributes`.** The Service Reference lists `s3:GetObjectAcl` for both; AWS does not document which requests need it.
- **S3 bucket names that are not general purpose buckets**: access point aliases, directory buckets, table buckets, Multi-Region Access Points and Object Lambda.
- **rpcv2Cbor operations whose resource depends on the request body.** The body is not read in that protocol.
- **SigV4a and unsigned (anonymous) requests.**

Resolved, but possibly incomplete:

- **Extra actions.** An operation without an entry in `overrides.json` is checked against its one catalog action only. A header or parameter that needs a further action is not seen, for example S3 server-side encryption headers.
- **Service condition keys** (`kms:ViaService`, `lambda:FunctionUrlAuthType`) are set only where `overrides.json` lists them, which today is four S3 keys.
- **Resource ARNs.** A field paired with the wrong ARN variable, or a value in a form the ARN format does not expect, gives a wrong ARN. An ARN variable with no field becomes `*`.
- **DynamoDB replication actions** that the Service Reference lists for some operations are not checked; AWS does not document which requests need them.
- **Repeated keys in a JSON body are not detected.** The last occurrence wins here; a server could choose differently.
- **Default S3 endpoint is `s3.<region>.amazonaws.com` only.** Other endpoints need `Resolver::with_s3_endpoint_host`.
