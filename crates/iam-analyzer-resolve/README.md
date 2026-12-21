# iam-analyzer-resolve

Turns an AWS wire request into what IAM authorizes: the action(s), the resource ARN(s) and the condition keys the request supplies. The output is what `iam-analyzer`'s `EvaluationEngine` takes as input.

```rust
use iam_analyzer::Partition;
use iam_analyzer_resolve::{Caller, HttpRequest, Method, Resolver};

let request = HttpRequest::new(Method::GET, "s3.us-east-1.amazonaws.com", "/reports/q1.csv?versionId=3")
    .with_header(
        "Authorization",
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, \
         SignedHeaders=host, Signature=00",
    );

let resolved = Resolver::new()
    .resolve(&request, &Caller::new(Partition::Aws, "123456789012"))
    .unwrap();

assert_eq!(resolved.permissions()[0].action(), "s3:GetObjectVersion");
assert_eq!(resolved.permissions()[0].resource().as_str(), "arn:aws:s3:::reports/q1.csv");
```

A request is allowed only if **every** returned permission is allowed.

`HttpRequest` wraps `http::Request<Vec<u8>>`, so a server built on the `http` crate (hyper, axum) converts with `HttpRequest::from(request)`. The body is only read for DynamoDB and SQS; an S3 request can be passed with an empty body.

## Two kinds of mapping

Every result says which kind produced it (`ResolvedRequest::mapping()`).

| | Verified | Derived |
|---|---|---|
| Covers | 39 operations of S3, DynamoDB and SQS | Most operations of every AWS service: about 19,900 of the 20,900 in AWS's models |
| Written | By hand, each part quoted from AWS documentation | Generated from AWS's Smithy models and Service Reference (`data/catalog.json`) |
| Action | The exact set a request needs, including ones that depend on a header or parameter | The one action the Service Reference lists for the operation |
| Resource | Bound from the documented request member | Request members matched to ARN variables **by name**, which is this crate's guess |
| Service condition keys | Set where documented | Not set |

A verified mapping always wins. Derived mappings are on by default; `Resolver::with_derived_mappings(false)` turns them off, and then anything without a verified mapping is `Unsupported`.

### How a derived mapping works

1. **Find the operation** as the service's protocol defines: `X-Amz-Target` (awsJson), the `Action` parameter (awsQuery, ec2Query), the method and path (restJson1, restXml), or the path of an rpcv2Cbor request.
2. **Take the action** the Service Reference lists for it. The Smithy `aws.iam#iamAction` trait is used where the model has one (Lambda `Invoke` is `lambda:InvokeFunction`).
3. **Build the resource.** A request member that holds a whole ARN of one of the action's resource types is used as it is. Otherwise the type's ARN format is filled in: partition and account from the caller, Region from the signature, and the remaining variables from the members matched to them (`${KeyId}` from `KeyId`). A list gives one ARN per entry. A variable no member matches becomes `*`.
4. **Fall back to `*`** when the action has no resource types, or the request names none of them.

It still refuses a request when:

- AWS's data names no single action for the operation (about 1,000 operations), or the service is not in the catalog.
- The request names a resource that cannot be turned into an ARN. `kms:Encrypt` with an alias is the common case: IAM checks the key the alias points to, which the request does not say.
- The operation is a refused variant of a verified one (S3 `DeleteObject` with `versionId`): the verified mapping knows its IAM effect differs, so the derived one must not stand in.
- Two REST operations match the request equally well.

Where a derived mapping can be wrong:

- **The resource ARN**, if a member was matched to the wrong variable or a value has a form the format does not expect. This usually denies too much, which a test shows. It allows too much only where a `Deny` names a specific ARN.
- **Extra actions** a request needs because of a header or parameter are not checked.
- **Conditions on service keys** (`kms:ViaService`, `lambda:FunctionUrlAuthType`) see no value.
- **rpcv2Cbor bodies are not read**, so only operations whose resource does not depend on the input resolve in that protocol.

### Regenerating the catalog

```bash
git clone --depth 1 https://github.com/aws/api-models-aws /tmp/api-models-aws
python3 crates/iam-analyzer-resolve/data/generate.py /tmp/api-models-aws
```

`catalog.json` records the models commit it was built from. Never edit it by hand.

## Fails closed

In a verified mapping, an operation, query parameter or `x-amz-*` header whose IAM effect has not been encoded from an AWS source returns `ResolveError::Unsupported`. It is never resolved as the operation it most resembles. Repeated query parameters are rejected for the same reason.

Signatures are not verified. Only the SigV4 credential scope is read, to find the service, the Region and the access key ID.

## Verified operations

| Service | Protocol | Operations |
|---|---|---|
| Amazon S3 (general purpose buckets, path-style and virtual-hosted-style) | restXml | `ListBuckets`, `ListObjects`, `ListObjectsV2`, `HeadBucket`, `CreateBucket`, `DeleteBucket`, `GetObject`, `HeadObject`, `PutObject`, `DeleteObject` |
| Amazon DynamoDB | awsJson1_0 | `GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `Query`, `Scan`, `DescribeTable`, `DeleteTable`, `ListTables` |
| Amazon SQS | awsJson1_0 and query | 20 of the 23 operations: everything except the three message-move-task operations |

Condition keys returned: `aws:RequestedRegion`, `aws:UserAgent`, `aws:referer`, and for S3 `s3:prefix`, `s3:delimiter`, `s3:max-keys` and `s3:x-amz-acl`.

## Where each mapping comes from

| What | Source |
|---|---|
| Protocol, `X-Amz-Target` service shape, signing name, S3 method/URI/query bindings | Smithy models, <https://github.com/aws/api-models-aws> |
| Which actions an operation can be authorized against, each action's resource types, ARN formats | Service Reference, <https://servicereference.us-east-1.amazonaws.com/> ([documentation](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)) |
| Which of those actions a particular request needs, and which request member fills each ARN variable | The service's API Reference or Developer Guide, quoted with its URL at the implementation |

`tests/aws_data_tests.rs` checks the hand-written tables against extracts of the first two sources in `tests/fixtures/aws/`. `tests/fixtures/aws/refresh.py` regenerates the extracts.

## Finding: Smithy IAM trait coverage

Retrieved 2026-12-20.

**The public Smithy models carry no IAM information for these three services** (63 other services do carry `aws.iam#iamAction`, which the derived mappings use). None of the S3, DynamoDB or SQS models has an `aws.iam#*` trait, an `aws.api#arn` trait or an `aws.api#arnReference` trait. A test (`smithy_models_carry_no_iam_traits`) will fail if that changes.

**The Service Reference fills most of the gap, but not all of it.** It gives operation to `AuthorizedActions`, action to resource types, and resource type to ARN format. It does not give:

1. **Which authorized action a given request needs.** `AuthorizedActions` is every action the operation can be checked against. `GetObject` lists six, including `s3:GetObjectVersion`; only the API Reference says a request with `versionId` needs that one instead of `s3:GetObject`.
2. **Which request member fills an ARN variable.** Nothing links `${TableName}` to the `TableName` member, or `${Account}` and `${QueueName}` to the two path segments of a queue URL.
3. **Which resource type applies** when an action has several, such as `table` and `index` for `dynamodb:Query`.
4. **Which request member supplies a condition key**, such as the `prefix` query parameter for `s3:prefix`.

**Hand-written mapping needed, per service:**

| Service | Hand-written | Cost of widening |
|---|---|---|
| SQS | Two binding rules (queue URL, queue name) and one conditional action (`sqs:TagQueue` on `CreateQueue` with tags). 20 of 23 operations have exactly one authorized action. | Low |
| DynamoDB | One binding rule (`TableName`, as a name or an ARN). | Low for table operations. Batch, transaction and PartiQL operations name tables inside nested members or statement text and each need their own rule. |
| S3 | Each operation needs its API Reference page read: which query parameters and headers change the required actions. | High. 10 of 115 operations are done. The cost is reading and citing documentation per operation, not code. |

**Outcome:** the verified set grows by demand, one cited operation at a time. Everything else goes through a derived mapping, labeled as such.

## Known gaps

These are gaps in the verified mappings. Each returns `Unsupported` unless noted, and is not handed to a derived mapping when it is a variant of a verified operation.

- **DynamoDB `Query` and `Scan` with `IndexName`.** No AWS sentence was found that says whether the request is authorized against the table ARN, the index ARN or both.
- **DynamoDB replication actions.** The Service Reference lists `dynamodb:ReadDataForReplication`, `dynamodb:WriteDataForReplication` and `dynamodb:ReplicateSettings` as authorized actions of some supported operations. AWS does not document which requests need them, so they are **not** modelled: the resolver returns only the same-named action.
- **S3 `HeadObject` and `DeleteObject` with `versionId`.** The API pages do not state the exact permission set.
- **S3 `s3:GetObjectAcl` on `ListObjects` and `ListObjectsV2`.** The Service Reference lists it as an authorized action of both; AWS does not document which requests need it, so it is **not** modelled. The `x-amz-optional-object-attributes` header is rejected.
- **S3 headers not yet classified**, including Object Lock (`x-amz-object-lock-*`), server-side encryption and `x-amz-copy-source` (`CopyObject`).
- **S3 access points, directory buckets, Multi-Region Access Points and Object Lambda.**
- **Default S3 endpoint is `s3.<region>.amazonaws.com` only.** Other endpoints need `Resolver::with_s3_endpoint_host`.
- **SigV4a and unsigned (anonymous) requests.**
- **Repeated keys in a JSON body are not detected.** The last occurrence wins here; a server could choose differently.
