# iam-analyzer

Evaluates AWS IAM policies: whether a request is allowed, explicitly denied or implicitly denied, and why. This crate is a command and a library. For installation, see the [main README](../../README.md#install).

## Examples

An identity-based policy:

```bash
iam-analyzer -a s3:GetObject -r arn:aws:s3:::my-bucket/file.txt \
    -i policy.json \
    -p arn:aws:iam::123456789012:user/alice
```

With the SCPs and RCPs of an organization (see [Organization config](#organization-config-format)):

```bash
iam-analyzer -a ec2:RunInstances -r "arn:aws:ec2:us-east-1:123456789012:instance/*" \
    -i policy.json \
    --organization-config org-policies.yaml \
    -p arn:aws:iam::123456789012:user/dev
```

With MFA, where `request-context.json` is `{"session": {"mfa_present": true}}`:

```bash
iam-analyzer -a ec2:TerminateInstances -r arn:aws:ec2:us-east-1:123456789012:instance/i-1 \
    -i policy.json \
    -p arn:aws:iam::123456789012:user/admin \
    --request-context request-context.json
```

A bucket in another account. An S3 ARN has no account ID, so `resource.json` gives it: `{"account": "222222222222"}`.

```bash
iam-analyzer -a s3:GetObject -r arn:aws:s3:::their-bucket/file.txt \
    -i identity.json \
    -R bucket-policy.json \
    -p arn:aws:iam::111111111111:user/alice \
    --resource-context resource.json
```

## Options

`-a` and `-r` are required to evaluate a request. Every policy option can be repeated.

| Option | Meaning |
|---|---|
| `-a`, `--action` | The action, such as `s3:GetObject` |
| `-r`, `--resource` | The resource ARN |
| `-i`, `--identity-policy` | Identity-based policy file |
| `-R`, `--resource-policy` | Resource-based policy file |
| `--permission-boundary` | Permissions boundary file |
| `--session-policy` | Session policy file |
| `--vpc-endpoint-policy` | VPC endpoint policy file |
| `--organization-config` | YAML file with the SCP and RCP hierarchies |
| `-p`, `--principal-arn` | Who makes the request |
| `--principal-context` | JSON file with more about the principal |
| `--resource-context` | JSON file with more about the resource |
| `--request-context` | JSON file with more about the request |
| `--generate-context-template` | Print the three context files with every field |
| `--update-definitions` | Download the service definitions again |
| `--offline` | Make no network requests (`IAM_ANALYZER_OFFLINE`) |
| `-o`, `--output` | `text` (default), `summary`, `json` or `quiet` (`IAM_ANALYZER_OUTPUT`) |
| `--color` | `auto` (default), `always` or `never` (`IAM_ANALYZER_COLOR`) |
| `-v`, `--verbose` | More detail; repeat up to `-vvv` |
| `--completions` | Print a completion script for `bash`, `elvish`, `fish`, `powershell` or `zsh` |

The names in parentheses are environment variables that set the same thing.

Without `-p` or `--principal-context` the request is anonymous: only a resource-based policy with `Principal: "*"` can allow it.

### Output

| `-o` | Prints |
|---|---|
| `text` | The decision and every statement that was considered |
| `summary` | The decision, the policy that decided and the reason |
| `json` | The same as `text`, for programs |
| `quiet` | `ALLOW`, `EXPLICIT_DENY` or `IMPLICIT_DENY` |

| Exit code | Meaning |
|---|---|
| 0 | Allowed, or nothing was evaluated |
| 1 | Error, such as a missing file, an invalid policy or a wrong option |
| 2 | Explicitly denied |
| 3 | Implicitly denied |

### Validation

A policy that IAM would refuse is an error: an unknown element such as a misspelled `Condition`, an unknown condition operator, or a value that is not a number, date or IP range where one is needed. Other problems are warnings, printed to standard error.

Action names and condition keys are also checked against AWS's [service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html). The definitions of the services in use are downloaded once and cached. With `--offline`, a service that is not cached is not checked.

## Context Files

Context files allow you to specify detailed evaluation context in JSON format.

### Principal Context

```json
{
  "arn": "arn:aws:iam::123456789012:user/alice",
  "account": "123456789012",
  "org_id": "o-abc123def4",
  "org_paths": ["o-abc123def4/r-ab12/ou-ab12-11111111/"],
  "userid": "AIDAEXAMPLEUSERID",
  "username": "alice",
  "principal_type": "User",
  "is_aws_service": false,
  "is_management_account": false,
  "tags": {
    "Department": "Engineering",
    "Team": "Platform"
  }
}
```

### Resource Context

```json
{
  "account": "123456789012",
  "org_id": "o-abc123def4",
  "org_paths": ["o-abc123def4/r-ab12/ou-ab12-11111111/"],
  "tags": {
    "Environment": "Production",
    "Classification": "Confidential"
  }
}
```

### Request Context

```json
{
  "network": {
    "source_ip": "192.168.1.100",
    "source_vpc": "vpc-12345678",
    "source_vpce": "vpce-1a2b3c4d"
  },
  "session": {
    "mfa_present": true,
    "mfa_auth_age": 300,
    "source_identity": "alice@example.com"
  },
  "request": {
    "region": "us-east-1",
    "secure_transport": true,
    "via_aws_service": false,
    "called_via": ["athena.amazonaws.com"],
    "tags": {
      "CostCenter": "12345"
    },
    "tag_keys": ["CostCenter", "Project"]
  },
  "custom": {
    "iam:PassedToService": "lambda.amazonaws.com"
  }
}
```

All fields are optional. `--generate-context-template` prints the fields not shown here.

## Organization Config Format

SCP and RCP hierarchies can be loaded from a single YAML file:

```yaml
# Organization policies configuration
# Represents the path from org root to the principal's account

scp_hierarchy:
  root:                          # Policies at org root (list of paths)
    - path/to/root-scp.json
  ous:                           # OU-level policies (ordered root to account)
    - id: ou-engineering         # Required: OU identifier
      name: Engineering          # Optional: Human-readable name
      policies:                  # Required: List of policy file paths
        - path/to/ou-scp.json
  account:                       # Policies attached to the principal's account
    - path/to/account-scp.json

rcp_hierarchy:                   # Same structure for RCPs
  root: []
  ous: []
  account: []
```

Paths are relative to the config file location. AWS SCPs use AND logic between levels (every level must allow) but OR logic within a level (any policy at a level can provide the allow).

## Values taken from the ARNs

These are worked out from the ARNs unless a context file sets them:

- **Principal account:** from the principal's ARN
- **Resource account:** from the resource's ARN, if it has one
- **Requested Region:** from the resource's ARN, if it has one
- **Cross-account request:** the two accounts differ
- **Service-linked role:** from the path in the principal's ARN

## Condition keys

These 49 global condition keys can be set:

<details>
<summary>Click to expand full list</summary>

**Principal (11 keys)**
- `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID`, `aws:PrincipalOrgPaths`
- `aws:PrincipalTag/*`, `aws:PrincipalType`, `aws:PrincipalIsAWSService`
- `aws:PrincipalServiceName`, `aws:PrincipalServiceNamesList`
- `aws:userid`, `aws:username`

**Resource (4 keys)**
- `aws:ResourceAccount`, `aws:ResourceOrgID`, `aws:ResourceOrgPaths`, `aws:ResourceTag/*`

**Network (8 keys)**
- `aws:SourceIp`, `aws:SourceVpc`, `aws:SourceVpcArn`, `aws:SourceVpce`
- `aws:VpcSourceIp`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths`

**Session (9 keys)**
- `aws:MultiFactorAuthPresent`, `aws:MultiFactorAuthAge`
- `aws:TokenIssueTime`, `aws:SourceIdentity`, `aws:FederatedProvider`
- `aws:AssumedRoot`, `aws:ChatbotSourceArn`
- `aws:Ec2InstanceSourceVpc`, `aws:Ec2InstanceSourcePrivateIPv4`

**Request (17 keys)**
- `aws:RequestTag/*`, `aws:TagKeys`, `aws:RequestedRegion`
- `aws:CalledVia`, `aws:CalledViaFirst`, `aws:CalledViaLast`, `aws:ViaAWSService`
- `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:SourceOrgPaths`
- `aws:SecureTransport`, `aws:CurrentTime`, `aws:EpochTime`
- `aws:referer`, `aws:UserAgent`, `aws:IsMcpServiceAction`

</details>

Set any other key, such as `s3:prefix`, in the `custom` section of the request context file.

## How a request is evaluated

1. An explicit deny in any policy denies the request.
2. SCPs must allow it at every level, from the organization root to the account.
3. RCPs block it only with an explicit deny, because `RCPFullAWSAccess` is always attached.
4. A VPC endpoint policy, permissions boundary and session policy must each allow it, if present.
5. In the same account, the identity-based policies **or** the resource-based policy must allow it. Across accounts, both must.

Some cases differ from what the outline suggests:

- **A resource-based policy that names an account** only delegates to it. The caller's identity-based policies must allow the request too.
- **A resource-based policy that names the calling user, the role session or everyone (`*`)** in the same account is not limited by a boundary or session policy.
- **Role trust policies and KMS key policies** must allow the request. An identity-based policy alone is not enough.
- **`NotPrincipal` with `Deny`** exempts a user only if its account is named as well, and a role session only if the account, the role and the session are.
- **A `Deny` with a value that does not fit its operator**, such as a `Bool` of `"maybe"`, denies the request. AWS skips the statement; this is deliberate.

## Library

```rust
use iam_analyzer::config::PolicyLoader;
use iam_analyzer::{Decision, EvaluationEngine, PolicySet, RequestContext};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let policy = PolicyLoader::new().parse(
    "read-reports",
    r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::reports/*"}
        ]
    }"#,
)?;
let policies = PolicySet {
    identity_policies: vec![policy],
    ..Default::default()
};

let request = RequestContext::builder()
    .action("s3:GetObject")
    .resource("arn:aws:s3:::reports/q1.csv")
    .principal_arn("arn:aws:iam::123456789012:user/alice")
    .build()?;

let result = EvaluationEngine::new().evaluate(&request, &policies);
assert_eq!(result.decision, Decision::Allow);
# Ok(())
# }
```

`PolicyLoader` reads a policy from a string or, with `load`, a file, and refuses an invalid one. `result.reasoning` lists the statements considered. For more, run `cargo doc --open -p iam-analyzer`.

As a dependency:

```toml
[dependencies]
iam-analyzer = { git = "https://github.com/smoketurner/iam-analyzer" }
```
