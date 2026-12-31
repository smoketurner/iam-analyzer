# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

IAM Analyzer is a Rust CLI tool and library for evaluating AWS IAM policies. It implements the exact AWS IAM policy evaluation logic, supporting all policy types: SCPs, RCPs, VPC endpoint policies, identity-based policies, resource-based policies, permission boundaries, and session policies.

## Source of Truth: AWS Documentation

Never implement or change IAM behavior from memory. Before changing evaluation logic, a condition-key default, or a validation rule:

1. Fetch the current page on docs.aws.amazon.com and read the governing sentence.
2. Quote it, with its URL, in a comment at the implementation.
3. Pin it with a test in `tests/aws_accuracy_tests.rs` and list the source in that file's header.

If no decisive AWS sentence exists, AWS's recorded decisions in `crates/iam-analyzer-conformance` decide: name the cases in the comment at the implementation and say that it is not AWS documentation. Answers to real requests (`live/`) outrank everything. The policy simulator (`recordings/`) ranks below the documentation and is known to be wrong in places: if it contradicts a decisive AWS sentence or a real answer, follow those and set `known_difference` on the request. With neither a sentence nor a recording, do not change the behavior. The one other exception is where AWS's public documentation is silent by design (the isolated `aws-iso*` partitions): there, AWS-maintained source such as botocore's `partitions.json` or the AWS CDK may be cited, labeled in the comment as not being AWS documentation. Conveniences that are not AWS behavior (e.g. deriving `aws:RequestedRegion` from the resource ARN) must be labeled as assumptions in the code.

## Resolver Rules (`crates/iam-analyzer-resolve`)

The resolver has one path for every service. The `iam-analyzer-catalog` crate builds `data/catalog.json` from AWS's Smithy models, AWS's Service Reference and `data/overrides.json`; `src/identified.rs` resolves every request from that catalog. There are no per-service resolvers and no tiers.

- Facts AWS states only in prose (an action that depends on a header or parameter, the parameter behind a condition key, a request field named differently from its ARN variable) go in `data/overrides.json`, each with the AWS sentence and URL it comes from.
- Never edit `catalog.json` by hand, and never add service-specific Rust: change the generator or `overrides.json` and regenerate.
- A request whose IAM effect is not known (no single action, a rule that refuses it, an undeclared query parameter, a named resource that cannot be turned into an ARN) returns `ResolveError::Unsupported`.
- Pin behaviour in `tests/resolver_tests.rs`.

## Code Style

Model the domain with structs, enums and named types, and put behavior in `impl` blocks on them. Avoid free-standing helper functions: a new helper belongs as a method or associated function on the type it works with (for example `PrincipalArn::is_service_linked_role`, `ConditionOperator::matches`, `BaseOperator::is_negated`). Prefer an enum over matching on strings (`BaseOperator` rather than `"StringEquals"`). Do not use an empty struct as a namespace for functions. Return a named struct rather than a tuple of flags. The only free functions in `src/` are `main` and `cli::run`.

### Public API

Keep what a crate exposes to the others as small as possible. Modules are private and `lib.rs` re-exports the few types other crates use (`iam_analyzer::config` is the one public module, for the file formats). Everything else, including fields and methods of public types, is `pub(crate)` until another crate, the CLI or an integration test needs it. Tests of internals are unit tests, not integration tests or doc examples.

### Lints

Lint levels are set once in `[workspace.lints]` in the root `Cargo.toml`, and every crate inherits them with `[lints] workspace = true`. Code outside tests must not be able to panic: no `unwrap`, `expect`, indexing, slicing or unchecked arithmetic. Return an error, or use `.get()` and `checked_*`/`saturating_*`. Where a lint is wrong, use `#[expect(clippy::..., reason = "...")]`, never `allow`. Import items of our own crates with `use` instead of writing a path of three or more segments. `.clippy.toml` lists the external crates that are exempt, so add each new dependency there.

## Workspace Layout

The repository is a Cargo workspace. Member crates live under `crates/`:

- **`crates/iam-analyzer/`** - the library and CLI. Paths such as `src/eval/` and `tests/fixtures/` elsewhere in this file are relative to this directory.
- **`crates/iam-analyzer-resolve/`** - library that turns an AWS wire request of any service into IAM actions, resource ARNs and condition keys: every service is resolved from one catalog generated from AWS's API models and Service Reference. See its `README.md` for how a request is resolved, where the catalog comes from and the known gaps.
- **`crates/iam-analyzer-catalog/`** - the generator for that catalog, run by hand with `cargo run -p iam-analyzer-catalog -- <clone of aws/api-models-aws>`. Not published.
- **`crates/iam-analyzer-proxy/`** - HTTP proxy that verifies SigV4, resolves and evaluates each request, and forwards it to an AWS-compatible endpoint only when allowed. See its `README.md` for the config format, error responses and known gaps.
- **`crates/iam-analyzer-conformance/`** - compares the engine with AWS's own decisions. `suites/*.json` hold the cases; `record` asks IAM's `SimulateCustomPolicy` (needs AWS credentials) and writes `recordings/*.json`; a test replays them without AWS access, and another sends the `live/` requests through the proxy. `fuzz` asks the simulator random questions, `validate` compares policy validation with IAM Access Analyzer, and `live` sends real requests (only ever run it in a throwaway account, and only when the user names one). Not published. See its `README.md` for how to record and what the simulator cannot answer.

`examples/` (demo scripts and context files) and the shared `target/` directory stay at the repository root.

### Releases

Pushing a `vYYYY.M.N` tag runs `.github/workflows/release.yml`, which calls `reusable-build.yml` to build, sign and attest everything, then publishes a GitHub release, the `.deb` and `.rpm` packages (`packaging/*.yaml`, served by packages.smoketurner.com) and the Homebrew formulas. Linux binaries are static musl builds from `Dockerfile.build`; keep its Rust version the same as `rust-toolchain.toml`. After changing a `uses:` line, run `gh actions-lock` and commit `actions.lock`.

### Dependencies

Every dependency is declared once in the root `Cargo.toml` under `[workspace.dependencies]`, with its version and `default-features = false`. Member crates inherit with `workspace = true` and enable only the features they need. Never put a version in a member crate's `Cargo.toml`, and never enable features in the root.

## Build Commands

```bash
# Build (debug)
cargo build

# Build (release)
cargo build --release

# Run tests
cargo test --workspace

# Run a single test
cargo test test_name

# Run tests with output
cargo test -- --nocapture

# Run the CLI (after building release)
./target/release/iam-analyzer --help
```

## Architecture

### Core Modules

- **`src/eval/`** - Policy evaluation engine (the heart of the project)
  - `engine.rs` - Main `EvaluationEngine` implementing AWS IAM evaluation flow
  - `context.rs` - `RequestContext` builder for constructing evaluation requests
  - `context_bags.rs` - AWS-style context bags for condition key storage
  - `condition_eval.rs` - Condition operator evaluation (`ConditionOperator::matches`)
  - `operand.rs` - The typed values operators compare (`Number`, `Timestamp`, `Boolean`, `IpRange`)
  - `matchers.rs` - Statement matching logic (action, resource, principal)
  - `hierarchy.rs` - SCP/RCP hierarchy evaluation
  - `decision.rs` - `Decision` enum (Allow, ExplicitDeny, ImplicitDeny) and reasoning
  - `variables.rs` - Policy variable resolution (e.g., `${aws:username}`), special characters (`${*}`, `${?}`, `${$}`), and default values (`${aws:PrincipalTag/team, 'default'}`)

- **`src/policy/`** - IAM policy parsing and AST
  - `ast.rs` - Policy document types (Policy, Statement, Effect, PrincipalBlock, etc.)
  - `action.rs` - Action pattern matching
  - `validation.rs` - Policy validation (validates on every load)

- **`src/arn/`** - ARN parsing and pattern matching
  - `arn.rs` - `Arn` struct for parsed ARNs
  - `pattern.rs` - `ArnPattern` for wildcard matching
  - `partition.rs` - `Partition` enum (`aws`, `aws-cn`, `aws-us-gov`, `aws-eusc`, `aws-iso`, `aws-iso-b`, `aws-iso-e`, `aws-iso-f`) and each partition's service principal domains

- **`src/config/`** - File formats, shared by the CLI and other crates
  - `policy_loader.rs` - `PolicyLoader` loads and validates policy files and reports `LoadEvent`s to an observer
  - `organization.rs` - Organization config YAML parsing and SCP/RCP hierarchy building
  - `context_files.rs` - Principal, resource and request context files and the `ContextFile` trait that applies them

- **`src/cli/`** - CLI implementation
  - `args.rs` - Clap argument definitions
  - `mod.rs` - CLI execution, output and context building

### Evaluation Flow

The engine follows AWS IAM evaluation order (see `engine.rs:86`):
1. Check explicit deny in ALL policies
2. Check SCP hierarchy (every level must allow)
3. Check RCP hierarchy (only explicit Deny blocks; RCPFullAWSAccess is always attached)
4. Check VPC endpoint policy
5. Check permission boundaries
6. Check session policies
7. Check identity + resource policies (union for same-account, intersection for cross-account)

### Key Types

- `EvaluationEngine` - Stateless engine that evaluates requests against policies
- `PolicySet` - Collection of all policy types for evaluation
- `RequestContext` - Request details (action, resource, principal, conditions)
- `NamedPolicy` - Policy with its source name for debugging
- `OrganizationHierarchy` - SCP/RCP structure (root → OUs → account)

### Context Bags Architecture

The condition key storage follows AWS's internal "context bags" model. Each bag stores condition keys for a specific scope:

- **`PrincipalContext`** (11 keys) - `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID`, `aws:PrincipalOrgPaths`, `aws:PrincipalTag/*`, `aws:PrincipalType`, `aws:userid`, `aws:username`, `aws:PrincipalIsAWSService`, `aws:PrincipalServiceName`, `aws:PrincipalServiceNamesList`
- **`ResourceContext`** (4 keys) - `aws:ResourceAccount`, `aws:ResourceOrgID`, `aws:ResourceOrgPaths`, `aws:ResourceTag/*`
- **`NetworkContext`** (8 keys) - `aws:SourceIp`, `aws:SourceVpc`, `aws:SourceVpcArn`, `aws:SourceVpce`, `aws:VpcSourceIp`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths`
- **`SessionContext`** (9 keys) - `aws:MultiFactorAuthPresent`, `aws:MultiFactorAuthAge`, `aws:TokenIssueTime`, `aws:SourceIdentity`, `aws:FederatedProvider`, `aws:AssumedRoot`, `aws:ChatbotSourceArn`, `aws:Ec2InstanceSourceVpc`, `aws:Ec2InstanceSourcePrivateIPv4`
- **`RequestBag`** (17 keys) - `aws:RequestTag/*`, `aws:TagKeys`, `aws:CalledVia`, `aws:CalledViaFirst`, `aws:CalledViaLast`, `aws:ViaAWSService`, `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:SourceOrgPaths`, `aws:RequestedRegion`, `aws:SecureTransport`, `aws:CurrentTime`, `aws:EpochTime`, `aws:referer`, `aws:UserAgent`, `aws:IsMcpServiceAction`

The `ConditionValue` enum preserves type semantics:
- `String(String)` - Single string value
- `StringList(Vec<String>)` - Multi-valued keys like `aws:CalledVia`
- `Bool(bool)` - Boolean keys like `aws:SecureTransport`
- `Integer(i64)` - Numeric keys like `aws:MultiFactorAuthAge`
- `DateTime(String)` - ISO 8601 timestamps
- `IpAddress(String)` - IP addresses for validation

Adding a new condition key only requires calling the appropriate builder method (e.g., `.source_ip("10.0.0.1")`), which populates the correct bag. The unified lookup via `RequestContext::get_condition_value()` routes to the appropriate bag based on the key prefix.

### Auto-Detection Features

The `RequestContext` builder automatically detects:
- **Principal account** - Extracted from principal ARN when in standard format
- **Resource account** - Parsed from resource ARN when in standard format
- **Requested region** - Extracted from resource ARN (e.g., `us-west-2` from EC2 ARN)
- **Source account** - Extracted from source ARN when provided
- **Cross-account** - Detected when principal and resource accounts differ
- **Service-linked role** - Detected from principal ARN pattern (`role/aws-service-role/*`)

These auto-detections reduce the number of required CLI flags. Explicit values always override auto-detected ones.

### Output Formats

- `--output text` (default) - Full reasoning chain with all evaluation steps
- `--output summary` - Concise output: decision, policy type, and reason
- `--output json` - Structured JSON for programmatic consumption
- `--output quiet` - Just the decision (ALLOW, EXPLICIT_DENY, IMPLICIT_DENY)

### Condition Operators

`ConditionOperator::matches` in `condition_eval.rs` implements all AWS condition operators:
- String: StringEquals, StringLike, StringNotEquals, etc.
- Numeric: NumericEquals, NumericLessThan, etc.
- Date: DateEquals, DateLessThan, etc.
- IP: IpAddress, NotIpAddress
- ARN: ArnEquals, ArnLike, ArnNotEquals, ArnNotLike
- Set operators: ForAllValues, ForAnyValue
- Modifiers: IfExists

Negated operators (StringNotEquals, NotIpAddress, etc.) use NOR logic for multiple values - all policy values must pass for the condition to match.

### Supported Global Condition Keys (49 keys)

The following AWS global condition keys are supported via `RequestContext` builder methods:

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

Service-specific condition keys (e.g., `iam:PassedToService`, `sts:ExternalId`) can be set via the `custom` section in request context files.

## Context Files

The CLI uses three JSON context files to configure evaluation context:

### Principal Context (`--principal-context`)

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
  "tags": {"Department": "Engineering"}
}
```

### Resource Context (`--resource-context`)

```json
{
  "account": "123456789012",
  "org_id": "o-abc123def4",
  "org_paths": ["o-abc123def4/r-ab12/ou-ab12-11111111/"],
  "tags": {"Environment": "Production"}
}
```

### Request Context (`--request-context`)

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

All fields in context files are optional. Use `--generate-context-template` to see all available fields.

The `--principal-arn` flag is a convenience shorthand for specifying just the principal ARN without a full context file.

## Testing

Tests are in these locations:
- Unit tests in each module (e.g., `engine.rs` has inline tests)
- Integration tests in `tests/integration_tests.rs` using fixtures from `tests/fixtures/`
- AWS-documented behavior in `tests/aws_accuracy_tests.rs`, each test tied to a quoted sentence
- AWS's recorded decisions in `crates/iam-analyzer-conformance`: when changing evaluation behavior, add a case to a suite there and have it recorded. Never write or edit a recording by hand
- Property tests in `src/property_tests.rs`: invariants of the evaluation flow on generated policies and requests (`proptest`). Run more cases with `PROPTEST_CASES=20000 cargo test --release -p iam-analyzer --lib property_tests`. A failure prints a shrunk counter-example; pin a real bug as a named test in `tests/aws_accuracy_tests.rs`

Fixtures are organized by policy type:
- `tests/fixtures/identity/` - Identity-based policies
- `tests/fixtures/resource/` - Resource-based policies (bucket policies, trust policies)
- `tests/fixtures/scp/` - Service Control Policies
- `tests/fixtures/rcp/` - Resource Control Policies
- `tests/fixtures/boundaries/` - Permission boundaries
- `tests/fixtures/session/` - Session policies
- `tests/fixtures/vpc-endpoint/` - VPC endpoint policies
- `tests/fixtures/conditions/` - Condition operator test cases
- `tests/fixtures/organization/` - Organization config YAML files for SCP/RCP hierarchies

## Organization Config Format

SCP and RCP hierarchies can be loaded from a single YAML file using `--organization-config`:

```yaml
# Organization policies configuration
# Represents the path from org root to the principal's account

scp_hierarchy:
  root:                          # Policies at org root (list of paths)
    - path/to/root-scp.json
  ous:                           # OU-level policies (ordered root to account)
    - id: ou-engineering         # Required: OU identifier (for error messages)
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

## Demo Script

`examples/demo.sh` demonstrates various evaluation scenarios. Requires release build first:
```bash
cargo build --release
./examples/demo.sh
```
