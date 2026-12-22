# IAM Analyzer

[![CI](https://github.com/smoketurner/iam-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/smoketurner/iam-analyzer/actions/workflows/ci.yml)

Evaluates AWS IAM policies on your machine: whether a request would be allowed, explicitly denied or implicitly denied, and which statement decided. It needs no AWS account or credentials.

Use it as:

- **a command**, `iam-analyzer`, to test policies by hand or in CI
- **a Rust library**, to evaluate policies in your own code
- **a proxy**, `iam-analyzer-proxy`, to enforce IAM policies in front of a local AWS emulator

It evaluates identity-based, resource-based and session policies, permissions boundaries, service and resource control policies (SCPs and RCPs) and VPC endpoint policies, within an account and across accounts.

## Install

Each release has two packages: `iam-analyzer`, the command, and `iam-analyzer-proxy`, the proxy. The commands below install the first.

### macOS (Apple silicon)

```bash
brew install smoketurner/tap/iam-analyzer
```

### Debian and Ubuntu

```bash
curl -fsSL https://packages.smoketurner.com/gpg/smoketurner.asc \
  | gpg --dearmor \
  | sudo tee /usr/share/keyrings/smoketurner-archive-keyring.gpg > /dev/null

echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/smoketurner-archive-keyring.gpg] https://packages.smoketurner.com/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/smoketurner.list > /dev/null

sudo apt-get update && sudo apt-get install -y iam-analyzer
```

### Fedora and RHEL 9 or later

```bash
sudo tee /etc/yum.repos.d/smoketurner.repo << 'EOF'
[smoketurner]
name=Smoke Turner
baseurl=https://packages.smoketurner.com/rpm/$basearch/
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://packages.smoketurner.com/gpg/smoketurner.asc
enabled=1
EOF

sudo dnf install -y iam-analyzer
```

### Other Linux distributions

The [GitHub releases](https://github.com/smoketurner/iam-analyzer/releases) have archives of the static binaries for x86_64 and arm64.

### From source

Needs Rust 1.100.1 or later. The crates are not on crates.io; install from the repository:

```bash
cargo install --git https://github.com/smoketurner/iam-analyzer iam-analyzer
cargo install --git https://github.com/smoketurner/iam-analyzer iam-analyzer-proxy
```

Or build both from a clone, into `target/release/`:

```bash
git clone https://github.com/smoketurner/iam-analyzer.git
cd iam-analyzer
cargo build --release
```

## Test a policy

Save a policy as `policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*" }
  ]
}
```

Ask whether it lets Alice read an object:

```bash
iam-analyzer -a s3:GetObject -r arn:aws:s3:::my-bucket/file.txt \
    -i policy.json \
    -p arn:aws:iam::123456789012:user/alice
```

```
Decision: ALLOW

Reasoning:
  [1] Identity-based Policy (policy.json)
      matches - Effect: Allow
      All statement elements match
        Action: ✓ (Action 's3:GetObject' vs pattern [s3:GetObject])
        Resource: ✓ (Resource 'arn:aws:s3:::my-bucket/file.txt' vs pattern [arn:aws:s3:::my-bucket/*])
```

Always say who is asking, with `-p` or `--principal-context`. Without a principal the request is anonymous, and identity-based policies do not apply.

In a script, use `-o quiet` and the exit code: 0 is allow, 2 explicit deny, 3 implicit deny and 1 an error.

[The `iam-analyzer` README](crates/iam-analyzer/README.md) covers every option, the files that describe tags, MFA, IP addresses and organizations, and the library.

## Enforce policies in front of an emulator

```bash
iam-analyzer-proxy --config proxy.yaml --listen 127.0.0.1:4577
aws --endpoint-url http://127.0.0.1:4577 s3 cp s3://allowed-bucket/file.txt -
```

The proxy forwards what the caller's policies allow and answers the rest with the error AWS would send. It is a testing tool, not a security boundary. [Its README](crates/iam-analyzer-proxy/README.md) has the configuration format.

## How accurate it is

The engine follows the [AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html), and is checked against AWS's recorded answers: real requests, and IAM's policy simulator. [The conformance README](crates/iam-analyzer-conformance/README.md) says what is covered and where the engine is known to differ. RCPs, VPC endpoint policies and SCPs have not been checked with real requests.

## Crates

| Crate | What it is |
|---|---|
| [`iam-analyzer`](crates/iam-analyzer/README.md) | The evaluation library and the command |
| [`iam-analyzer-proxy`](crates/iam-analyzer-proxy/README.md) | The proxy |
| [`iam-analyzer-resolve`](crates/iam-analyzer-resolve/README.md) | Library that turns an AWS HTTP request, of almost any service, into the IAM actions, resource ARNs and condition keys to evaluate |
| [`iam-analyzer-catalog`](crates/iam-analyzer-catalog/README.md) | Generates the catalog of AWS operations the resolver uses. For maintainers |
| [`iam-analyzer-conformance`](crates/iam-analyzer-conformance/README.md) | Records AWS's own decisions and checks the engine against them. For maintainers |

## Examples

After `cargo build --release` in a clone:

- `./examples/demo.sh` runs 14 scenarios, with every policy type.
- [`examples/aws-samples`](examples/aws-samples/README.md) runs policies from AWS's sample repositories.

## Development

```bash
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

`prek install` sets up git hooks ([prek](https://github.com/j178/prek)) that check formatting, scripts and workflows on every commit, and run Clippy, the tests and `cargo deny` on every push. They need `shellcheck`, `shfmt`, `actionlint` and `zizmor` on the `PATH`.

To build the static musl Linux binaries on Linux or macOS, with Docker (use `x86_64-unknown-linux-musl` on an Intel host):

```bash
docker build -f Dockerfile.build --build-arg TARGET=aarch64-unknown-linux-musl --output staging .
```

To release, set `version` under `[workspace.package]` in `Cargo.toml` to the next `YYYY.M.N`, run `cargo check` to update `Cargo.lock`, merge that, and push the tag `vYYYY.M.N` from the merged commit. Running the Release workflow by hand on a branch builds and tests every package and publishes nothing.

[CLAUDE.md](CLAUDE.md) describes the architecture and the rule that every IAM behavior needs an AWS source.

## License

MIT; see [LICENSE](LICENSE). The AWS sample policies in `crates/iam-analyzer/tests/fixtures/aws-samples` have [their own licenses](crates/iam-analyzer/tests/fixtures/aws-samples/README.md).
