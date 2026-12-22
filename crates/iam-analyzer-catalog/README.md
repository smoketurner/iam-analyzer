# iam-analyzer-catalog

Generates `catalog.json`, the list of AWS operations that [`iam-analyzer-resolve`](../iam-analyzer-resolve/README.md) uses to turn a request into IAM actions, resource ARNs and condition keys. Run it by hand when AWS adds or changes operations. You do not need it to use the other crates, and it is not published.

## Usage

```bash
git clone --depth 1 https://github.com/aws/api-models-aws /tmp/api-models-aws
cargo run -p iam-analyzer-catalog -- /tmp/api-models-aws
cargo test -p iam-analyzer-resolve
```

This writes `crates/iam-analyzer-resolve/data/catalog.json` and prints how many operations it covers. Commit the new file. It needs no AWS credentials.

| Option | Meaning |
|---|---|
| `<MODELS>` | A clone of <https://github.com/aws/api-models-aws> |
| `--reference <DIR>` | Read saved Service Reference files, named `<prefix>.json`, instead of downloading them |
| `--data <DIR>` | The directory with `overrides.json`, where `catalog.json` is written. By default the resolver's `data` directory |

## Changing the catalog

Never edit `catalog.json`. What AWS states only in its documentation goes in [`overrides.json`](../iam-analyzer-resolve/data/overrides.json), with the AWS sentence and URL it comes from; then run the generator again. It fails if an entry names an operation or action that AWS's data does not have, or if the resolver cannot read the result.

[The resolver's README](../iam-analyzer-resolve/README.md#where-the-catalog-comes-from) explains the inputs and how they are combined.
