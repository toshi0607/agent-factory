# Corpus

The corpus commands use local files and linked protobuf descriptors.

## Scenarios

Store one YAML file per scenario at `<dir>/<service>/<slug>.yaml`. The name
must match the path without its extension. Slugs match `[a-z0-9-]{3,60}`.
The `secretmanager` service maps to
`google.cloud.secretmanager.v1.SecretManagerService`.

```yaml
name: secretmanager/add-version-missing-secret
rpc_under_test: AddSecretVersion
cost: free
steps:
  - id: add
    rpc: google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion
    request:
      parent: projects/${PROJECT}/secrets/${RUN}-add-version-missing-secret-a
      payload: {data: aGVsbG8=}
cleanup: []
```

Use a short method name for `rpc_under_test` and include it in `steps`. Each
step calls a unary RPC on the scenario's service. IDs match `[a-z0-9-]+`
and are unique across steps and cleanup. The recorder runs cleanup after steps
and records cleanup errors without treating them as fatal.

Requests use protojson field names and values. String values can contain
`${PROJECT}`, `${RUN}`, `${TEST_MEMBER}`, and
`${steps.<id>.response.<field path>}`. Response paths use proto field names
and zero-based indices, such as `secrets[0].name`. The referenced step must
occur earlier. A missing response or field yields an unresolved variable.

Start secret names with `projects/${PROJECT}/secrets/${RUN}-<slug>-`.
Use `projects/${PROJECT}` as the parent for ListSecrets. Each CreateSecret
in `steps` requires a DeleteSecret in `cleanup` for its composed name.

## Recordings

Store one JSON Lines file per scenario and pass at
`<dir>/<service>/<slug>.jsonl`. The first line has `scenario`,
`scenario_sha256` (SHA-256 of the YAML file bytes), `recorded_at` (RFC 3339
UTC), `pass` (1 or 2), and `modules` (module paths to version strings).

Each remaining line has `id`, `rpc`, and `cleanup: true` for cleanup steps.
An executed step has `request` and either `response` or `error`. The error
has a gRPC `code`, `message`, and a `details` array of protojson Any values.
An unresolved step has `skipped` with the value
`unresolved: <variable>`. Requests and responses use protojson with sorted
object keys. Readers reject unknown fields.

Redaction replaces configured originals in JSON strings. The default
replacements are `example-project`, `123456789012`,
`test-member@example-project.iam.gserviceaccount.com`, and
`recorder@example-project.iam.gserviceaccount.com`. Residual checks are
case-insensitive.

## Commands

```sh
corpus check -scenarios <dir> -policy <file> [-min-per-rpc 7]
corpus split -scenarios <dir> -training-out <dir> -holdout-out <dir>
corpus double -a <pass-1-dir> -b <pass-2-dir> -policy <file>
```

- `check` reports the file count, violations, and per-RPC counts as JSON.
  It checks request types and runs the gateway policy against sample
  substitutions. A denied condition evaluated with response placeholders
  includes that fact in the report. Violations exit 1.
- `split` copies each RPC's first `max(2, ceil(0.3*n))` scenarios by
  ascending SHA-256 of the scenario name into holdout, up to the group size.
  The remaining files go into training. It prints both counts as JSON.
- `double` pairs scenarios and reports the first difference per unstable
  scenario, with at most five field diffs. It counts the matching prefix
  of steps against the longer recording in each pair. The match rate is
  zero when there are no steps. Only tool errors exit 1.

`double` compares responses, gRPC status codes, messages, and details.
Two skipped steps match. Field diffs use proto paths such as
`secrets[0].name` and `labels["key"]`. Repeated elements are order-sensitive.
Opaque values listed in `compare.opaque` must keep a one-to-one mapping
across steps. Opaque timestamps must also keep their relative ordering.
