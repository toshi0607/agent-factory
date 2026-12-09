# Corpus

The corpus commands use local files and linked protobuf descriptors.

## Scenarios

Store one YAML file per scenario at `<dir>/<service>/<slug>.yaml`. A corpus
directory holds at most 1,000 scenario files of up to 64 KiB each. The name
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

A recording contains only results that the service returned. The recorder
writes no file for a scenario when a step or cleanup step gets
`UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, or `CANCELLED`, or
fails without a gRPC status from the server, such as at the recorder's own
call timeout. See [External-call stage](external.md#record-mode) for the
report fields.

Redaction replaces configured originals in JSON strings. The default
replacements are `example-project`, `123456789012`,
`test-member@example-project.iam.gserviceaccount.com`, and
`recorder@example-project.iam.gserviceaccount.com`. The run prefix becomes
`r0` (`recording.ExampleRun`), so secret IDs read `r0-<slug>-…`. Residual
checks are case-insensitive.

## Commands

```sh
corpus check -scenarios <dir> -policy <file> [-min-per-rpc 8]
corpus split -scenarios <dir> -training-out <dir> -holdout-out <dir>
corpus index -dir <holdout-scenario-or-baseline-recording-dir>
corpus double -a <pass-1-dir> -b <pass-2-dir> -policy <file>
```

- `check` reports the file count, violations, and per-RPC counts as JSON.
  It checks request types and runs the gateway policy against sample
  substitutions. A denied condition evaluated with response placeholders
  includes that fact in the report. When `-min-per-rpc` is positive, each
  RPC also needs at least 5 training and 2 holdout scenarios after `split`;
  a shortfall is a `split` violation. The default of 8 is the smallest
  group that meets both. Violations exit 1.
- `split` copies each RPC's first `max(2, ceil(0.3*n))` scenarios by
  ascending SHA-256 of the scenario name into holdout, up to the group size.
  The remaining files go into training. It prints both counts as JSON.
- `index` writes `INDEX.json` in the directory for the `fetch-holdout`
  and `fetch-holdout-baseline` commands. A directory can hold up to 1,000
  regular `<service>/<slug>.yaml` files of 64 KiB each or 1,000 regular
  `<service>/<slug>.jsonl` files of 4 MiB each. The index format is the same
  for both and includes the path and SHA-256 of each file. The command
  prints the file count as JSON.
- `double` pairs scenarios and reports the first difference per unstable
  scenario, with at most five field diffs. It counts the matching prefix
  of steps against the longer recording in each pair. The match rate is
  zero when there are no steps. Only tool errors exit 1.

`double` compares responses, gRPC status codes, messages, and details.
Two skipped steps match. Field diffs use proto paths such as
`secrets[0].name` and `labels["key"]`. Repeated elements are order-sensitive.
Opaque values listed in `compare.opaque` must keep a one-to-one mapping
across steps. Opaque timestamps must also keep their relative ordering.

## Operator procedure

The operator uses their own credentials for these steps. The workflow
accounts cannot list or overwrite corpus objects. Replace each `<...>`
placeholder.

1. Split the full scenario set and check it.

   ```sh
   corpus check -scenarios <all-scenarios> -policy policy/google-cloud-emulator.yaml
   corpus split -scenarios <all-scenarios> -training-out <training-dir> -holdout-out <holdout-dir>
   ```

   Commit `<training-dir>` to the caller repository as `corpus/scenarios`.
   Keep `<holdout-dir>` out of every repository.
2. Index the holdout set.

   ```sh
   corpus index -dir <holdout-dir>
   ```

3. Upload the holdout files and the index to the corpus prefix. The index
   must land at `corpus/<corpus_name>/holdout/scenarios/INDEX.json` and each
   scenario at `corpus/<corpus_name>/holdout/scenarios/<service>/<slug>.yaml`.
   List the prefix afterwards to confirm the layout.

   ```sh
   gcloud storage cp --recursive <holdout-dir>/* \
     gs://<bucket>/corpus/<corpus_name>/holdout/scenarios/
   ```

4. After both record passes, read each run's manifest. Its `report` shows
   whether the run was incomplete.

   ```sh
   gcloud storage cat \
     gs://<bucket>/corpus/<corpus_name>/<scenario_set>/recordings/pass-<pass>/<run_id>-<run_attempt>/MANIFEST.json
   ```

5. Download only the service directories of each pass. `double` and
   `replay` read every `.jsonl` file under their directories, so leave
   `gateway-audit.jsonl` and `MANIFEST.json` out.

   ```sh
   mkdir -p <recordings>/pass-<pass>
   gcloud storage cp --recursive \
     gs://<bucket>/corpus/<corpus_name>/<scenario_set>/recordings/pass-<pass>/<run_id>-<run_attempt>/secretmanager \
     <recordings>/pass-<pass>/
   ```

   Each file must end up at `<recordings>/pass-<pass>/secretmanager/<slug>.jsonl`.
   `double` and `replay` reject files at any other depth.

6. Compare the passes, then replay. Run holdout replay only where the
   requirements in [Replay](replay.md#holdout-isolation) hold.

   ```sh
   corpus double -a <recordings>/pass-1 -b <recordings>/pass-2 -policy policy/google-cloud-emulator.yaml
   replay -scenarios <holdout-dir> -recordings <recordings>/pass-2 \
     -policy policy/google-cloud-emulator.yaml -emulator <binary> -mode holdout
   ```

## Weekly holdout measurement

Install `poc/caller/factory-holdout.yml` in the product repository and
replace both `FACTORY_SHA` placeholders with the same factory commit.
Set `FACTORY_HOLDOUT_BASELINE` to the recording baseline date in
`YYYY-MM-DD` format. Configure `FACTORY_GCP_WIF_PROVIDER`,
`FACTORY_GCP_HOLDOUT_SERVICE_ACCOUNT`, and `FACTORY_STATE_BUCKET` in the
product repository. The caller runs Mondays at 03:17 UTC. A manual run
can set `land` to false to keep the metric out of the product branch.

The operator runs `corpus index -dir <baseline-recordings-dir>` and uploads
`INDEX.json` and the indexed files under
`corpus/<corpus_name>/holdout/baseline/<id>/`, where `<id>` is the configured
baseline date. Keep the recordings at `<service>/<slug>.jsonl`. The job
also needs `corpus/<corpus_name>/holdout/scenarios/INDEX.json` and the
scenario files it lists. Both downloads use exact object reads and verify
every SHA-256. The workload identity binding is scoped to the reusable
workflow `.github/workflows/p0-holdout.yml`. Its service account needs object
get on `holdout/scenarios/` and `holdout/baseline/` and object create on
`holdout/metrics/` under the corpus prefix.

The build job prepares the emulator and factory tools. The measurement job
runs the emulator in `emubox` with networking and container logging disabled.
It publishes one JSON line with `time`, `product_commit`, `baseline`,
`scenarios`, `steps`, `matching_steps`, and `match_rate` to the step summary,
the `holdout-metric` artifact, and
`corpus/<corpus_name>/holdout/metrics/<run_id>-<run_attempt>.json` in the
state bucket. The land job validates the line and, when enabled, appends it
to `metrics/holdout.jsonl` on the product's default branch.

Keep the installed product workflow out of `reconcile.workflows` in the
policy. This workflow writes no audit objects. Reconcile ignores unlisted
workflows and ignores commits without `Factory-Work-Id` outside
`reconcile.factory_paths`.
