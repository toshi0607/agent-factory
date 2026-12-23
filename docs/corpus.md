# Corpus

The corpus commands use local files and linked protobuf descriptors.

## Scenarios

Store one YAML file per scenario at `<dir>/<service>/<slug>.yaml`. A corpus
directory holds at most 1,000 scenario files of up to 64 KiB each. The name
must match the path without its extension. Slugs match `[a-z0-9-]{3,60}`.
The `secretmanager` directory maps to `google.cloud.secretmanager.v1.SecretManagerService`.
The `cloudtasks` directory maps to `google.cloud.tasks.v2.CloudTasks`.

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

Cloud Tasks queue names start with
`projects/${PROJECT}/locations/<location>/queues/${RUN}-<slug>-`. Use a literal
location that Cloud Tasks supports, because the recorder lists every referenced
location after the scenario and a failed list stops the run. Use
`projects/${PROJECT}/locations/<location>` as the parent for CreateQueue and
ListQueues. Include `filter: 'name:${RUN}-'`
and a `page_size` from 1 to 100 for ListQueues. ListTasks takes a queue parent
and also requires an explicit page size from 1 to 100. Each CreateQueue or
UpdateQueue in `steps` requires a DeleteQueue in `cleanup` for the same name.
UpdateQueue can create a missing queue. DeleteQueue removes its tasks as well.

```yaml
name: cloudtasks/create-queue
rpc_under_test: CreateQueue
cost: free
steps:
  - id: create
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: 'projects/${PROJECT}/locations/us-central1'
      queue:
        name: 'projects/${PROJECT}/locations/us-central1/queues/${RUN}-create-queue-a'
        retry_config: {max_attempts: 2, min_backoff: 1s, max_backoff: 4s}
cleanup:
  - id: delete
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request:
      name: 'projects/${PROJECT}/locations/us-central1/queues/${RUN}-create-queue-a'
```

See [Adding a service](adding-a-service.md) for the registry and policy wiring.

### Task deliveries

A Cloud Tasks scenario can create HTTP tasks and check how they are delivered.
Recording sends the tasks to the [receiver](receiver.md). Replay starts the
emulator on a virtual clock and answers its deliveries in the replay process.

```yaml
name: cloudtasks/retry-until-success
rpc_under_test: CreateTask
cost: free
steps:
  - id: queue
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: 'projects/${PROJECT}/locations/us-central1'
      queue:
        name: 'projects/${PROJECT}/locations/us-central1/queues/${RUN}-retry-until-success-q'
        retry_config: {max_attempts: 4, min_backoff: 1s, max_backoff: 2s}
  - id: task
    rpc: google.cloud.tasks.v2.CloudTasks/CreateTask
    request:
      parent: 'projects/${PROJECT}/locations/us-central1/queues/${RUN}-retry-until-success-q'
      task:
        name: 'projects/${PROJECT}/locations/us-central1/queues/${RUN}-retry-until-success-q/tasks/${RUN}-retry-until-success-t'
        schedule_time: '${NOW+1s}'
        http_request: {url: '${RECEIVER}/500.500.200/retried', body: aGVsbG8=}
  - id: deliveries
    rpc: harness/AwaitDeliveries
    request: {count: 3, max_wait: 30s}
cleanup:
  - id: delete
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request:
      name: 'projects/${PROJECT}/locations/us-central1/queues/${RUN}-retry-until-success-q'
```

- `${RECEIVER}` is the receiver address of this run of the scenario. It is
  allowed only in `task.http_request.url`, as `${RECEIVER}/<script>/<label>`.
  The script lists 1 to 10 statuses, one per attempt, from 200, 404, 429, 500,
  and 503, and its last status repeats. Recordings contain `${RECEIVER}` in
  place of the address.
- `${NOW+<duration>}` is allowed only in `task.schedule_time`, up to 10 seconds
  ahead. Recording uses the wall clock and replay the emulator's clock.
- `harness/Sleep {duration}` waits up to 10 seconds. Replay advances the clock.
- `harness/AwaitDeliveries {count, max_wait}` waits until the receiver holds
  `count` requests (1 to 20) or `max_wait` (up to 30 seconds) is over. It
  returns every request received so far, which can be fewer or more than
  `count`, sorted by label and attempt. Recording checks about once a second.
  Replay advances the clock in steps of 250 ms.

Durations use the protojson form, such as `0.25s`. The harness steps go in
`steps`, not in `cleanup`. They never reach Google Cloud and cost no budget.
CreateTask and RunTask count as `tasks-write`.

`corpus check` also requires the following:

- The queue of an HTTP task is created earlier in the scenario, and every create
  or update of it sets `max_attempts` from 1 to 4, `min_backoff` of at least 1
  second, and `max_backoff` of at most 4 seconds. An update whose mask leaves
  `retry_config` alone may omit them.
- The scenario can cause at most 20 deliveries. Each task counts the attempts
  up to the first 200 in its script, or `max_attempts` if that is lower, and
  each RunTask counts as one more.
- A task has a body of at most 8 KiB and at most 8 headers with values of up to
  256 bytes. The harness steps wait at most 60 seconds in total.
- Each request meets the gateway policy, including the
  [bounds on times](external.md#task-deliveries).

In replay, a harness step may take 60 seconds of real time. Beyond that it fails
like a call whose transport failed, and the scenario goes on from there.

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
`UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `CANCELLED`,
`UNAUTHENTICATED`, `INTERNAL`, or `UNKNOWN`, or fails without a gRPC status
from the server, such as at the recorder's own call timeout. A complete pass
can therefore lack a few scenarios. See
[External-call stage](external.md#record-mode) for the tolerance and the
report fields.

Redaction replaces configured originals in JSON strings. The default
replacements are `example-project`, `123456789012`,
`test-member@example-project.iam.gserviceaccount.com`, and
`recorder@example-project.iam.gserviceaccount.com`. The run prefix becomes
`r0` (`recording.ExampleRun`), so secret and queue IDs read `r0-<slug>-…`. Residual
checks are case-insensitive.

## Commands

```sh
corpus check -scenarios <dir> -policy <file> [-min-per-rpc 8]
corpus split -scenarios <dir> -training-out <dir> -holdout-out <dir>
corpus index -dir <holdout-scenario-or-baseline-recording-dir>
corpus double -a <pass-1-dir> -b <pass-2-dir> -policy <file>
corpus mutate -scenarios <training-dir> -policy <file> -out <new-dir> -max <n> \
  -job-write <n> -job-read <n> [-previous <keys-file>] -keys-out <keys-file>
```

- `check` reports the file count, violations, and per-RPC counts as JSON.
  It checks request types and runs the gateway policy against sample
  substitutions. A denied condition evaluated with response placeholders
  includes that fact in the report. When `-min-per-rpc` is positive, each
  RPC also needs at least 5 training and 2 holdout scenarios after `split`;
  a shortfall is a `split` violation. The default of 8 is the smallest
  group that meets both. Counts are per service and method. When two services
  use the same short method name, `per_rpc` uses the full RPC names for those
  methods. Violations exit 1.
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
  of steps against the longer recording in each pair. A scenario with a
  recording in only one pass is unstable and none of its steps match. The
  match rate is
  zero when there are no steps. Only tool errors exit 1.

`double` compares responses, gRPC status codes, messages, and details.
Two skipped steps match. Field diffs use proto paths such as
`secrets[0].name` and `labels["key"]`. Repeated elements are order-sensitive.
Opaque values listed in `compare.opaque` must keep a one-to-one mapping
across steps. Opaque timestamps must also keep their relative ordering.

For the response of `AwaitDeliveries`, `double` and replay compare:

- the number of deliveries, and the label, attempt index, HTTP method, and body
  of each one. The receiver keeps the first 8 KiB of a body
- the set of names among the `X-CloudTasks-*`, `Content-Type`, and `User-Agent`
  headers
- the values of `Content-Type`, `User-Agent`, `X-CloudTasks-QueueName`,
  `X-CloudTasks-TaskRetryCount`, and `X-CloudTasks-TaskExecutionCount`
- the value of `X-CloudTasks-TaskName` when the scenario named the task. An ID
  that the service generated is opaque

They do not compare:

- when a request arrived, the gap between attempts, or the order of requests
  with different labels or attempts. The first delivery arrived 1 to 7 seconds
  after CreateTask, and gaps with a `min_backoff` of 1 second varied from 1.1 to
  2.2 seconds (observed 2026-12-24)
- the value of `X-CloudTasks-TaskETA`. It is not recorded
- any other header, including the `x-test-*` headers that a task may set. The
  receiver does not store them
- whether a body was longer than 8 KiB

The generated ID of an unnamed task is also part of `Task.name` in API
responses, where it is compared exactly. A scenario that creates an unnamed
task is therefore unstable between passes. Name the tasks.

## Mutation

The operators do not change harness steps. Neighbours of a scenario with
deliveries keep them as they are.

`mutate` derives neighbouring scenarios from the training scenarios with the
operators, rules, selection, and naming in
[the mutation catalogue](mutation-catalogue.md). Pass only training
scenarios as `-scenarios`: a neighbour of a holdout scenario would leak
holdout inputs. The command writes at most `-max` (1 to 1,000) scenarios to
`-out/<service>/<slug>.yaml`. `-out` must be new or empty. Every file passes
`check` with the policy, using the sample runtime of `check` and the
shortest and longest project and run IDs the gateway accepts. The command
checks the complete set again before moving it into `-out`.

The budget counts one recording pass. Each scenario costs its step and
cleanup calls in their policy categories plus the recorder's sweep reserve.
The reserve covers 3 reads for each list scope (the project for Secret Manager,
each referenced location for Cloud Tasks) and 1 write per create or upsert
that can leave a resource. Each service needs one `*-read` and one `*-write`
category. `-job-read` and `-job-write` apply to each service's categories
independently. The cost of all input scenarios is subtracted from their own
categories first. The command keeps 10% of each remainder (rounded up) as a
margin.

`-keys-out` receives the lines of `-previous`, then one stable key per chosen
scenario in selection order. Pass that file as `-previous` in the next
round so chosen candidates are not generated again. Stdout gets one JSON
object without request contents: `bases`, `candidates` (operator variants
enumerated), `dropped` (`unchanged_request`, `check_violation`, `oversize`,
`previous_round`, `duplicate_request`, `collapsed_base`, `over_budget`),
`chosen`, `chosen_per_rpc`, `chosen_per_operator`, and `estimated_calls`
per category for one pass of the input and chosen scenarios. A
candidate counts under the first reason that applies, in the order
previous round, oversize, check violation (including the generator's own
cleanup and placeholder rules), and unchanged request. Tool errors, including
a slug hash collision, exit 1 and write nothing.
Slugs beginning with `m-` followed by 12 lowercase hex digits and `-` are counted in `generated_bases_skipped` instead of `bases` and still count toward the budget and slug collision checks.

Generated scenarios are training data only. Add them to the training set
after `split`, and never pass them through `split`, which assigns holdout by
name hash.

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

## Re-recording

Install `poc/caller/factory-rerecord.yml` in the product repository and
replace both `FACTORY_SHA` placeholders with the same factory commit.
Configure `FACTORY_GCP_WIF_PROVIDER`, `FACTORY_GCP_RERECORD_SERVICE_ACCOUNT`,
and `FACTORY_STATE_BUCKET`. Bind the service account to the reusable
workflow `.github/workflows/p0-rerecord.yml`. Under the corpus prefix, grant
it object get on `training/recordings/`, `holdout/recordings/`,
`holdout/scenarios/`, and `holdout/baseline/`, and object create on
`holdout/baseline/`.

1. Dispatch `factory-p0-external` in `record` mode four times, for training
   pass 1, training pass 2, holdout pass 1, and holdout pass 2. Wait for each
   run to publish its `MANIFEST.json`. Note each run's `<run_id>-<run_attempt>`.
2. With no fixer run in flight, dispatch the installed re-recording workflow
   on the product default branch. Supply the four run references, the new
   unused baseline date, and the previous holdout baseline date. Keep fixer
   runs stopped until re-recording finishes.

The workflow reads only recordings listed in the four manifests. It verifies
each SHA-256 and checks the byte count when the manifest includes one.
It rejects a pass whose recorder report is incomplete.

A pass can lack a recording only for scenarios that its recorder abandoned.
The pass must have run as many scenarios as the current set has, and at most
`abandoned` of them can lack a recording. Otherwise the workflow fails, for
example after a refused or invalid scenario or when a scenario was added after
the pass. `corpus fetch-recordings` writes the two counts to `pass.json` next
to the recordings.

A scenario that either pass lacks keeps its previous recording in the new
training or holdout baseline and is counted in `carried_over_count`. The ticket
replay therefore still covers it, and its open ticket closes only if the
emulator now matches that recording. If there is no previous recording, or the
scenario has changed since, the scenario is excluded.

The workflow also excludes scenarios whose passes differ under the
`corpus double` comparison rules, even if the previous baseline had them.
`excluded_count` counts both kinds of exclusion. The workflow fails if either
set has no scenario with a new recording. For
the retained scenarios it compares pass 1 against the old recordings,
using step IDs and a fresh comparison session for each scenario. Steps in
a scenario with no old recording count as new. The counts cover all
scenarios considered and all steps, including cleanup, of the retained
recordings. Steps of carried over recordings count only in `steps`. The training
report also lists excluded scenario names and
changed step IDs and RPCs. The holdout report contains only the mode and
counts.

The workflow publishes the retained holdout pass 1 and the carried over
recordings under
`corpus/<corpus_name>/holdout/baseline/<date>/`, with `INDEX.json` written
last. `corpus publish-baseline` rejects directories with zero recordings.
The workflow replays both the old and new training recordings against the
product emulator and regenerates open `recording-diff` tickets from the
new replay. The old replay can report tool errors, provided it writes
a valid summary with integer step counts. A single product commit replaces
the training recordings with the retained
pass 1 and the carried over recordings, updates the tickets, appends `metrics/rerecord.jsonl`, sets
`corpus/HOLDOUT_BASELINE` to the new date, and saves the training report in
`metrics/rerecord/<YYYY-MM-DD>.json`. The report must be a regular JSON file
of at most 1 MiB with `mode` set to `training`.

Keep the installed re-recording workflow out of `reconcile.workflows`.
Landing requires the default branch to remain at the dispatch commit.
If landing fails after publication, the new bucket prefix can exist while
the product still points to the previous baseline. Baseline objects are
create-only. Use an unused date if starting the workflow again.

## Weekly holdout measurement

Install `poc/caller/factory-holdout.yml` in the product repository and
replace both `FACTORY_SHA` placeholders with the same factory commit.
The workflow reads the date from `corpus/HOLDOUT_BASELINE` at the product
commit. For initial setup without that file, set `FACTORY_HOLDOUT_BASELINE`
to the baseline date in `YYYY-MM-DD` format. Configure `FACTORY_GCP_WIF_PROVIDER`,
`FACTORY_GCP_HOLDOUT_SERVICE_ACCOUNT`, and `FACTORY_STATE_BUCKET` in the
product repository. The caller runs Mondays at 03:17 UTC. A manual run
can set `land` to false to keep the metric out of the product branch.

To seed the first holdout baseline, run `corpus index -dir <baseline-recordings-dir>`
and upload `INDEX.json` and the indexed files under
`corpus/<corpus_name>/holdout/baseline/<id>/`, where `<id>` is the configured
baseline date. Keep the recordings at `<service>/<slug>.jsonl`. The job
also needs `corpus/<corpus_name>/holdout/scenarios/INDEX.json` and the
scenario files it lists. Both downloads use exact object reads and verify
every SHA-256. The workload identity binding is scoped to the reusable
workflow `.github/workflows/p0-holdout.yml`. Its service account needs object
get on `holdout/scenarios/` and `holdout/baseline/` and object create on
`holdout/metrics/` under the corpus prefix.

The build job downloads Go modules before building the emulator and factory
tools in containers with networking disabled. The measurement job
runs the emulator in `emubox` with networking and container logging disabled.
It publishes one JSON line with `time`, `product_commit`, `baseline`,
`scenarios`, `steps`, `matching_steps`, `match_rate`, and `pending_steps` to
the step summary,
the `holdout-metric` artifact, and
`corpus/<corpus_name>/holdout/metrics/<run_id>-<run_attempt>.json` in the
state bucket. The land job validates the line and, when enabled, appends it
to `metrics/holdout.jsonl` on the product's default branch. `pending_steps`
counts steps not evaluated because an earlier step in the same scenario did
not match. Lines written before the field existed omit it and remain valid.

Keep the installed product workflow out of `reconcile.workflows` in the
policy. This workflow writes no audit objects. Reconcile ignores unlisted
workflows and ignores commits without `Factory-Work-Id` outside
`reconcile.factory_paths`.
