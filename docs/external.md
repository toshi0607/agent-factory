# External-call stage

`.github/workflows/p0-external.yml` runs the acceptance check or records corpus
scenarios against the recording project. The caller template is `poc/caller/factory-p0-external.yml`.
It reads the repository variables `FACTORY_GCP_WIF_PROVIDER`,
`FACTORY_GCP_EXT_STATE_SERVICE_ACCOUNT`, `FACTORY_GCP_EXT_RECORD_SERVICE_ACCOUNT`,
`FACTORY_STATE_BUCKET`, `FACTORY_RECORD_PROJECT`, `FACTORY_RECORD_PROJECT_NUMBER`,
and `FACTORY_RECORD_TEST_MEMBER`. `FACTORY_RECEIVER_URL` is optional. It holds
the address of the [delivery receiver](receiver.md) as `https://<host>`, with no
port or path. The workflow masks it in logs and passes it only to the gateway.

## Acceptance mode

`mode: acceptance` is the default.

1. `gateway reserve` records the job's call counts from the policy's
   `job_calls` in the monthly ledger. If the monthly budget is exhausted
   (exit 5), the job writes a notice and ends successfully without starting
   any container.
2. The gateway container starts on the default bridge and joins an internal
   network with the alias `gateway`. It is the only container that receives
   the OIDC request variables and the service-account settings.
3. `extclient` runs in a second container attached only to the internal
   network, with no runner environment and only its own binary mounted
   read-only. It checks its isolation and then sends a fixed list of allowed
   and refused calls (`cmd/extclient`). It prints one JSON report. The job
   gives the client five minutes and captures at most 1 MiB of stdout.
4. The gateway is stopped with SIGTERM so it writes its summary.
   `gateway settle` then records the calls that were forwarded.
5. `gateway reconcile -summary <file>` requires a clean shutdown, no audit
   error, a work ID, and a final record for each intent.
   It reports forwarded calls without a Cloud Audit Logs mapping as mismatches.
   For unmapped calls and unfinished
   intents, it reports the first audit resource when one is available.
   When these local checks pass, it compares the forwarded calls with Cloud
   Audit Logs entries by the recording service account. The counts must match
   in both directions on two consecutive polls. When every forwarded call is
   one that Cloud Audit Logs may omit, it polls for the full `-wait` before
   concluding, so a call from outside the gateway can still appear. It then
   checks for leftover resources with the run prefix. When the audit or logs
   include Cloud Tasks calls, it also checks queues across the project's Cloud
   Tasks locations.
   A mismatch exits 1 and triggers the stop flag. An unclean gateway summary
   without an unfinished intent or an unexpected Cloud Audit Logs entry is
   incomplete (exit 4); its Cloud Audit Logs are still read when the gateway
   record has a time window.
   When no mismatch is known,
   a tool error such as a duplicate final record or out-of-order sequence exits 2,
   and missing Cloud Audit Logs entries after the full wait or leftover resources
   produce an incomplete result (exit 4).
6. After settlement and reconciliation, the job fails if the gateway exited
   with a nonzero status or had to be killed.

In acceptance mode, the artifact `p0-external` holds the audit file, summary, client report,
reconcile result, gateway exit status, and both container logs. The job summary
shows fixed status labels and numeric counts.
No step prints the project, service accounts, provider, or bucket.

The recording service account needs read access to the project's Admin
Activity and Data Access logs. Enable Data Access logs for Secret Manager and
for Cloud Tasks when recording Cloud Tasks scenarios. The account needs
permission to list secrets and, for Cloud Tasks reconciliation, list locations
and queues. The log query covers both service hosts.
The `factory-external` concurrency group permits one running job per caller
repository. Concurrent runs from other repositories using the same account can
produce unexpected entries.

## Record mode

Set `mode: record`, `scenario_set: training|holdout`, `pass: 1|2`, and
`corpus_name` (1–40 lowercase letters, digits, or hyphens). Training scenarios
come from a sparse checkout of `corpus/scenarios` at the caller's run SHA. The
runner supplies the Git credential only for the checkout commands. For holdout,
the runner uses the ext-state account to read `INDEX.json` and the files it
names under `corpus/<corpus_name>/holdout/scenarios/`. It checks each SHA-256
and accepts at most 1,000 files of up to 64 KiB each. The runner validates either
set with `corpus check -min-per-rpc 0` before starting the gateway. It reports the
violation count.

`gateway reserve -job-budget record_job_calls -scenarios <dir>` selects the
categories of the services in the scenario set. It reserves 1,200 reads and
1,200 writes per represented service. The monthly limits are 12,000 reads
and 12,000 writes for Secret Manager and 6,000 reads and 6,000 writes for
Cloud Tasks. If the monthly budget is exhausted, record mode skips recording
and fails the workflow after the audit job finishes. The audit still records
`external=success`, so the budget skip does not set the stop flag.

The recorder runs for at most 25 minutes on the same internal network as the
acceptance client. It reads the reservation, scenarios, and policy from
read-only mounts and writes redacted JSON Lines to its output directory. It
uses the recorder account name to redact identifiers. Each scenario ends with
its cleanup and a sweep through the gateway for resources with the run prefix.
The recorder sweeps the project for secrets and the scenario's referenced
locations for queues. It follows page tokens and checks each returned ID's
prefix before deleting it. Deleting a queue removes its tasks as well.

The recorder counts calls by policy category. Before it starts a scenario,
the remaining reservation must cover every step and cleanup call, two list
calls per scope (before and after sweep deletes), one extra list per scope in
case cancellation interrupts the sweep, and one delete per CreateSecret,
CreateQueue, or UpdateQueue call.
Otherwise the run stops as incomplete without starting that scenario. A
gateway budget refusal, any other gateway refusal that is not a policy denial,
or a sweep that cannot verify an empty prefix also ends the run as incomplete.
On SIGTERM, the recorder runs the current scenario's remaining cleanup and
its sweep with a fresh 60-second limit, then exits. The workflow allows 75
seconds after SIGTERM before it kills the container.

### Task deliveries

The policy allows CreateTask only for an HTTP target on the receiver. The gateway
takes the receiver address from `FACTORY_RECEIVER_URL`, because the policy file
is public. Without the variable it refuses every HTTP target. A task must also
meet these conditions:

- its URL is `<receiver>/r/<run prefix>/<64 hex digits>/<script>/<label>`, and
  the script is 1 to 10 statuses from 200, 404, 429, 500, and 503, separated by
  dots
- it has no OIDC token, OAuth token, or App Engine target
- its body has at most 8,192 bytes
- it has at most 8 headers, each `Content-Type` or starting with `X-Test-`, with
  a value of at most 256 bytes
- `schedule_time` is unset, or at most 1 hour before and 10 seconds after the
  gateway's clock
- `dispatch_deadline` is unset, or above zero and at most 30 seconds

The gateway also refuses a Timestamp or Duration that a condition reads, such as
these two and the queue's retry backoffs, when it is outside the range of its
protobuf type. Its bound would otherwise be checked on a different value.

The recorder has no route to the receiver. For each scenario that uses it, the
recorder generates a random key and sends it to the gateway in a
`factory.harness.v1.ReceiverLog` call. The gateway derives the log's address from
the key, its own run prefix, and the configured host, and sends a GET or a
DELETE there. No Google credential goes with the request. These calls are in the
gateway audit, without the key or its hash, and in `receiver_calls` of the
summary. They use no budget and reconciliation ignores them. One gateway run
sends at most 2,000 of them, reads and deletions together. Further calls are
refused with the rule `receiver-budget`, which the audit records. AwaitDeliveries
reads about once a second, so a record job whose scenarios wait long can reach
this limit. A refused read ends the scenario, whose cleanup and sweep still run.
Later scenarios that use the receiver are refused before they create anything,
and the others continue.

The first read happens before the scenario's first call. If it fails, the
scenario is not recorded and nothing is created. After the cleanup and the sweep,
the recorder deletes the log. A failed deletion does not fail the scenario. It is
counted in `receiver_logs_left` of the recorder report, and the receiver deletes
the log itself after an hour. The holdout artifact does not include this count.

Reconciliation has two limits here:

- CreateTask leaves no Cloud Audit Logs entry, so a CreateTask call made outside
  the gateway is not detected. The arrivals are not compared with the forwarded
  CreateTask calls either, because that would require the gateway evidence to
  hold receiver data.
- The RunTask mapping assumes a Data Access entry with the full task name. No
  RunTask entry has been observed yet.

The recorder report has these lists. Each entry names the scenario and step.

- `refused`: gateway refusals, with the refusal reason.
- `transient`: steps that got `UNAVAILABLE`, `DEADLINE_EXCEEDED`,
  `RESOURCE_EXHAUSTED`, `CANCELLED`, `UNAUTHENTICATED`, `INTERNAL`, or
  `UNKNOWN`, or no gRPC status from the server, with the code only. The
  scenario is abandoned: its cleanup and sweep still run, it is not recorded,
  and later scenarios still run.
- `invalid`: scenarios whose request or result could not be encoded, with a
  fixed reason. Only that scenario is skipped, and the run is not marked
  incomplete.

`abandoned` is the number of scenarios whose first failure is in `transient`,
which can list several steps of one scenario. A scenario that was refused or
invalid first is not counted, even if its cleanup is in `transient`. The run tolerates 3 abandoned scenarios, or 2% of the
loaded scenarios rounded down if that is more, but never all of them. One more
makes it incomplete, and so does a run that records no scenario at all.

A tolerated status is the result of the gateway's call to the service, but it
does not prove that the service answered. The gateway's own gRPC client also
creates `RESOURCE_EXHAUSTED` for a response over 4 MiB, `UNAVAILABLE` for a DNS
or TLS failure, `DEADLINE_EXCEEDED` at its 30-second limit, and `INTERNAL` for a
codec error. The recorder cannot tell these from the service's own statuses, so
the tolerance is the only bound on them. A single scenario makes the run
incomplete when:

- no gRPC status was received, so the gateway or the connection to it failed
- the code is `UNAUTHENTICATED`, which points to the gateway's credential,
  because the recorder sends none
- the receiver log could not be read

Reconciliation and publication use the original gateway audit. The artifact
holds `audit-digest.json` with the SHA-256 and line count of that original,
and the stage's audit event records this hash as `audit_sha256`. For training,
the artifact also holds the gateway audit and reconciliation result without
resource names or their digests. For holdout, it holds no per-call audit or reconciliation
detail: `reconcile.json` has only the outcome and numeric counts. The holdout
recorder report contains counts only in the artifact, and the job summary
contains counts for both scenario sets, including `abandoned`. Holdout scenarios and recordings stay
out of workflow artifacts. Training recordings are staged for the artifact
after reconciliation and the residual check.

Whatever the reconcile outcome, including a mismatch, a nonzero residual
count, or a missing recorder report, the runner then creates the original
gateway audit and the full reconcile result in the state bucket as
`evidence/gateway-audit.jsonl` and `evidence/reconcile.json` under the
run-attempt recording directory. It skips a file that does not exist, such as
the result of a reconcile tool error, and prints only fixed status lines.

A reconcile mismatch or a nonzero residual count blocks publication. When
the runner has both a valid recorder report and a `match` or `incomplete`
reconcile result, it creates the recording objects and the original gateway
audit, then writes the manifest last.
The manifest's recorder report identifies incomplete runs even when every
produced recording was uploaded successfully. See [Factory state](state.md)
for the object layout.

Google documents that `TestIamPermissions` on both services and Cloud Tasks
`CreateTask` produce no Cloud Audit Logs entry. Calls the service rejects with `INVALID_ARGUMENT`
or `ABORTED` were mostly absent from the logs (observed 2026-12-01 and 2026-12-02).
Cloud Tasks `GetIamPolicy` and `SetIamPolicy` calls that answered `NOT_FOUND`
left no entry (observed 2026-12-24). A Cloud Tasks call that answered
`PERMISSION_DENIED` left none either (one call, observed 2026-12-24), and the
rule assumes the same for every Cloud Tasks method. Reconciliation accepts
the absence of these entries and reports their number as `unlogged_optional`;
an entry that is logged must still match a forwarded call.

Cloud Tasks logs `CreateQueue` on the location. It logs `UpdateQueue` on the
queue, or on the location when the call creates the queue (observed
2026-12-24). For an `UpdateQueue` entry on a location, reconciliation reads the
queue from `protoPayload.request.queue.name`, applies the project number
substitution to it, and compares that name like any other logged resource. If
the name is absent, malformed, or in another location, the entry stays on the
location and is reported as unexpected.

The gateway audit
shortens resource names to 200 bytes in `resources` and records the SHA-256
of each full name in the parallel `resource_sha256` list. Reconciliation
compares a logged resource name by the SHA-256 of the full name, after the
project number substitution and per-method normalisation. It compares
shortened names only for audit records written before `resource_sha256`
existed. Reports show the shortened names.
[Secret Manager audit logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging#methods_that_dont_produce_audit_logs)
[Cloud Tasks audit logging](https://docs.cloud.google.com/tasks/docs/audit-logging#methods-that-dont-produce-audit-logs)

### State bucket IAM for recording

Add these prefix-conditioned permissions to the ext-state service account
on the state bucket. Use `resource.name.startsWith(...)` with the object
name prefix in the table. The get grant covers both `INDEX.json` and its
referenced scenario files.

| Permission | IAM resource name prefix |
| --- | --- |
| `storage.objects.create` | `projects/_/buckets/<bucket>/objects/corpus/<corpus_name>/training/recordings/` |
| `storage.objects.create` | `projects/_/buckets/<bucket>/objects/corpus/<corpus_name>/holdout/recordings/` |
| `storage.objects.get` | `projects/_/buckets/<bucket>/objects/corpus/<corpus_name>/holdout/scenarios/` |

The existing ledger, stop flag, and audit permissions still apply. Corpus
access uses no `storage.objects.list`, delete, or overwrite permission.
