# External-call stage

`.github/workflows/p0-external.yml` runs the acceptance check for calls to the
recording project. The caller template is `poc/caller/factory-p0-external.yml`.
It reads the repository variables `FACTORY_GCP_WIF_PROVIDER`,
`FACTORY_GCP_EXT_STATE_SERVICE_ACCOUNT`, `FACTORY_GCP_EXT_RECORD_SERVICE_ACCOUNT`,
`FACTORY_STATE_BUCKET`, `FACTORY_RECORD_PROJECT`, and `FACTORY_RECORD_TEST_MEMBER`.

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
   It reports forwarded calls without a Cloud Audit Logs mapping,
   including Cloud Tasks calls, as mismatches. For unmapped calls and unfinished
   intents, it reports the first audit resource when one is available.
   When these local checks pass, it compares the forwarded calls with Cloud
   Audit Logs entries by the recording service account. The counts must match
   in both directions on two consecutive polls. It then checks that no secret
   with the run prefix remains.
   A mismatch exits 1 and triggers the stop flag. An unclean gateway summary
   without an unfinished intent or an unexpected Cloud Audit Logs entry is
   incomplete (exit 4); its Cloud Audit Logs are still read when the gateway
   record has a time window.
   When no mismatch is known,
   a tool error such as a duplicate final record or out-of-order sequence exits 2,
   and missing Cloud Audit Logs entries after the full wait or leftover secrets
   produce an incomplete result (exit 4).
6. After settlement and reconciliation, the job fails if the gateway exited
   with a nonzero status or had to be killed.

The artifact `p0-external` holds the audit file, summary, client report,
reconcile result, gateway exit status, and both container logs. The job summary
shows fixed status labels and numeric counts.
No step prints the project, service accounts, provider, or bucket.

The recording service account needs read access to the project's Admin
Activity and Data Access logs. Data Access logs for Secret Manager must be
enabled. The account also needs permission to list secrets.
The `factory-external` concurrency group permits one running job per caller
repository. Concurrent runs from other repositories using the same account can
produce unexpected entries.
