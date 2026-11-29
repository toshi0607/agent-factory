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
   and refused calls (`cmd/extclient`). It prints one JSON report.
4. The gateway is stopped with SIGTERM so it writes its summary.
   `gateway settle` then records the calls that were forwarded.
5. `gateway reconcile` compares the forwarded Secret Manager calls in the
   audit file with Cloud Audit Logs entries by the recording service account.
   Each side must have every entry of the other. It then checks that no
   secret with the run prefix remains. Exit 1 means a mismatch or a leftover,
   and exit 2 means an error.

The artifact `p0-external` holds the audit file, summary, client report,
reconcile result, and both container logs. The job summary shows counts only.
No step prints the project, service accounts, provider, or bucket.

The recording service account needs read access to the project's Admin
Activity and Data Access logs. Data Access logs for Secret Manager must be
enabled. The account also needs permission to list secrets.
Run one job at a time: entries from a concurrent run by the same account
appear as unexpected entries.
