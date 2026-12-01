# Factory state

When shared state is configured, Cloud Storage holds factory state as objects.

- `stop/flag.json` pauses the factory. A stage with create permission can set
  the flag. Only a human removes it.
- `in-progress/current.json` records the single unit allowed to run.
  The work service account creates it in `start` before creating a session.
  If a record already exists, `start` reports its work ID, run ID, and run attempt.
- `ledger/external-calls/<YYYY-MM>.json` tracks external calls by work ID for
  each UTC month. `gateway reserve` and `gateway settle` write it using the
  stop-flag identity. Reservations count in full until settled. If a job
  crashes, leave its reservation in place. It counts for the rest of that
  month. If settlement runs with a missing or unclean summary, it records the
  full reservation as used.

`start` checks the stop flag before starting work. `collect` checks it before
collecting and while waiting, and asks an active session to stop when the flag
is set. On successful collection or explicit `cleanup`, the work service
account can remove the matching record once the session is gone or settled.
Reflect requires the gate job from the same attempt because that job checks
the stop flag when state is configured. Re-running only failed jobs is refused
by design.
If reflect fails, re-run all jobs to start a new unit of work.

## Recover a stale record

1. Run the recovery workflow in `cleanup` mode with the original run ID. It
   downloads that run's state artifact and cleans up the session and its record.
2. If the artifact is unavailable and you have confirmed the session has
   stopped, use `release` mode with the blocking work ID. This removes the
   record only if it still belongs to that work ID.

As a last resort, a human who has confirmed the session has stopped can delete
`in-progress/current.json` directly.

## Stop triggers and audit logs

- `work-start` sets `auth precheck failed` when Anthropic rejects the token
  exchange or denies the read-only Agents check.
- `external` sets `external denials over threshold` when policy refusals
  exceed the policy limit.
- `external` sets `external reconcile mismatch` when reconciliation reports
  a mismatch (exit 1).
- An operator can set the flag explicitly with `session state stop` and a
  supplied reason and stage.

The check-only gate checks the stop flag before judging. The work gate checks
it after collection and before judging. Recovery in `cleanup` or `release`
mode and the manual `p0-auth-check.yml` workflow run while the flag exists.

The work, check-only, reflect, and external workflows record chained JSON Lines logs in
`audit/<YYYY-MM>/<run_id>-<run_attempt>-<stage>.jsonl`, using the UTC month.
The record job writes this object once and keeps a copy with its receipt as a
workflow artifact. The notification job opens or updates an issue labeled
`factory:stopped` when the flag names the current run and matches its attempt
if recorded. For any other existing flag, it opens an issue only if none is open.

## Corpus objects

- `corpus/<name>/holdout/scenarios/INDEX.json` contains
  `{"files":[{"path":"<service>/<slug>.yaml","sha256":"<hex>"}]}`. The recorder
  workflow reads the index and gets each named object under the same prefix.
- `corpus/<name>/<scenario_set>/recordings/pass-<pass>/<run_id>-<run_attempt>/<service>/<slug>.jsonl`
  contains one redacted scenario recording. The workflow creates each object
  with `ifGenerationMatch=0`.
- `gateway-audit.jsonl` in the same run-attempt directory is the original
  gateway audit that reconciliation read. The workflow creates it with
  `ifGenerationMatch=0` after the recordings.
- `evidence/gateway-audit.jsonl` and `evidence/reconcile.json` in the same
  run-attempt directory are the original gateway audit and the full reconcile
  result. The workflow creates them with `ifGenerationMatch=0` after
  reconciliation on every record run, whatever its outcome, and skips a file
  that does not exist. They are separate from the manifest.
- `MANIFEST.json` in the same run-attempt directory is created last. The
  `objects` array contains each recording's full object name and SHA-256.
  `gateway_audit` contains the audit object's name and SHA-256.
  The `report` field contains the recorder's result, including whether the
  run is incomplete. A missing manifest means the upload is incomplete.
  Re-running the workflow uses the new attempt's directory.
