# Factory reconciliation

Install `poc/caller/factory-reconcile.yml` in the product repository and
replace both `FACTORY_SHA` placeholders with the same factory commit.
Set `reconcile.anchor_commit` to a real commit on product main before the
first run. Set the state and Claude repository variables used by the caller.
`FACTORY_GCP_PROJECT` is optional and enables the Cloud Monitoring heartbeat.

The workflow runs every six hours and can also be started manually.
Scheduled runs skip Claude. Manual runs check it by default.
The workflow provides 14 days of GitHub run metadata, the listing start
time (`-runs-from`), and a lower bound for the number of runs
(`-runs-total`) to the CLI. GitHub's `created` filter has been observed to
omit recent runs while its `total_count` matched the shortened listing,
so the workflow reads the listing unfiltered, newest first, until a page
is empty or its last row is older than the start of the window. A page
with fewer than 100 rows ends the listing only when the next page is
empty. Runs created while the workflow pages push rows onto the next page,
so a row whose ID an earlier page listed is dropped. The workflow fails
when a row is malformed or the remaining rows are not newest first.
`-runs-total` is the `total_count` of a separate `created`-filtered query,
read before the first page so that runs created during the listing cannot
raise it. It undercounts like that listing, so the CLI uses it as a lower
bound. When `runs_since` is earlier than the
listing start, or fewer runs are listed than `-runs-total`, the run check
is `partial`. The CLI reads audit objects from the current and previous
UTC months, and more months for older trailer commits (below).

- Commits after the anchor are checked on main's first-parent history.
  A commit with `Factory-Work-Id` must match a verified reflection record
  by commit ID, first parent, and `Factory-Patch-Sha256`. For
  [ticket work](ticket-work.md#reflect), the commit must also carry a valid
  `ticket:` task ID, `Ticket-Key`, and `Gate-Patch-Sha256`. Reconcile matches
  the gate patch hash against the same record. Reflect validates the gate
  outputs before committing them. Commits without `Factory-Work-Id` are
  checked against `reconcile.factory_paths`. Pushed reflection records
  must point to commits reachable from main. Commit IDs are compared without
  regard to case. For a trailer commit whose committer time is outside the
  loaded months, the CLI also reads the audit objects of the month the
  commit time names and the following month, up to 12 extra months per
  run. A commit that would need more, or whose time names no valid month,
  is a `commit-without-record` finding.
- A missing record or commit younger than 15 minutes (committer time, or
  the time on the record's audit line) is listed under `deferred` and does
  not set the stop flag. While the listing contains a run of a `work`
  workflow that has not completed (or the listing is incomplete), the limit
  is 60 minutes. Older ones, commits with a future committer time, and
  records more than 15 minutes in the future are findings.
- Runs and failures consider only `workflow_dispatch` and `schedule` runs
  on the product default branch (`-branch`, default `main`).
- Each completed, configured run since the policy cutoff needs a verified
  audit for its stage and any attempt up to its own. The audit can be in
  the run's creation month or the following month. Runs outside the
  available audit window without a matching audit leave this check
  `not_checked`. Unrecorded reconciliation runs are counted in
  `reconcile_runs_without_audit`, and unrecorded `cancelled`, `skipped` or
  `startup_failure` runs in `runs_unrecorded_not_run`. Neither is a finding.
  An unrecorded `cancelled` run makes the run check `partial`, because it
  may have done work before it was cancelled.
- A log whose run is listed under a workflow that does not own its stage
  is the finding `audit-from-wrong-workflow`. A workflow owns its mapped
  stage, and the `work` workflow also owns `reflect`. Session start events
  count only from `work` logs and reflection records only from `reflect`
  logs. A log of a run that is not listed is the finding
  `audit-from-unlisted-run` when Cloud Storage created the object at or
  after the listing start, and its events are not used. Logs created
  earlier, logs of the current run, and all logs when the listing is
  incomplete are accepted.
- The newest completed factory runs, excluding workflows mapped to
  `reconcile`, are checked for consecutive failures. A failed external run
  is not counted and does not break the streak if its verified audit for the
  same attempt records `external=success` and only missing artifacts,
  including the reservation.
- The Claude check uses seven days of unarchived sessions. A verified start
  event or the in-progress record accounts for a session. The grace period
  covers sessions created while the record still has no session ID. The
  in-progress record is read again once before a session is reported.

For the in-progress Claude session, the CLI checks age and compares its
model, system prompt, tools, networking mode, and allowed hosts against
the supplied policy and factory checkout. A missing session or comparison
field leaves the applicable check `not_checked`. The record does not
identify the original factory revision, so the supplied revision is used.
The comparison excludes assigned agent and environment IDs,
session resources (file IDs and mounts), and the initial user message.

`result.json` contains the findings, deferred items, check states, counts,
`complete` (every check `checked` and nothing deferred), and stop status. Exit 0 means no
findings, exit 1 means a mismatch, and exit 2 means an operational error,
with `status` set to `error`. Use the exit code and check states with the
report. A mismatch sets the stop flag. A prior stop flag is kept, and the
`stop_set_by` output names the stage that set it. An existing open stop
issue receives a comment only when this run sets the flag.

Each run writes its own audit. A repeat upload of the same bytes must be
denied. An allowed overwrite is an operational error and sets the stop
flag. After checks finish without operational errors, the CLI updates
`reconcile/last-run.json` and writes the configured Cloud Monitoring point
with status `match`, `mismatch`, or `partial` (no findings, but a check is
`partial` or `not_checked`, as on scheduled runs that skip Claude, or an
item is deferred).

A human can acknowledge an unrecorded change or a run of failures by
advancing the anchor or run cutoff in policy and deleting the stop flag.
Moving `anchor_commit` forward is not needed for correctness. Doing so
regularly keeps the scanned history short and avoids reading extra audit
months, and therefore the 12-month limit, for old trailer commits.

Regenerate the action lockfile before running GitHub's lockfile check.
The offline checker uses the already locked action versions for this workflow.
