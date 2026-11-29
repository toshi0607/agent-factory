# Factory reconciliation

Install `poc/caller/factory-reconcile.yml` in the product repository and
replace both `FACTORY_SHA` placeholders with the same factory commit.
Set `reconcile.anchor_commit` to a real commit on product main before the
first run. Set the state and Claude repository variables used by the caller.
`FACTORY_GCP_PROJECT` is optional and enables the Cloud Monitoring heartbeat.

The workflow runs every six hours and can also be started manually.
Scheduled runs skip Claude. Manual runs check it by default.
The workflow provides 14 days of GitHub run metadata to the CLI.
The CLI reads audit objects from the current and previous UTC months.

- Commits after the anchor are checked on main's first-parent history.
  Factory trailers must match a verified reflection record. Other commits
  must stay outside the configured paths. Pushed reflection records must
  point to commits reachable from main.
- Each completed, configured run since the policy cutoff needs a verified
  audit for its attempt and stage. The audit can be in the run's creation
  month or the following month. Runs outside the available audit window
  without a matching audit leave this check `not_checked`.
- The newest completed factory runs, excluding reconciliation, are checked
  for consecutive failures.
- The Claude check uses seven days of unarchived sessions. A verified start
  event or the in-progress record accounts for a session. The grace period
  covers sessions created while the record still has no session ID.

For the in-progress Claude session, the CLI checks age and compares its
model, system prompt, tools, networking mode, and allowed hosts against
the supplied policy and factory checkout. A missing session or comparison
field leaves the applicable check `not_checked`. The record does not
identify the original factory revision, so the supplied revision is used.
The comparison excludes assigned agent and environment IDs,
session resources (file IDs and mounts), and the initial user message.

`result.json` contains the findings, check states, counts, and stop status.
Exit 0 means no findings, exit 1 means a mismatch, and exit 2 means an
operational error. Use the exit code and check states with the report.
A mismatch sets the stop flag. A prior stop flag is kept. An existing open
stop issue receives a comment only when this run sets the flag.

Each run writes its own audit. A repeat upload of the same bytes must be
denied. An allowed overwrite is an operational error. After checks finish
without operational errors, the CLI updates `reconcile/last-run.json`
and writes the configured Cloud Monitoring point for match or mismatch.

A human can acknowledge an unrecorded change or a run of failures by
advancing the anchor or run cutoff in policy and deleting the stop flag.
Keep the anchor within the period covered by audit retention when factory
commits need their reflection records.

Regenerate the action lockfile before running GitHub's lockfile check.
The offline checker uses the already locked action versions for this workflow.
