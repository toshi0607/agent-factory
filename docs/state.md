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
