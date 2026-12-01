# Replay

```sh
replay -scenarios <dir> -recordings <dir> -policy <file> \
  -emulator <binary> -mode training|holdout \
  [-issues <dir>] [-corpus-commit <sha>] [-out <metrics.json>]
```

See [Corpus](corpus.md) for the YAML and JSONL layouts. Replay pairs each
recording with its same-name scenario, checks the SHA-256 of the YAML bytes,
and processes the pairs in scenario name order. `-policy` supplies the
`compare.opaque` rules.

Each scenario starts a fresh emulator with `-addr 127.0.0.1:0`. Its
environment contains only `PATH` and a new temporary directory as `HOME` and
`TMPDIR`. The emulator runs in its own process group.
Replay waits up to 5 seconds for `google-cloud-emulator listening on <addr>`
on stdout, then uses insecure gRPC to the announced port on `127.0.0.1`.
Calls have a 10-second limit. Local transport failures produce `UNAVAILABLE`.
At the end of the scenario, replay sends SIGTERM to the process group, sends
SIGKILL after 5 seconds if the emulator is still running, then sends SIGKILL
to the group to end any remaining child processes. It removes the temporary
directory.

On SIGINT or SIGTERM, replay stops the current emulator, skips the remaining
scenarios, and counts the interruption as a tool error. It does not score the
interrupted step.

### Holdout isolation

Replay does not sandbox the emulator. The emulator runs as the same user and
could read any file that user can read. For `-mode holdout`, the caller must
run replay where the emulator process cannot read the recordings directory
or any credentials, such as cloud credentials, Git credentials, and tokens
in files outside the temporary directory. Meeting this requirement is the
caller's responsibility.

Requests come from the scenario templates. Replay uses the recording
redaction constants for fixed variables and earlier emulator responses for
step references. An unresolved reference produces a skipped outcome.

## Metrics

Replay writes one JSON object to stdout or to `-out`. Both modes include
`mode`, `scenarios`, `steps`, `matching_steps`, and `match_rate`. Counts cover
validated scenario/recording pairs. The match rate divides matching steps
by all non-cleanup steps, including pending steps. An empty run has rate 0.

Replay executes every step and then cleanup. It scores the matching prefix
before the first non-cleanup difference and marks the remaining non-cleanup
steps as pending. Cleanup contributes no scores or tickets.

- Training also emits `pending_steps`, `per_rpc` (steps and matching steps
  grouped by `rpc_under_test`), `tickets` (`open`, `by_kind`, `stale`), and
  `tool_errors` (diagnostic strings).
- Holdout emits only the five shared fields. On tool errors, stderr contains
  only the error count. Otherwise stderr is empty. `-issues` is invalid in
  holdout mode.

## Tickets

In training, `-issues` enables ticket writes under `<dir>/open/`.
`-corpus-commit` records the source corpus SHA and defaults to `unknown`.
Every diff on the failing step contributes a key of the form
`<service>|<short RPC>|<baseline outcome>-><emulator outcome>|<path>`.
Outcomes use `OK`, gRPC code names, or `SKIPPED` for unresolved steps.
Indices and map keys become `[]`. Outcome diffs use an empty path.

The filename is `<service>-<rpc-kebab>-<first 10 hex of sha256(key)>.md`.
YAML front matter contains `key`, `origin: recording-diff`, `kind`, `service`,
`rpc` (full method), `path`, `corpus_commit`, and `scenarios` (name and step
pairs sorted by name then step). Kinds are `unimplemented`, `code-mismatch`,
`field-mismatch`, `field-missing`, `field-extra`, `order`, `message-mismatch`,
and `opaque`.

The **Baseline** and **Emulator** sections use the first occurrence for each
key. Each excerpt is limited to 2048 bytes and shows the outcome, the error
including details, or the protojson field value. Opaque violations use fixed
text. Emulator field excerpts omit opaque values.

Replay overwrites current tickets and reports stale keys from existing open
tickets kept on disk. An unreadable or malformed open ticket is a tool error.
The `closed/` directory is outside this workflow.

## Exit codes

- `0` — replay completed, regardless of match rate.
- `1` — invalid command-line usage.
- `2` — one or more tool errors.
