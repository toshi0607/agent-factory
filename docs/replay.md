# Replay

```sh
replay -scenarios <dir> -recordings <dir> -policy <file> \
  -emulator <binary> -mode training|holdout \
  [-emulator-arg <arg>]... [-issues <dir>] [-corpus-commit <sha>] \
  [-out <metrics.json>] [-steps-out <steps.json>] \
  [-emulator-socket-dir <dir>] [-emulator-cover-dir <absolute-dir>]
```

See [Corpus](corpus.md) for the YAML and JSONL layouts. Replay pairs each
recording with its same-name scenario, checks the SHA-256 of the YAML bytes,
and processes the pairs in scenario name order. `-policy` supplies the
`compare.opaque` rules. Training also accepts a policy whose only top-level
key is `compare`, as delivered by [ticket prepare](ticket-work.md).

Each scenario starts a fresh emulator with `-addr 127.0.0.1:0`. Its
environment contains only `PATH` and a new temporary directory as `HOME` and
`TMPDIR`. In training, `-emulator-cover-dir <absolute-dir>` also sets
`GOCOVERDIR` for the child. Create that directory before replay and build
the emulator with `-cover -coverpkg=./...` to collect Go coverage on exit.
For a Docker-wrapped emulator, pass `-emulator-arg -cover-dir
-emulator-arg <absolute-host-dir>` before the wrapper’s `--` instead. The
emulator runs in its own process group.
In either mode, each `-emulator-arg` appends one argument after the address
arguments, in the order supplied. For example, use
`-emulator-arg=-project-number -emulator-arg=example-project=123456789012`
to append the flag and its value as two arguments.
Replay waits up to 5 seconds for `google-cloud-emulator listening on <addr>`
on stdout, or 30 seconds with `-emulator-socket-dir`, where a wrapper such as
emubox must also create and start a container, then opens an insecure gRPC connection. The announced address can be
a nonzero port on `127.0.0.1` or `unix:<absolute-path>`. Replay uses the gRPC
`unix://<absolute-path>` target for a Unix socket. A wrapper can accept replay's
TCP address argument and announce the host path of a Unix socket instead.
With `-emulator-socket-dir <absolute-dir>`, replay accepts only a Unix
address whose parent directory resolves to a location inside that directory
and whose path is a socket rather than a symlink. Replay rejects a TCP address
or any other path as a tool error before dialing.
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
In a successful replay, `scenarios` is also the number of emulator starts.

Replay executes every step and then cleanup. It scores the matching prefix
and the first non-cleanup difference. Subsequent non-cleanup steps are
pending. Cleanup contributes no scores or tickets.

- Training also emits `pending_steps`, `per_rpc` (steps and matching steps
  grouped by `rpc_under_test`), `tickets` (`open`, `by_kind`, `stale`), and
  `tool_errors` (diagnostic strings).
- Holdout emits only the five shared fields. On tool errors, stderr contains
  only the error count. Otherwise stderr is empty. `-issues` is invalid in
  holdout mode, as are `-steps-out` and `-emulator-cover-dir`.

### Step results

In training, `-steps-out` writes a JSON array in scenario name order and then
in each scenario's step order. Each object has `scenario` (the full
`<service>/<slug>` name), `step` (the step ID), `rpc` (the short method name),
and `result` (`match`, `mismatch`, or `pending`). Scored steps also have
`outcome`: `same` when the emulator returned the recorded result code (`OK`,
a gRPC code name, or `SKIPPED`), otherwise `different`. A local transport
failure is always `different`. Pending steps omit `outcome`. The array covers the steps
counted in `steps`, except that a scenario with a tool error contributes no
entries. Replay still exits 2 on tool errors. Use a separate file from
`-out` when preparing results for [Gate](gate.md).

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
text. Emulator field excerpts omit opaque values. The two excerpts and
their headings together stay below 8 KiB.

Replay overwrites current tickets and reports stale keys from existing open
tickets kept on disk. An unreadable or malformed open ticket is a tool error.
When `-steps-out` is also supplied, training metrics include `tickets.opened`
if replay wrote any keys absent from `open/` before this run. Replay leaves
`closed/` alone.

### Ticket regeneration

Use `-regenerate-tickets` with `-mode training -issues <dir>` after replacing
the training recordings. Replay finishes scoring before it updates any
tickets. A produced key already open keeps its filename and receives
fresh content. A produced key found only in `closed/` reuses its filename
in `open/` and retains the closed copy. Other produced keys get the standard
filename. Replay moves stale open tickets to `closed/`, leaving the open
keys equal to the keys produced by the new replay.

This mode writes a JSON object with `steps`, `matching_steps`,
`pending_steps`, `tickets_open`, `opened`, and `closed`. The `opened`
count includes reopened tickets.

## Exit codes

- `0` — replay completed, regardless of match rate.
- `1` — invalid command-line usage.
- `2` — one or more tool errors.
