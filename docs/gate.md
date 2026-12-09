# Gate

Gate decides whether a fix resolves one open training ticket without
regressing previously matching replay steps or embedding training-specific
text in handler code. Gate reads local files and starts no processes or
network connections.

```sh
gate -ticket-key <key> \
  -before-steps <before.json> -after-steps <after.json> \
  -after-metrics <after-metrics.json> -issues <dir> \
  -scenarios <training-dir> -handlers <handler-dir> -metrics-file <metrics.jsonl> \
  -work-id <id> -base-commit <sha> -now <RFC3339> -out <verdict.json>
```

## Prepare the inputs

- Run [Replay](replay.md) in training mode against the before and after
  emulators with the same scenarios, recordings, and comparison policy.
  Supply the corresponding `-steps-out` files as `-before-steps` and
  `-after-steps`.
- Start with the open issues from before the fix. Run the after replay with
  `-issues` pointing to this issue directory and `-out` pointing to
  `-after-metrics`. The after replay writes current and newly opened tickets
  under `open/` and reports vanished keys in `tickets.stale`. Pass that same
  issue directory to gate before changing its contents.
- Supply the training scenario directory as `-scenarios` and the handler
  sources for the after emulator as `-handlers`. Supply the target's front
  matter key as `-ticket-key`.
- Set `-work-id` and `-base-commit` for the metrics record. Gate checks that
  `-now` is RFC3339 and records the supplied string. Choose a
  `-metrics-file` for the JSON Lines log and a separate `-out` path outside
  the issue directory and apart from the replay inputs. The verdict's
  parent directory must exist.

Keep the emulator under test from writing any gate inputs or outputs,
including the issue directory, the scenario and handler sources, the
replay results, the metrics log, and the verdict. Give gate exclusive
write access to its outputs and the issue directory while it runs.

## Judge integration

For [ticket work](ticket-work.md), checkpatch builds the base emulator and the
patched emulator after generation and regression checks. Both replays use the
base scenarios, recordings, and corpus commit, with separate copies of the base
issues. Checkpatch passes both step reports, the after metrics and issues, and
the patched handler directory to gate. Gate appends its metrics line to a scratch
copy of `metrics/loop.jsonl`, or creates the scratch file if the tree has none.

With the Docker runner, trusted replay and gate run on the host. Builds and
regression use the existing network-disabled build environment. The base and
candidate builds each have a separate writable build cache. For each
scenario, replay launches the trusted `emubox` wrapper, which starts a container
with `--network none`, dropped capabilities, no new privileges, a read-only
root filesystem, a 1024 PID limit, and a 4 GiB memory limit. The two mounts
are the build directory (read-only) and a fresh per-scenario socket directory
(read-write). The product must listen with `-addr unix:/sock/emu.sock` and print
`google-cloud-emulator listening on unix:/sock/emu.sock`. The wrapper announces
the socket's host path, forwards termination, and removes the container and
socket directory. The P0 internal bridge uses an isolated gateway, which
prevents the host from connecting to it.

The emulator container has no mounts for the corpus, step reports, issue
copies, metrics, verdict, or gate patch. The wrapper forwards only the
translated readiness line and discards the other emulator output. With the
direct runner, intended for local development, replay starts the emulator as
a plain child process with the host user's file access.

## Verdict rules

Gate passes when all of the following conditions hold. The reason codes
appear in the verdict in the order shown.

| Reason on failure | Condition for passing |
| --- | --- |
| `tool-errors` | The after replay reports no tool errors. |
| `step-set-changed` | Both step files contain the same set of scenario and step pairs. |
| `ticket-still-open` | The target key appears in the after metrics' `tickets.stale` list. A key absent from the preceding open ticket set is a usage error. |
| `regression` | Every step marked `match` before is still present and marked `match` after. |
| `corpus-text` | No unquoted Go string literal contains a training scenario slug of at least eight characters, `example-project`, or `123456789012`. |

The string check is case-sensitive and walks the handler directory
recursively. It skips `*.gen.go`, `*_test.go`, and files with the standard
Go generated-code comment. The verdict lists only the relative file path
and physical line number of each finding. It includes at most 50 source
locations and 50 regressed steps, along with both matching counts and the
number of steps in the after file.

New tickets are allowed and their sorted keys appear in `opened`. On
pass, gate closes all vanished keys and lists them in `closed`, then
appends one JSON object to the metrics log. It creates the metrics log
and its parent directories as needed. The record contains the supplied
time, work ID, base commit and ticket key, the before and after step and
ticket counts, the after pending count, and the sorted closed and opened
keys. On a rejected verdict, gate writes only the verdict.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The fix passed, tickets were closed, and the metrics and verdict were written. |
| `1` | Invalid usage or a target key that was not open before the after replay. |
| `2` | Tool error, such as malformed or unreadable input or an I/O failure. |
| `3` | The fix failed one or more verdict rules and the verdict was written. |
