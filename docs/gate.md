# Gate

Gate decides whether a fix resolves one open training ticket without
regressing previously matching replay steps, adding unsupported branches,
or embedding training-specific text in handler code. Gate reads local files and starts no processes or
network connections.

```sh
gate -ticket-key <key> \
  -before-steps <before.json> -after-steps <after.json> \
  -after-metrics <after-metrics.json> -issues <dir> \
  -before-issues <dir> -base-issues <dir> \
  -scenarios <training-dir> -handlers <handler-dir> -base-handlers <dir> \
  -unrecorded <coverage.json> -metrics-file <metrics.jsonl> \
  -work-id <id> -base-commit <sha> -now <RFC3339> -out <verdict.json>
```

## Prepare the inputs

- Run [Replay](replay.md) in training mode against the before and after
  emulators with the same scenarios, recordings, and comparison policy.
  Supply the corresponding `-steps-out` files as `-before-steps` and
  `-after-steps`.
- Run the before replay with `-issues` pointing to a directory without open
  tickets, so that its `open/` holds exactly the tickets the base emulator
  produces. Supply that directory as `-before-issues` and the base tree's
  committed issue directory as `-base-issues`.
- Start with the open issues from before the fix. Run the after replay with
  `-issues` pointing to this issue directory and `-out` pointing to
  `-after-metrics`. The after replay writes current and newly opened tickets
  under `open/` and reports vanished keys in `tickets.stale`. Pass that same
  issue directory to gate before changing its contents.
- Supply the training scenario directory as `-scenarios`, the handler
  sources for the after emulator as `-handlers`, and the base tree's handler
  sources as `-base-handlers`. A missing base directory makes every handler
  file new. Supply the target's front matter key as `-ticket-key`.
- Supply the JSON result of [Covercheck](#covercheck) as `-unrecorded`.
- Set `-work-id` and `-base-commit` for the metrics record. Gate checks that
  `-now` is RFC3339 and records the supplied string. Choose a
  `-metrics-file` for the JSON Lines log and a separate `-out` path outside
  the three issue directories and apart from the replay inputs. The verdict's
  parent directory must exist.

Keep the emulator under test from writing any gate inputs or outputs,
including the issue directory, the scenario and handler sources, the
replay results, the metrics log, and the verdict. Give gate exclusive
write access to its outputs and the issue directory while it runs.

## Judge integration

For [ticket work](ticket-work.md), checkpatch builds instrumented base and
patched emulators after generation and regression checks. Both replays use the
base scenarios, recordings, and corpus commit. The before replay starts from an
empty issue directory and the after replay from a copy of the base issues.
Checkpatch passes both step reports and issue directories, the after metrics,
the committed base issues, and the patched and base handler directories to
gate. After both replays succeed, checkpatch runs covercheck and passes its
result to gate. A covercheck tool error is an infrastructure error. A before replay that exits non-zero or exceeds its time limit is an
infrastructure error. An after replay that exits non-zero, for example because
the patched emulator does not start, crashes on startup, or announces a
malformed address, or that exceeds its limit is a failed verdict named
`after-replay-failed`. Each replay run has a 20-minute limit. On expiry
checkpatch sends SIGTERM to replay and kills replay's process group 6 seconds
later. Gate appends its metrics line to a scratch
copy of `metrics/loop.jsonl`, or creates the scratch file if the tree has none.

With the Docker runner, trusted replay, covercheck, and gate run on the host. Builds and
regression use the existing network-disabled build environment. The base and
candidate builds each have a separate writable build cache. For each
scenario, replay launches the trusted `emubox` wrapper, which creates a container
with `--rm`, the label `agent-factory.ticket-emu=<token>`, `--network none`,
dropped capabilities, no new privileges, a read-only root filesystem, a 1024
PID limit, and a 4 GiB memory limit. Checkpatch generates the token for each
judge run and, on every exit from ticket judging, force-removes the containers
that carry it within a bounded time. It reports a failure to stderr with a
fixed message. The two mounts
are the build directory (read-only) and a fresh per-scenario socket directory
(read-write). The product must listen with `-addr unix:/sock/emu.sock` and print
`google-cloud-emulator listening on unix:/sock/emu.sock`. The wrapper creates the socket directory
inside a short-lived root that checkpatch creates under the system temporary
directory. Before announcing the socket's host path, the wrapper requires it
to be a Unix socket rather than a symlink. Checkpatch passes the root to
replay as `-emulator-socket-dir`, so replay dials no other path. On
termination the wrapper forwards SIGTERM with `docker stop --time 1`, then
removes the container, collects coverage from `/sock/cover`, and removes the
socket directory. Checkpatch supplies `emubox -cover-dir <absolute-host-dir>`
through replay’s emulator arguments. The wrapper copies only regular files
with Go coverage names within its count and size limits. With the direct
runner, checkpatch uses replay’s `-emulator-cover-dir`. Stop and removal share a 4-second
budget, which stays below replay's 5-second SIGTERM-to-SIGKILL window for the
wrapper's process group. Create and inspect calls each have a 10-second limit
and end early on termination. Because checkpatch passes
`-emulator-socket-dir`, replay waits up to 30 seconds for the wrapper's
readiness line, so create, inspect, start, and the emulator's boot share 30
seconds and the two control calls leave at least 10 of them. The P0 internal bridge uses an isolated gateway, which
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
| `ticket-step-outcome` | At every scenario step listed in the target ticket written by the before replay, the after result is `match`, or `mismatch` with `outcome` `same`. The patched emulator must return the recorded result code there, although field differences may remain. |
| `regression` | Every step marked `match` before is still present and marked `match` after. |
| `coverage-missing` | The patched replay produced complete coverage data. |
| `unrecorded-branch` | Every checked block meets rule U or R. |
| `corpus-text` | No unquoted Go string literal contains a training scenario slug of at least eight characters, `example-project`, or `123456789012`. |

The rule against regressions also keeps the after matching count at or above
the before count. A fix need not raise it: implementing an unimplemented RPC
often replaces one `unimplemented` key with field-level keys at the same step.

Before evaluating the rules, gate checks the base run. The target key must be
among the `recording-diff` tickets in `-before-issues/open`; otherwise gate
exits 2 with `gate: base emulator does not reproduce the ticket`. The
`recording-diff` keys there must equal those committed in `-base-issues/open`;
otherwise gate exits 2 with `gate: base replay disagrees with committed
tickets`. Tickets with another origin, such as definition tickets, are ignored
by this comparison.

The string check is case-sensitive and walks the handler directory
recursively. It skips `*.gen.go` and `*_test.go`, and files whose content is
identical to the same path under `-base-handlers`. Within a `+` expression,
it joins each run of adjacent string literals, including parenthesized ones,
and matches the joined text. It does not evaluate other expressions, such as
`fmt.Sprintf` calls or concatenation through named constants. The verdict lists only the relative file path
and physical line number of each finding. It includes at most 50 source
locations, 50 unrecorded blocks in `unrecorded`, and 50 regressed steps,
along with both matching counts and the
number of steps in the after file.

New tickets are allowed and their sorted keys appear in `opened`. On
pass, gate closes the vanished keys of `recording-diff` tickets and lists
them in `closed`. Tickets with another origin are never closed. A closed
copy with different content is replaced by the open file, and an identical
copy is kept while the open file is removed. Either way, gate lists the file
name in `reclosed`. Gate then appends one JSON object to the metrics log. It creates the metrics log
and its parent directories as needed. The record contains the supplied
time, work ID, base commit and ticket key, the before and after step and
ticket counts, the after pending count, and the sorted closed and opened
keys. On a rejected verdict, gate writes only the verdict.

## Covercheck

Build both emulators using `scripts/p0-build-tree.sh <tree> <out-dir> --cover`,
which adds `-cover -coverpkg=./...`. Run training replay against both with
separate coverage directories. Replay starts one emulator per scenario, so
use `scenarios` from the successful before replay metrics for `-starts`.

```sh
covercheck -base <base-tree> -after <patched-tree> \
  -before-coverdir <dir> -after-coverdir <dir> -starts <n> -out <coverage.json>
```

Each coverage directory needs at least one `covmeta.*` file and `n`
`covcounters.*` files. Covercheck converts the before coverage first.
On exit `2`, it prints `covercheck: tool error: <reason>` to stderr. An
incomplete before set appends `(meta=<n> counters=<n> starts=<n>)`. An
incomplete after set prints `covercheck: after coverage incomplete` with
the same counts and exits `3`. Checkpatch forwards up to 1 KiB of covercheck's
stderr to its own stderr.

| Exit | Cause | Result |
| --- | --- | --- |
| `0` | The check completed with no violations. | Complete report. |
| `2` | Invalid flags, unreadable base tree, scratch directory unavailable, incomplete or unconvertible before coverage (including failure to run the Go tool), or failure to write the result. | No result written. |
| `3` | After coverage is incomplete, oversized, malformed, or unconvertible, after source is unreadable, oversized, or unparsable, or an in-scope profile row has no matching source or has out-of-range coordinates. | `{"complete":false,"violations":[]}` |
| `3` | The check completed with violations. | Complete report with violation locations. |

A complete report includes `checked_blocks` and up to 200 sorted locations
in `violations`, with `truncated: true` when more exist.

Covercheck examines zero-count coverage blocks in `services/*/*.go` that
contain an added line of code within the block’s columns. It skips
`*_test.go`, `*.gen.go`, and additions consisting only of comments or
whitespace. In any changed in-scope file, it reports a Go `//line` or
`/*line` directive at its physical line, since Go can record a different
filename or position for the affected blocks. A changed in-scope file
that declares a function with a body and has no profile blocks is reported
at line 1. Gate’s corpus-text check also skips test and generated files and
walks the handler directory recursively.

- **U** allows a block made up of returns and optional `Unlock` or
  `RUnlock` method calls. There must be at least one return, and every
  return's last result must be a call to an imported package's
  `Unimplemented` function, a same-package `Unimplemented` function with
  a byte-identical declaration in the base tree, or gRPC's
  `status.Error`, `status.Errorf`, or `status.New(...).Err()` with
  `codes.Unimplemented` as the first argument to `Error`, `Errorf`, or
  `New`. Imported names must be unshadowed in package and enclosing
  function scopes. Earlier return results follow rule R's expression rules.
  An imported `Unimplemented` does not count when its package is the
  product module's `services` package or lies under it.
  Each argument of these calls after the code must be a string literal or
  follow rule R's expression rules, and `Unlock` and `RUnlock` take no
  arguments. Both rules require a resolved same-package lock method to
  have at least one coverage block and to have executed every block in its body.
  Exactly one type in the package must declare that method name.
  With imports unloaded, an unresolved lock call requires an explicit
  `pkg.Type` or `*pkg.Type` on the receiver's variable, field, or embedded
  field that promotes the method. This also admits explicitly typed imported
  interfaces such as `sync.Locker`, since the check cannot distinguish them
  from concrete imported types.
- **R** allows return statements and calls to release locks with `Unlock`
  or `RUnlock`. Return values and helper arguments may use identifiers,
  field selectors, address-of, the literals `""` and `0`, empty composite
  literals, and calls to same-package functions or unambiguous methods.
  An eligible helper has at least one coverage block in its body, and every
  block there ran. A call must resolve to the local declaration. A block
  with no statement starts still violates the rule if it contains an added
  expression.

The check targets unintended guesses. A patch intent on bypassing it
controls the emulator binary that writes the coverage evidence and can also
add a helper and call it once on an executed path. Added package-level data
has no coverage block. The check skips conditionals inside executed blocks
and pure deletions.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The fix passed, tickets were closed, and the metrics and verdict were written. |
| `1` | Invalid usage or a target key that was not open before the after replay. |
| `2` | Tool error, such as malformed or unreadable input or an I/O failure, or a base run that does not reproduce the committed tickets. |
| `3` | The fix failed one or more verdict rules and the verdict was written. |
