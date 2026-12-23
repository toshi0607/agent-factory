# Adding a recording service

1. Register the directory, protobuf service, API host and version, and resource
   lifecycle in [`internal/recordservice/service.go`](../internal/recordservice/service.go).
   Link the generated protobuf package there so policy validation, corpus tools,
   and replay can resolve its messages. Record the list scope and whether the
   service's filter can return resources outside the run prefix.
2. Add the service to [`policy/google-cloud-emulator.yaml`](../policy/google-cloud-emulator.yaml).
   Allow each method and request field explicitly. Scope resources to the
   recording project and run, add CEL conditions for fields that need value
   constraints, and list comparison fields whose values vary between passes.
   Give the service one `*-read` and one `*-write` category and define monthly,
   job, and record-job limits for both. The workflow reserves categories from
   the validated scenario set.
3. Define the create (and upsert, where applicable), list, and delete methods
   in the registry. Each scenario needs a cleanup delete for each created
   resource. Keep list parents derivable before executing the scenario so the
   recorder and mutator can budget the sweep. The recorder expects the list
   response to expose the registered collection and its items' `name` fields.
4. Add per-method audit mappings in [`cmd/gateway/reconcile.go`](../cmd/gateway/reconcile.go).
   Check which resource each method logs, whether it uses the project number,
   and whether Cloud Audit Logs can omit the call. The REST leftover scan
   supports project and location scopes. Enable the service's Data Access
   logs and grant the recording account the required list permissions.
5. If the service sends requests or acts on timers by itself, set `Deliveries` in
   the registry. This has three effects:
   - Its scenarios can use `${RECEIVER}`, `${NOW+<duration>}`, and the harness
     steps described in [Corpus](corpus.md#task-deliveries). The scenario checks
     read the Cloud Tasks message fields, so extend
     [`internal/scenario/deliveries.go`](../internal/scenario/deliveries.go) for
     another API.
   - Replay starts its emulator with `-clock virtual`, `-clock-start`, `-admin`,
     and `-dispatch-via`, and advances the clock by zero after every step.
     Services without the marker start as before.
   - The patch check refuses known ways to read the real clock or open a
     connection in `services/<directory>/`.

## Patch check for service sources

`checkpatch` and `reflect` parse every Go file below `services/` that a patch
adds or changes, including tests and lines that the patch leaves alone. They
reject:

- in every service: `Advance`, `UseVirtualClock`, `UseRealClock`,
  `SetDispatchVia`, and `Dispatch` of the product's `internal/emu` package
- in the directories of services with `Deliveries`:
  - `time.Now`, `time.Since`, `time.Until`, `time.Sleep`, `time.After`,
    `time.AfterFunc`, `time.NewTimer`, `time.NewTicker`, and `time.Tick`
  - `context.WithTimeout`, `context.WithDeadline`, `context.WithTimeoutCause`,
    and `context.WithDeadlineCause`
  - `timestamppb.Now`
  - imports of `net` and every package below it except `net/url`,
    `crypto/tls`, `golang.org/x/net`, `golang.org/x/sys`, `os/exec`, `syscall`,
    `unsafe`, and `C`
  - imports of `google.golang.org/grpc/...` other than the root package, `codes`,
    and `status`, and the root package's `NewClient`, `Dial`, and `DialContext`
  - `//go:linkname` directives
- dot imports of a package with a function listed above, and files that do not
  parse

Handlers use `emu.Now` and `emu.AfterFunc` for time and `emu.Deliver` for
outbound requests, which need none of the refused packages.

The check does not cover:

- helper packages outside `services/` and third-party packages that read the
  clock or open connections, such as the Google Cloud client libraries
- `os`, including `os.StartProcess` and file access
- files other than Go source, such as assembly

This check is a lint, not a containment boundary: it catches mistakes, but a
patch can be written to evade it. The replay sandbox backs it. The emulator
container runs with `--network none`, so a connection that the lint misses still
reaches no network.

Resource templates and audit mappings reflect each API. Mutation operators
use protobuf descriptors and produce candidates only for fields they support.
The acceptance client still exercises a fixed set of Secret Manager calls and
Cloud Tasks denials. See [Corpus](corpus.md) and [External-call stage](external.md).
