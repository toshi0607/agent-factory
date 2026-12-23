# agent-factory

A proof of concept of a software factory: GitHub Actions workflows that let a
coding agent change a product repository, with every change checked by a judge
that the agent cannot influence.

This is an experiment, not a finished tool. Interfaces change without notice,
and the only product wired to it so far is a private emulator of Google Cloud
APIs.

## The idea

A human decides the goal and the rules. After that, the daily loop runs
without a human: an agent picks up a ticket, writes a patch, and the factory
decides whether the patch lands.

The agent gets no credentials and no write access. It works in a sandbox and
hands back a patch. Separate jobs, each with the least permission it needs,
do the rest.

## Stages

| Stage | What it does | What it holds |
|---|---|---|
| prepare | Chooses the work, pins the base commit | Read access to the product |
| work | Runs the agent in a sandbox and collects its patch | Access to the agent service, no write access to the product |
| check | Applies the patch, regenerates code, builds, and replays recorded API calls in a container without network | Nothing |
| reflect | Verifies the judged result again and pushes one commit | Write access to the product |
| reconcile | Compares commits, workflow runs, and audit records; sets a stop flag when they disagree | Read access, and the stop flag |

A patch lands only when the ticket's difference is gone, every step that
matched before still matches, and the product's own checks pass. Tickets and
metrics are written by the judge, never by the agent.

Two more paths feed the loop:

- **Recording** calls the real service through an allowlisting gateway and
  stores the responses as the baseline that replays compare against.
- **Holdout measurement** replays a set of recordings the agent never sees and
  publishes only an aggregate match rate, to detect overfitting.

## Layout

| Path | Contents |
|---|---|
| `.github/workflows/` | Reusable workflows, one per stage. Product repositories call them pinned to a commit SHA |
| `cmd/`, `internal/` | Go commands the workflows run (judge, gate, replay, reflect, reconcile, recorder, gateway) |
| `policy/` | Per-product policy: what the agent may write, what the judge runs, what reconcile compares |
| `prompts/` | Instructions given to the agent |
| `poc/caller/` | Templates of the workflows a product repository adds |
| `worker/` | Cloudflare Worker used as an alternative agent runner |
| `scripts/` | Workflow checker and its tests |
| `docs/` | Design notes per topic |

## Documents

- [Ticket work](docs/ticket-work.md): the loop from a ticket to a landed commit
- [Gate](docs/gate.md): the conditions a patch must meet
- [Replay](docs/replay.md): comparing the emulator against recordings
- [Corpus](docs/corpus.md): scenarios, recordings, holdout, re-recording
- [External-call stage](docs/external.md): recording against the real service
- [Factory state](docs/state.md): the bucket, audit records, the stop flag
- [Factory reconciliation](docs/reconcile.md): what is compared and when the factory stops

## Development

Requires Go (the version in `go.mod`), Bash, Python 3 with PyYAML, and Ruby.

```bash
make check
```

This runs `go vet`, the build, the Go tests, and the workflow checker. The
checker's own test suite is separate and takes about 20 minutes:

```bash
python3 scripts/test-check-workflows.py
```

`make check` leaves it out because the default `python3` may lack PyYAML, so run
it with an interpreter that has the module, for example `python3.12`.

After changing a `uses:` line, regenerate the lockfile with `gh actions-lock`.

## Status

No license has been chosen yet, so the usual default applies: you may read the
code, but no permission to reuse it is granted.
