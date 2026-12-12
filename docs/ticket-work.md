# Ticket work

Use `ticket:<file-name>` to fix one open recording-diff ticket. The file name
must match `^[a-z0-9]+(-[a-z0-9]+)*\.md$` and name a regular file committed
under `issues/open/` at the product base. The ticket's YAML front matter
supplies the gate key. The five P0 IDs still select their task-specific checks.

## Dispatch from the caller

In the product repository's copy of `poc/caller/factory-p0.yml`, start the
workflow with the `ticket` input set to a file name in `issues/open/`, for
example `fixture-issue.md`, and `role` set to `fixer`. The caller's `task`
job checks the file-name shape and the role, then passes
`ticket:fixture-issue.md` to `p0-run.yml` and, when `reflect_to` is set, to
`p0-reflect.yml`. The `task` choice is ignored while `ticket` is set. Leave
`ticket` empty to run the selected P0 or diagnostic task as before.

`p0-run.yml` builds static `replay` and `covercheck` binaries for the
delivery, passes `-role`, `-replay`, and `-covercheck` to prepare, and in the
check job builds `replay`, `gate`, `covercheck`, and `emubox` from `factory_ref`. It runs checkpatch with the Docker
runner, the prepare manifest from the `p0-product` artifact, the factory
policy as the comparison policy, and the `work_id` from the collected
record. The `p0-check` artifact gains `gate-patch.diff` and
`gate-verdict.json` when checkpatch writes them; nothing else from the
judge's work directory is uploaded. `p0-reflect.yml` passes the gate patch
to `reflect verify` and `reflect commit` for ticket tasks only. It requires
`gate-patch.diff` only when the judge result reports `check_passed: true`.
A rejected ticket result runs `reflect verify` without it, which records the
rejection in `decision.json`, and nothing is committed, as for a rejected P0
task.

## Agent delivery

Use the `fixer` role. Build the static Linux amd64 replay and covercheck
binaries from the factory checkout and pass both to prepare.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$scratch/replay-linux-amd64" ./cmd/replay
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$scratch/covercheck-linux-amd64" ./cmd/covercheck
prepare -policy policy/google-cloud-emulator.yaml -product "$product" \
  -task ticket:fixture-issue.md -role fixer -replay "$scratch/replay-linux-amd64" \
  -covercheck "$scratch/covercheck-linux-amd64" -out "$delivery"
```

The delivery includes the base archive, setup files, a task prompt with the
committed ticket fenced as data, `replay`, `covercheck`, and `compare-policy.yaml`. The
comparison file contains only `compare`. The manifest records every delivery
file's size and SHA-256, the product base commit, and the latest commit at
that base that touched `corpus/`. The prompt shows how to run training replay
against instrumented base and patched builds, write tickets and coverage
into scratch directories, and run covercheck on the resulting data.

## Judge

Pass the prepare manifest and the trusted native factory tools to
checkpatch. Use an empty work directory. `-work-id` must use the factory run
ID format `p0-YYYYMMDDTHHMMSSZ-xxxxxxxx` that reflect requires. Docker also requires `-image`,
`-modcache`, and a trusted native `-emubox` binary built from the same factory
revision. See [Gate](gate.md#judge-integration) for the Unix socket contract
that the product revision must support in Docker.

```sh
checkpatch -runner direct -product-archive "$delivery/product.tar.gz" \
  -manifest "$delivery/manifest.json" -task ticket:fixture-issue.md \
  -patch "$candidate_patch" -work "$scratch/judge" -work-id p0-20260101T000000Z-0123abcd \
  -replay "$tools/replay" -gate "$tools/gate" -covercheck "$tools/covercheck" \
  -policy "$delivery/compare-policy.yaml"
```

A ticket patch cannot touch the root `AGENTS.md`, `corpus/`, `issues/`, or
`metrics/`. The judge applies the patch, runs generation, records the judged
tree, and runs regression. The default regression script is
`scripts/p0-regress-tree.sh` for both runners. The judge then builds the base and patched emulators using
`p0-build-tree.sh <tree> <out-dir> --cover`, replays both, and collects coverage in
`before-cover` and `after-cover` under the work directory. Checkpatch runs
covercheck with the expected starts from the before replay, and passes the
JSON to gate with `-unrecorded`. The gate rejects missing patched coverage
with `coverage-missing` and unsupported branches with `unrecorded-branch`. `-now` supplies an
RFC3339 time for gate's metrics entry and defaults to current UTC truncated
to seconds.

| Checkpatch exit | Ticket verdict |
| --- | --- |
| 0 | Regression and gate passed, and generation left the tree unchanged after applying the gate delta. |
| 1 | Candidate patch or generation rejected, regression failed, the patched emulator failed to build, its replay failed or timed out (`after-replay-failed`), or gate rejected the change. |
| 2 | Infrastructure error, including a base build failure, a base replay failure or timeout, a base replay that does not reproduce the committed tickets, a covercheck or gate tool failure, or generation changing files after applying the gate delta. |

When gate exits 1 or 2, checkpatch keeps at most 4 KiB of gate's stderr. If
that output is exactly one of gate's fixed messages, such as `gate: base
emulator does not reproduce the ticket`, `gate: base replay disagrees with
committed tickets`, the usage line, or `gate: tool error`, the result's
`error` is `ticket gate failed: ` followed by that message. Any other output
is discarded and the error is `ticket gate failed to run`.

When gate returns a verdict, the result JSON includes that verdict and the
before and after matching step counts. On pass, `gate-patch.diff` contains
the combined after-replay and gate changes under `issues/` and
`metrics/loop.jsonl`, relative to the patched and generated tree. The result
includes the patch's SHA-256. The candidate, generation, and gate patches can
be applied in that order.

## Reflect

Use the Docker judge result for reflection. Pass its JSON result and
`gate-patch.diff` to `reflect verify` with the original candidate patch. If
the judge produced `gen-patch.diff`, pass it as `-gen-patch` to both reflect
commands. Use the full factory policy and the product checkout at the
manifest's clean base commit. Set `work_id` to the factory run ID in the
existing `p0-YYYYMMDDTHHMMSSZ-xxxxxxxx` format.

```sh
reflect verify -policy policy/google-cloud-emulator.yaml -product "$product" \
  -base "$base" -role fixer -task ticket:fixture-issue.md -work-id "$work_id" \
  -judge "$judge_result" -patch "$candidate_patch" \
  -gate-patch "$scratch/judge/gate-patch.diff" -out "$scratch/decision.json"
reflect commit -policy policy/google-cloud-emulator.yaml -product "$product" \
  -target-ref "$target_ref" -factory-commit "$factory_commit" \
  -decision "$scratch/decision.json" -patch "$candidate_patch" \
  -gate-patch "$scratch/judge/gate-patch.diff" -out "$scratch/commit.json"
```

Verify checks the judge's passing gate verdict and the gate patch SHA-256.
It applies the candidate and generation patches in a temporary checkout and
matches their combined tree to the judge's `judged_tree`. Then it applies
the gate patch and checks the resulting changes against `reflect.gate_outputs`.

- `issues/open/*.md` files may be added or rewritten. A deletion must add or
  replace the file of the same name in `issues/closed/` with byte-identical
  contents, or leave unchanged an `issues/closed/` file that already holds
  identical contents in the tree the patch applies to.
- `issues/closed/*.md` accepts only additions and modifications paired with
  such a deletion. Closed files cannot be deleted.
- The task's ticket must be one of the deleted open tickets.
- `metrics/loop.jsonl` gains exactly one newline-terminated line. The gate
  may create the file or add a newline separator after an unterminated last
  line. The existing bytes must be preserved. The new line's `work_id`,
  `base_commit`, and `ticket_key` must equal the work ID, the base commit,
  and the committed ticket's key.

P0 verification requires the gate patch to be absent. For ticket work the
decision records the gate patch hash, the ticket key from the committed
front matter, and the final tree. Commit rechecks the patch hashes and
reconstructs the same tree by applying the candidate, generation, and gate
patches in that order. It creates one commit on the product base with the
subject `factory(fixer): fixture-issue`. After the existing factory
trailers it writes `Ticket-Key: <key>` and `Gate-Patch-Sha256: <sha256>`.
`Factory-Task` keeps the full `ticket:fixture-issue.md` ID.

The reflect audit records the gate patch hash. Reconcile requires a valid
ticket task ID, a ticket key trailer, and a gate patch hash matching the
audited reflection for that commit. Commits without factory trailers are
checked against the existing `reconcile.factory_paths` policy. See
[Factory reconciliation](reconcile.md) for the history scan and audit window.
