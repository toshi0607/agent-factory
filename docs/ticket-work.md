# Ticket work

Use `ticket:<file-name>` to fix one open recording-diff ticket. The file name
must match `^[a-z0-9]+(-[a-z0-9]+)*\.md$` and name a regular file committed
under `issues/open/` at the product base. The ticket's YAML front matter
supplies the gate key. The five P0 IDs still select their task-specific checks.

## Agent delivery

Use the `fixer` role. Build the static Linux amd64 replay binary from the
factory checkout and supply it to prepare from that checkout.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$scratch/replay-linux-amd64" ./cmd/replay
prepare -policy policy/google-cloud-emulator.yaml -product "$product" \
  -task ticket:fixture-issue.md -role fixer -replay "$scratch/replay-linux-amd64" \
  -out "$delivery"
```

The delivery includes the base archive, setup files, a task prompt with the
committed ticket fenced as data, `replay`, and `compare-policy.yaml`. The
comparison file contains only `compare`. The manifest records every delivery
file's size and SHA-256, the product base commit, and the latest commit at
that base that touched `corpus/`. The prompt shows how to run training replay
against a local build and write tickets into a scratch copy of `issues/`.

## Judge

Pass the prepare manifest and the trusted native factory tools to
checkpatch. Use an empty work directory. Docker also requires `-image`,
`-modcache`, and a trusted native `-emubox` binary built from the same factory
revision. See [Gate](gate.md#judge-integration) for the Unix socket contract
that the product revision must support in Docker.

```sh
checkpatch -runner direct -product-archive "$delivery/product.tar.gz" \
  -manifest "$delivery/manifest.json" -task ticket:fixture-issue.md \
  -patch "$candidate_patch" -work "$scratch/judge" -work-id fixture-run \
  -replay "$tools/replay" -gate "$tools/gate" -policy "$delivery/compare-policy.yaml"
```

A ticket patch cannot touch the root `AGENTS.md`, `corpus/`, `issues/`, or
`metrics/`. The judge applies the patch, runs generation, records the judged
tree, and runs regression. The default regression script is
`scripts/p0-regress-tree.sh` for both runners. The judge then builds and
replays the base and patched emulators and invokes gate. `-now` supplies an
RFC3339 time for gate's metrics entry and defaults to current UTC truncated
to seconds.

| Checkpatch exit | Ticket verdict |
| --- | --- |
| 0 | Regression and gate passed, and generation left the tree unchanged after applying the gate delta. |
| 1 | Candidate patch or generation rejected, regression failed, the patched emulator failed to build, or gate rejected the change. |
| 2 | Infrastructure error, including a base build failure, replay or gate tool failure, or generation changing files after applying the gate delta. |

When gate returns a verdict, the result JSON includes that verdict and the
before and after matching step counts. On pass, `gate-patch.diff` contains
the combined after-replay and gate changes under `issues/` and
`metrics/loop.jsonl`, relative to the patched and generated tree. The result
includes the patch's SHA-256. The candidate, generation, and gate patches can
be applied in that order.

## Reflect

To be written.
