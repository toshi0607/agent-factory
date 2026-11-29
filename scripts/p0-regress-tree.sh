#!/usr/bin/env bash
# Exit codes: 0 passed, 15 regression command failed, 14 usage or internal error.
#
# This is regression detection, not the basis of the verdict: the test code is
# written by the agent and all test binaries run in one container, so a hostile
# patch can hide another package's failure.
set -euo pipefail
trap 'exit 14' HUP INT TERM

if [[ $# -ne 2 ]]; then
    printf 'usage: %s <tree> <out-dir>\n' "$0" >&2
    exit 14
fi

tree=$1
out=$2
mkdir -p -- "$out" || exit 14
out=$(cd -- "$out" && pwd -P) || exit 14
cd -- "$tree" || exit 14

# Permit the caller's local file proxy, or use the existing module cache only.
case ${GOPROXY:-off} in
    *','*|*'|'*) export GOPROXY=off ;;
    file://*) export GOPROXY ;;
    *) export GOPROXY=off ;;
esac
export GOTOOLCHAIN=local GONOPROXY=none GOSUMDB=off GOWORK=off GOENV=off
export GOFLAGS=${GOFLAGS--mod=readonly}

# Resolved once, before any code from the tree runs, so a test cannot shadow it on PATH.
if ! go_bin=$(command -v go) || [[ $go_bin != /* ]]; then
    printf 'go is required for regression checks\n' >&2
    exit 14
fi
exec 3>>"$out/regress.log" || exit 14

modules_file=$(mktemp) || exit 14
trap 'rm -- "$modules_file"' EXIT
find . -mindepth 1 \( -type d \( -name '.*' -o -name '_*' -o -name vendor -o -name testdata \) \) -prune \
    -o -type f -name go.mod ! -path './go.mod' -print0 | LC_ALL=C sort -z >"$modules_file" || exit 14

modules=()
if [[ -f ./go.mod ]]; then
    modules+=(./go.mod)
fi
while IFS= read -r -d '' module; do
    modules+=("$module")
done <"$modules_file" || exit 14
rm -- "$modules_file" || exit 14
trap - EXIT

run_go() {
    printf '==> %s: go %s\n' "$module_dir" "$*" >&3 || exit 14
    "$go_bin" "$@" >&3 2>&1 || exit 15
}

if ((${#modules[@]} == 0)); then
    printf 'no Go module found\n' >&2
    exit 14
fi
for module in "${modules[@]}"; do
    module_dir=${module%/*}
    (
        cd -- "$module_dir" || exit 14
        # A module with a single main package would otherwise write a binary here.
        run_go build -o /dev/null ./...
        run_go vet ./...
        run_go test -count=1 ./...
    )
done
