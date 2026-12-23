"""Offline regression tests for factory workflows."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import yaml


ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = Path(".github/workflows/p0-external.yml")
RECONCILE_WORKFLOW = Path(".github/workflows/p0-reconcile.yml")
RUN_WORKFLOW = Path(".github/workflows/p0-run.yml")
CHECK_WORKFLOW = Path(".github/workflows/p0-check-only.yml")
REFLECT_WORKFLOW = Path(".github/workflows/p0-reflect.yml")
HOLDOUT_WORKFLOW = Path(".github/workflows/p0-holdout.yml")
RERECORD_WORKFLOW = Path(".github/workflows/p0-rerecord.yml")
RERECORD_CALLER = Path("poc/caller/factory-rerecord.yml")
AUDIT_WORKFLOWS = (RUN_WORKFLOW, CHECK_WORKFLOW, WORKFLOW, REFLECT_WORKFLOW)
GUARD = "always() && steps.reserve.outputs.reserved == 'true'"
SETTLE = "Settle the reservation"
RECONCILE = "Reconcile with Cloud Audit Logs"
EVIDENCE = "Store the gateway evidence"
EXIT_CHECK = "Check the gateway exit status"
PINNED_ENV = "pin the keys and env of step"
OUTSIDE_WRITE = "write artifact files only in the pinned steps of job external"
OUTSIDE_PRIVATE = "name the private directories only in the pinned steps of job external"
HOLDOUT, CHECK_SCENARIOS = "Download holdout scenarios", "Check record scenarios"
ASSIGNMENT = "assign MODE and SCENARIO_SET only through step env in job external"


def pinned_run(step):
    return f"use the pinned run text for the step '{step}' in job external"


def replace(source, before, after):
    assert source.count(before) == 1, before
    return source.replace(before, after)


def delete_step(source, name):
    start = source.index(f"      - name: {name}\n")
    end = source.index("\n      - ", start) + 1
    return source[:start] + source[end:]


def weaken_guard(source, name):
    before = f"      - name: {name}\n        if: {GUARD}"
    return replace(source, before, before.replace("always() && ", ""))


def mutations(source):
    yield "delete settle", delete_step(source, SETTLE)
    yield "delete reconcile", delete_step(source, RECONCILE)
    yield "delete gateway exit check", delete_step(source, EXIT_CHECK)
    for step in (SETTLE, RECONCILE, EXIT_CHECK):
        yield f"remove always() from {step}", weaken_guard(source, step)
    start = source.index(f"      - name: {SETTLE}\n")
    middle = source.index(f"      - name: {RECONCILE}\n")
    end = source.index(f"      - name: {EXIT_CHECK}\n")
    yield "swap settle and reconcile", source[:start] + source[middle:end] + source[start:middle] + source[end:]
    yield "remove --internal", replace(source, "docker network create --internal ", "docker network create ")
    start = source.index('          if [[ "$(docker network inspect')
    end = source.index("          fi\n", start) + len("          fi\n")
    yield "remove network inspection", source[:start] + source[end:]
    create = "docker create --name p0-ext-gateway"
    for flag in ("-v /var/run/docker.sock:/example.sock", "--network host", "--privileged"):
        yield f"add docker create flag {flag}", replace(source, create, f"{create} {flag}")
    yield "tab in network connect", replace(source, "docker network connect", "docker network\tconnect")
    shell = "      - name: Validate inputs\n        shell: bash"
    yield "step shell override", replace(source, shell, shell + " -x {0}")
    pull = '        run: docker pull --quiet "$CHECK_IMAGE" >/dev/null'
    for name, command in (
        ("eval", "eval ':'"),
        ("xargs", "printf '' | xargs true"),
        ("double-quoted docker", '"docker" logs p0-ext-gateway'),
        ("single-quoted docker", "'docker' logs p0-ext-gateway"),
        ("backslash docker", r"\docker logs p0-ext-gateway"),
        ("unquoted docker assignment", "cmd=docker"),
        ("quoted docker assignment", 'cmd="docker logs"'),
        ("docker in assignment path", 'cmd="/usr/bin/docker"'),
        ("docker in command substitution", 'printf "%s" "$(docker logs p0-ext-gateway)"'),
        ("docker in nested substitution", 'printf "%s" "$(printf "%s" "$(true)"; docker logs p0-ext-gateway)"'),
        ("docker in multiline substitution", 'printf "%s" "$(\n            docker logs p0-ext-gateway\n          )"'),
        ("docker in backticks", 'printf "%s" "`docker logs p0-ext-gateway`"'),
    ):
        body = '        run: |\n          docker pull --quiet "$CHECK_IMAGE" >/dev/null\n          ' + command
        yield name, replace(source, pull, body)
    yield "remove timeout", replace(source, "timeout --signal=TERM --kill-after=10 300 docker run", "docker run")
    yield "remove stdout limit", replace(source, "| head -c 1048576 > \"$RUNNER_TEMP/external/client.json\"", '> "$RUNNER_TEMP/external/client.json"')

    recorder = "1500 docker run --name p0-ext-client --network p0-ext-net"
    for change in ("--env GITHUB_TOKEN", "--network host", "--privileged"):
        yield f"recorder with {change}", replace(source, recorder, f"{recorder} {change}")
    yield "recorder without timeout", replace(source, "timeout --signal=TERM --kill-after=75 1500 docker run", "docker run")
    yield "recorder without cleanup grace", replace(source, "--kill-after=75 1500", "--kill-after=10 1500")
    yield "recorder without reservations", replace(
        source, ' \\\n            -reservation /etc/factory/reservation.json 2>/dev/null', " 2>/dev/null"
    )
    yield "writable reservation mount", replace(source, 'target=/etc/factory/reservation.json,readonly', 'target=/etc/factory/reservation.json')
    yield "record reserves every service", replace(source, ' -scenarios "$scenarios")', ')')
    yield "holdout reserves training categories", replace(
        source, 'scenarios="$RUNNER_TEMP/recorder-private/holdout"', 'scenarios="$RUNNER_TEMP/caller/corpus/scenarios"'
    )
    yield "holdout audit in artifact", replace(source, 'elif [[ "$SCENARIO_SET" == training ]]; then\n                # Reconcile', 'else\n                # Reconcile')
    yield "second audit copy", replace(
        source, '          printf \'0\\n\' > "$dir/uploaded.json"\n',
        '          printf \'0\\n\' > "$dir/uploaded.json"\n          cp -- "$RUNNER_TEMP/gateway-out/audit.jsonl" "$RUNNER_TEMP/external/audit.jsonl"\n',
    )
    yield "audit copy outside the pinned block", replace(
        source, '              count \'uploaded objects\' uploaded.json \'.\'\n',
        '              count \'uploaded objects\' uploaded.json \'.\'\n              cat "$RUNNER_TEMP/external/audit.jsonl" >&2\n',
    )
    yield "recorder without stdout cap", replace(
        source, '| head -c 1048576 > "$private/report.json"', '> "$private/report.json"'
    )
    yield "writable scenario mount", replace(source, 'target=/scenarios,readonly', 'target=/scenarios')
    yield "holdout artifact path", replace(
        source, "/external/training-recordings/**/*.jsonl", "/recorder-private/**/*.jsonl"
    )
    yield "publish without always()", weaken_guard(source, "Publish corpus recordings")
    yield "delete record preflight", delete_step(source, "Check record scenarios")
    yield "recorder in acceptance", replace(
        source, "id: recorder\n        if: steps.reserve.outputs.reserved == 'true' && inputs.mode == 'record'",
        "id: recorder\n        if: steps.reserve.outputs.reserved == 'true'",
    )

    yield "notify with OIDC", replace(source, "      issues: write\n", "      issues: write\n      id-token: write\n")
    record = "  record:\n    needs: external\n"
    yield "record without always()", replace(source, record + "    if: ${{ always() }}\n", record)
    job = source.index("  notify:\n")
    yield "issues write in external", source[:job].replace(
        "      id-token: write\n      contents: read\n",
        "      id-token: write\n      contents: read\n      issues: write\n",
        1,
    ) + source[job:]
    yield "notify without record", replace(source, "    needs: record\n", "    needs: external\n")

    # Holdout protections: each mutation names the rule that must reject it.
    stop, publish = "Stop and remove the containers", "Publish corpus recordings"
    summary_copy = '              cp -- "$out/summary.json" "$RUNNER_TEMP/external/summary.json"\n'
    yield "audit copied by directory", replace(
        source, summary_copy, summary_copy + '              cp -- "$out/audit.jsonl" "$RUNNER_TEMP/external/"\n'
    ), pinned_run(stop)
    uploaded = '          printf \'0\\n\' > "$dir/uploaded.json"\n'
    for name, line in (
        ("audit via the artifact directory variable", 'cp -- "$RUNNER_TEMP/gateway-out/audit.jsonl" "$dir/audit.jsonl"'),
        ("audit under another uploaded name", 'cp -- "$RUNNER_TEMP/gateway-out/audit.jsonl" "$dir/client.log"'),
        ("recorder report as the gateway log", 'cp -- "$private/report.json" "$dir/gateway.log"'),
    ):
        yield name, replace(source, uploaded, uploaded + "          " + line + "\n"), pinned_run(publish)
    stop_env = (f"      - name: {stop}\n        if: {GUARD}\n        env:\n"
                "          MODE: ${{ inputs.mode }}\n          SCENARIO_SET: ${{ inputs.scenario_set }}\n")
    yield "training scenario set in the stop step", replace(
        source, stop_env, stop_env.replace("${{ inputs.scenario_set }}", "training")
    ), PINNED_ENV
    audit_line = '            audit="$out/audit.jsonl"\n'
    yield "mode assignment before the pinned block", replace(
        source, audit_line, "            MODE=acceptance\n" + audit_line
    ), pinned_run(stop)
    yield "holdout client report from the full report", replace(
        source, 'cp -- "$private/counts.json" "$dir/client.json"', 'cp -- "$private/report.json" "$dir/client.json"'
    ), pinned_run(publish)
    yield "holdout reconcile branch disabled", replace(
        source, 'if [[ "$MODE" == record && "$SCENARIO_SET" == holdout && -f "$result" ]]; then', "if false; then"
    ), pinned_run(RECONCILE)
    yield "training recordings staged for holdout", replace(
        source, '          if [[ "$SCENARIO_SET" == training ]]; then\n            # Stage regular files',
        "          if true; then\n            # Stage regular files",
    ), pinned_run(publish)
    yield "evidence command output in the log", replace(
        source, '-reconcile "$RUNNER_TEMP/recorder-private/reconcile.json" 2>/dev/null)"; then',
        '-reconcile "$RUNNER_TEMP/recorder-private/reconcile.json")"; then',
    ), pinned_run(EVIDENCE)
    yield "summary writes through the artifact directory variable", replace(
        source, '          dir="$RUNNER_TEMP/external"\n          count() {',
        '          dir="$RUNNER_TEMP/external"\n          cp -- "$RUNNER_TEMP/gateway-out/audit.jsonl" "$dir/gateway.log"\n          count() {',
    ), pinned_run("Summarize the external calls")
    yield "delete evidence step", delete_step(source, EVIDENCE)
    yield "evidence without always()", weaken_guard(source, EVIDENCE)
    exit_line = '          status="$RUNNER_TEMP/external/gateway-exit"\n'
    yield "audit written through the exit status variable", replace(
        source, exit_line, exit_line + '          cp -- "$RUNNER_TEMP/gateway-out/audit.jsonl" "$status"\n'
    ), pinned_run(EXIT_CHECK)
    reservation = '          cp -- "$reservation" "$RUNNER_TEMP/external/reservation.json"\n'
    yield "holdout scenarios copied as the reservation", replace(
        source, reservation, '          reservation=("$RUNNER_TEMP"/recorder-private/holdout/*/*.yaml)\n' + reservation
    ), pinned_run("Reserve the job's external calls")
    pull_body = '        run: |\n          docker pull --quiet "$CHECK_IMAGE" >/dev/null\n          '
    yield "artifact write in an unpinned step", replace(
        source, pull, pull_body + 'cp -- "$RUNNER_TEMP/recorder-private/report.json" "$RUNNER_TEMP/external/client.log"'
    ), OUTSIDE_WRITE
    yield "acceptance output line in another step", replace(
        source, pull, pull_body + 'cat "$RUNNER_TEMP/gateway-out/audit.jsonl" \\\n            | head -c 1048576 > "$RUNNER_TEMP/external/client.json"'
    ), OUTSIDE_WRITE
    yield "artifact path split by a line continuation", replace(
        source, pull, pull_body + 'printf x > "$RUNNER_TEMP/exter\\\n          nal/client.log"'
    ), OUTSIDE_WRITE
    for name, command in (
        ("holdout check result read in the pull step", 'cat "$RUNNER_TEMP/recorder-private/check.json"'),
        ("gateway output read in the pull step", 'ls "$RUNNER_TEMP/gateway-out"'),
        ("private path split by a line continuation", 'cat "$RUNNER_TEMP/recorder-pri\\\n          vate/check.json"'),
    ):
        yield name, replace(source, pull, pull_body + command), OUTSIDE_PRIVATE
    yield "holdout listing in the gateway step", replace(
        source, '          sudo chown -R 65534:65534 "$RUNNER_TEMP/gateway-out"\n',
        '          sudo chown -R 65534:65534 "$RUNNER_TEMP/gateway-out"\n          ls "$RUNNER_TEMP/recorder-private/holdout"\n',
    ), OUTSIDE_PRIVATE
    yield "holdout download with a listing", replace(
        source, '            -dir "$RUNNER_TEMP/recorder-private/holdout"\n',
        '            -dir "$RUNNER_TEMP/recorder-private/holdout"\n          ls -R "$RUNNER_TEMP/recorder-private/holdout"\n',
    ), pinned_run(HOLDOUT)
    yield "scenario check result printed", replace(
        source, "          printf 'Scenario violations: %s\\n' \"$count\"\n",
        "          printf 'Scenario violations: %s\\n' \"$count\"\n          cat \"$RUNNER_TEMP/recorder-private/check.json\"\n",
    ), pinned_run(CHECK_SCENARIOS)
    yield "holdout download with an extra env", replace(
        source, "          CORPUS_NAME: ${{ inputs.corpus_name }}\n          FACTORY_GCP_WIF_PROVIDER",
        "          CORPUS_NAME: ${{ inputs.corpus_name }}\n          DEBUG: '1'\n          FACTORY_GCP_WIF_PROVIDER",
    ), PINNED_ENV
    receiver = "pass receiver_url only to the validation and gateway steps"
    yield "receiver address in the recorder step", replace(
        source, "          RECORDER_ACCOUNT: ${{ inputs.gcp_ext_record_service_account }}\n",
        "          RECORDER_ACCOUNT: ${{ inputs.gcp_ext_record_service_account }}\n          RECEIVER_URL: ${{ inputs.receiver_url }}\n",
    ), receiver
    yield "fixed receiver address", replace(
        source, "          FACTORY_RECEIVER_URL: ${{ inputs.receiver_url }}\n",
        "          FACTORY_RECEIVER_URL: https://receiver.example # receiver_url\n",
    ), receiver
    reserve_step = "      - name: Reserve the job's external calls\n"
    yield "extra upload-artifact step", replace(
        source, reserve_step, "      - uses: actions/upload-artifact@v7.0.2\n        with:\n          name: debug\n"
        "          path: ${{ runner.temp }}/recorder-private\n" + reserve_step,
    ), "use only the checkout, setup-go, and upload-artifact actions in job external"
    pull_step = "      - name: Pull the container image\n        if: steps.reserve.outputs.reserved == 'true'\n"
    for name, field in (("env", "        env:\n          OUT: ${{ runner.temp }}/external\n"),
                        ("working-directory", "        working-directory: ${{ runner.temp }}/external\n")):
        yield f"artifact directory in step {name}", replace(source, pull_step, pull_step + field), \
            "keep the artifact directory out of env and working-directory in step"
    for name, command in (
        ("mode written to the job environment", "printf 'MODE=acceptance\\n' >> \"$GITHUB_ENV\""),
        ("scenario set assigned by default expansion", ': "${SCENARIO_SET:=training}"'),
    ):
        yield name, replace(source, pull, '        run: |\n          docker pull --quiet "$CHECK_IMAGE" >/dev/null\n          ' + command), ASSIGNMENT
    yield "mode override in step env", replace(
        source, "          CGO_ENABLED: '0'\n          MODE: ${{ inputs.mode }}\n", "          CGO_ENABLED: '0'\n          MODE: acceptance\n"
    ), "set MODE and SCENARIO_SET only from inputs in step"
    yield "scenario set in job env", replace(
        source, "    env:\n      CHECK_IMAGE:", "    env:\n      SCENARIO_SET: training\n      CHECK_IMAGE:"
    ), "set MODE and SCENARIO_SET only in step env of job external"


def check_parsers(source, temp):
    for directory in (".github/workflows", "poc/caller"):
        shutil.copytree(ROOT / directory, temp / directory)
    (temp / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/check-workflows.sh", temp / "scripts/check-workflows.sh")
    for shim in ("offline", "ruby"):
        (temp / shim).mkdir()
        names = ("gh", "python3") if shim == "ruby" else ("gh",)
        for name in names:
            path = temp / shim / name
            path.write_text("#!/bin/sh\nexit 127\n")
            path.chmod(0o755)
    envs = [
        dict(os.environ, PATH=f"{temp / shim}{os.pathsep}{os.environ['PATH']}")
        for shim in ("offline", "ruby")
    ]

    print("case\tPython\tRuby")
    for name, edited, *message in [("repository", source), *mutations(source)]:
        (temp / WORKFLOW).write_text(edited)
        codes = []
        expected = 0 if name == "repository" else 1
        for parser, env in zip(("Python", "Ruby"), envs):
            run = subprocess.run(["bash", "scripts/check-workflows.sh"], cwd=temp, env=env, capture_output=True, text=True)
            codes.append(run.returncode)
            assert run.returncode == expected, (name, parser, run.returncode, run.stderr)
            if expected:
                assert run.stderr.startswith(f"{WORKFLOW}:"), (name, parser, run.stderr)
                assert not message or message[0] in run.stderr, (name, parser, run.stderr)
        print(name, *codes, sep="\t")

    (temp / WORKFLOW).write_text(source)
    for workflow in AUDIT_WORKFLOWS:
        original = (ROOT / workflow).read_text()
        rejected = [
            ("audit record with continue-on-error", "        id: audit\n", "        id: audit\n        continue-on-error: true\n"),
        ]
        if workflow == RUN_WORKFLOW:
            check_step = "use the pinned run text for the step 'Check the patch and merge the record' in job check"
            stage_step = "use the pinned run text for the step 'Stage the check artifact' in job check"
            uploads = "upload only the check record and the staged check files from job check"
            verdict_path = "            ${{ runner.temp }}/gate-verdict.json\n"
            fail_step = "      - name: Fail on a check infrastructure error\n"
            rejected.extend([
                ("check without gate", "    needs: [start, collect, gate]\n", "    needs: [start, collect]\n"),
                ("gate without collect", "  gate:\n    needs: collect\n", "  gate:\n    needs: start\n"),
                ("ticket check without -emubox", '              -emubox "$RUNNER_TEMP/bin/emubox" -work-id',
                 "              -work-id", check_step),
                ("ticket check with the direct runner", "-runner docker -image", "-runner direct -image", check_step),
                ("ticket check with the delivered comparison file", '-covercheck "$RUNNER_TEMP/bin/covercheck" -policy policy/',
                 '-covercheck "$RUNNER_TEMP/bin/covercheck" -policy "$RUNNER_TEMP/artifacts/p0-product/', check_step),
                ("staging copies a replay report", "for name in gate-patch.diff gate-verdict.json; do",
                 "for name in gate-patch.diff gate-verdict.json after-steps.json; do", stage_step),
                ("check artifact uploads the work directory", verdict_path,
                 verdict_path + "            ${{ runner.temp }}/work\n", uploads),
                ("extra upload step in the check job", fail_step,
                 "      - uses: actions/upload-artifact@v7.0.2\n        with:\n          name: p0-work\n"
                 "          path: ${{ runner.temp }}/work\n" + fail_step, uploads),
                ("pinned check step renamed", "      - name: Check the patch and merge the record\n",
                 "      - name: Check the patch\n", "define each pinned checkpatch and staging step once in job check"),
            ])
        if workflow == CHECK_WORKFLOW:
            rejected.append(("check-only without gate", "    needs: gate\n", "    needs: []\n"))
        for name, before, after, *message in rejected:
            (temp / workflow).write_text(replace(original, before, after))
            codes = []
            for parser, env in zip(("Python", "Ruby"), envs):
                run = subprocess.run(["bash", "scripts/check-workflows.sh"], cwd=temp, env=env, capture_output=True, text=True)
                codes.append(run.returncode)
                assert run.returncode == 1 and run.stderr.startswith(f"{workflow}:"), (name, parser, run.stderr)
                assert not message or message[0] in run.stderr, (name, parser, run.stderr)
            print(name, *codes, sep="\t")
        (temp / workflow).write_text(original)

    reconcile = (ROOT / RECONCILE_WORKFLOW).read_text()
    for name, edited, expected in (
        ("reconciliation workflow", reconcile, 0),
        ("reconciliation notify needs wrong job", replace(reconcile, "    needs: reconcile", "    needs: record"), 1),
        ("reconciliation writes Actions", replace(reconcile, "      actions: read", "      actions: write"), 1),
        ("reconciliation shallow checkout", replace(reconcile, "          fetch-depth: 0", "          fetch-depth: 1"), 1),
        ("reconciliation action outside existing lock", replace(reconcile, "actions/upload-artifact@v7.0.2", "actions/upload-artifact@v9.0.0"), 1),
    ):
        (temp / RECONCILE_WORKFLOW).write_text(edited)
        codes = []
        for parser, env in zip(("Python", "Ruby"), envs):
            run = subprocess.run(["bash", "scripts/check-workflows.sh"], cwd=temp, env=env, capture_output=True, text=True)
            codes.append(run.returncode)
            assert run.returncode == expected, (name, parser, run.returncode, run.stderr)
            if expected:
                assert run.stderr.startswith(f"{RECONCILE_WORKFLOW}:"), (name, parser, run.stderr)
        print(name, *codes, sep="\t")

    (temp / RECONCILE_WORKFLOW).write_text(reconcile)

    holdout = (ROOT / HOLDOUT_WORKFLOW).read_text()
    for name, before, after, message in (
        ("holdout top-level permissions", "permissions: {}", "permissions: read-all", "set top-level permissions to {}"),
        ("holdout build can write", "      contents: read", "      contents: write", "pinned permissions for job build"),
        ("holdout measure can write", "      id-token: write", "      id-token: write\n      contents: write",
         "pinned permissions for job measure"),
        ("holdout land can mint OIDC tokens", "      contents: write", "      contents: write\n      id-token: write",
         "pinned permissions for job land"),
        ("holdout replay exposes stderr", '-out "$private/summary.json" >/dev/null 2>&1; then',
         '-out "$private/summary.json" >/dev/null; then', "pinned holdout replay command"),
        ("holdout replay uses training mode", "-mode holdout", "-mode training", "pinned holdout replay command"),
        ("holdout measure has an unpinned image", "      id-token: write\n    env:\n      CHECK_IMAGE: golang:1.26.11-bookworm@sha256:",
         "      id-token: write\n    env:\n      CHECK_IMAGE: image:latest #", "pin the measure image"),
        ("holdout build has an unpinned image", "      CHECK_IMAGE: golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0\n    outputs:",
         "      CHECK_IMAGE: image:latest\n    outputs:", "pin the baseline build runner, image and job keys"),
        ("holdout emulator bypasses build script", '"$CHECK_IMAGE" bash /p0-build-tree.sh /tree /out',
         'go build -o "$tools/product/emulator" ./cmd/google-cloud-emulator', "use the pinned run text"),
        ("holdout factory build uses host networking",
         'tools="$RUNNER_TEMP/baseline-tools"\n          docker run --rm --network none',
         'tools="$RUNNER_TEMP/baseline-tools"\n          docker run --rm --network host', "use the pinned run text"),
        ("holdout ignores the resolved baseline", "name: Write the holdout metric\n        env:\n          BASELINE: ${{ needs.build.outputs.baseline }}",
         "name: Write the holdout metric\n        env:\n          BASELINE: ${{ inputs.baseline }}", "use the resolved build baseline"),
        ("holdout does not read the product baseline pointer", "pointer=corpus/HOLDOUT_BASELINE",
         "pointer=corpus/OTHER", "use the pinned run text"),
        ("holdout uploads private files", "path: ${{ runner.temp }}/holdout-metric.json",
         "path: ${{ runner.temp }}/holdout-private", "upload only the holdout metric file"),
    ):
        (temp / HOLDOUT_WORKFLOW).write_text(replace(holdout, before, after))
        codes = []
        for parser, env in zip(("Python", "Ruby"), envs):
            run = subprocess.run(["bash", "scripts/check-workflows.sh"], cwd=temp, env=env, capture_output=True, text=True)
            codes.append(run.returncode)
            assert run.returncode == 1 and run.stderr.startswith(f"{HOLDOUT_WORKFLOW}:"), (name, parser, run.stderr)
            assert message in run.stderr, (name, parser, run.stderr)
        print(name, *codes, sep="\t")
    (temp / HOLDOUT_WORKFLOW).write_text(holdout)

    rerecord = (ROOT / RERECORD_WORKFLOW).read_text()
    caller = (ROOT / RERECORD_CALLER).read_text()
    holdout_report = '-report "$RUNNER_TEMP/rerecord-holdout.json" >/dev/null 2>&1; then'
    replay = '          "${replay[@]}" -regenerate-tickets'
    ticket_permissions = ("  tickets:\n    needs: [build, training]\n    runs-on: ubuntu-24.04\n"
                          "    timeout-minutes: 45\n    permissions:\n      contents: read\n")
    for file, original, name, before, after, reason in (
        (RERECORD_WORKFLOW, rerecord, "tickets can mint tokens", ticket_permissions,
         ticket_permissions + "      id-token: write\n", "pinned permissions for job tickets"),
        (RERECORD_WORKFLOW, rerecord, "holdout checks out product", '      - name: Prepare the holdout baseline\n',
         '      - uses: actions/checkout@v7.0.1\n        with:\n          persist-credentials: false\n'
         '      - name: Prepare the holdout baseline\n', "pinned steps in holdout"),
        (RERECORD_WORKFLOW, rerecord, "holdout shell traces its commands", '      - name: Prepare the holdout baseline\n',
         '      - name: Prepare the holdout baseline\n        shell: bash -x {0}\n', "pin the keys and env"),
        (RERECORD_WORKFLOW, rerecord, "holdout leaks command stderr", holdout_report,
         holdout_report.replace(" 2>&1", ""), "use the pinned run text"),
        (RERECORD_WORKFLOW, rerecord, "holdout uploads private files", 'path: ${{ runner.temp }}/rerecord-holdout.json',
         'path: ${{ runner.temp }}/holdout-private', "upload only the counts report"),
        (RERECORD_WORKFLOW, rerecord, "holdout cleanup is conditional", '        if: always()\n',
         '        if: success()\n', "pin the keys and env"),
        (RERECORD_WORKFLOW, rerecord, "training runs the product emulator", '          mkdir -p corpus/recordings "$output"\n',
         '          mkdir -p corpus/recordings "$output"\n          ./untrusted-product-code\n', "use the pinned run text"),
        (RERECORD_WORKFLOW, rerecord, "tickets skip regeneration", replay,
         '          "${replay[@]}"', "use the pinned run text"),
        (RERECORD_WORKFLOW, rerecord, "tickets accept a failed before replay", ' || exit "$status"\n',
         ' || true\n', "use the pinned run text"),
        (RERECORD_WORKFLOW, rerecord, "land uses the holdout report", 'training_report="$RUNNER_TEMP/rerecord-training/report.json"',
         'training_report="$RUNNER_TEMP/rerecord-holdout/rerecord-holdout.json"', "use the pinned run text"),
        (RERECORD_WORKFLOW, rerecord, "re-recording factory build uses host networking",
         'tools="$RUNNER_TEMP/baseline-tools"\n          docker run --rm --network none',
         'tools="$RUNNER_TEMP/baseline-tools"\n          docker run --rm --network host', "use the pinned run text"),
        (RERECORD_WORKFLOW, rerecord, "land can mint tokens", '      contents: write\n',
         '      contents: write\n      id-token: write\n', "pinned permissions for job land"),
        (RERECORD_WORKFLOW, rerecord, "land executes checked-out code", '          git add -u\n',
         '          git add -u\n          ./untrusted-product-code\n', "use the pinned run text"),
        (RERECORD_CALLER, caller, "caller uses the weekly account", "vars.FACTORY_GCP_RERECORD_SERVICE_ACCOUNT",
         "vars.FACTORY_GCP_HOLDOUT_SERVICE_ACCOUNT", "use the re-recording service account"),
    ):
        (temp / file).write_text(replace(original, before, after))
        codes = []
        for parser, env in zip(("Python", "Ruby"), envs):
            run = subprocess.run(["bash", "scripts/check-workflows.sh"], cwd=temp, env=env, capture_output=True, text=True)
            codes.append(run.returncode)
            assert run.returncode == 1 and run.stderr.startswith(f"{file}:"), (name, parser, run.returncode, run.stderr)
            assert reason in run.stderr, (name, parser, run.stderr)
        (temp / file).write_text(original)
        print(name, *codes, sep="\t")


def check_holdout_steps(temp):
    workflow = yaml.safe_load((ROOT / HOLDOUT_WORKFLOW).read_text())
    jobs = workflow["jobs"]
    for job in jobs.values():
        for step in job["steps"]:
            if "run" in step:
                subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)

    resolver = next(step["run"] for step in jobs["build"]["steps"] if step.get("id") == "baseline")
    checkout = temp / "holdout-resolver"
    (checkout / "corpus").mkdir(parents=True)
    pointer = checkout / "corpus/HOLDOUT_BASELINE"
    output = checkout / "output"
    date = checkout / "date"
    date.write_text(f"""#!{sys.executable}
import datetime
import sys
assert sys.argv[1:3] == ["-u", "-d"] and sys.argv[-1] == "+%F"
print(datetime.date.fromisoformat(sys.argv[3]).isoformat())
""")
    date.chmod(0o755)
    for contents, fallback, expected in (
        (None, "2026-12-01", "2026-12-01"),
        (b"2026-12-08\n", "bad fallback", "2026-12-08"),
        (b"2026-12-08", "", "2026-12-08"),
        (b"2026-02-30\n", "2026-12-01", None),
        (b"2026-12-08\n\n", "2026-12-01", None),
        (b"", "2026-12-01", None),
        (None, "bad fallback", None),
    ):
        if contents is None:
            pointer.unlink(missing_ok=True)
        else:
            pointer.write_bytes(contents)
        output.write_text("")
        env = dict(os.environ, PATH=f"{checkout}{os.pathsep}{os.environ['PATH']}",
                   BASELINE=fallback, GITHUB_OUTPUT=str(output))
        run = subprocess.run(["bash", "-e", "-c", resolver], cwd=checkout, env=env, capture_output=True, text=True)
        assert run.returncode == (0 if expected else 1), (contents, run)
        assert output.read_text() == (f"baseline={expected}\n" if expected else ""), (contents, run)

    runner = temp / "holdout-runner"
    tools = runner / "holdout-tools"
    private = runner / "holdout-private"
    tools.mkdir(parents=True)
    private.mkdir()
    replay = tools / "replay"
    replay.write_text("""#!/bin/bash
[[ $1 == -mode && $2 == holdout ]] || exit 9
printf 'private stdout\\n'
printf 'private stderr\\n' >&2
exit "$STUB_STATUS"
""")
    replay.chmod(0o755)
    steps = {step.get("name"): step.get("run") for step in jobs["measure"]["steps"]}
    env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1", CHECK_IMAGE="stub")
    for status, expected, stderr in (("0", 0, ""), ("2", 1, "holdout replay failed\n")):
        run = subprocess.run(["bash", "-e", "-c", steps["Replay the holdout baseline"]],
                             env=dict(env, STUB_STATUS=status), capture_output=True, text=True)
        assert (run.returncode, run.stdout, run.stderr) == (expected, "", stderr), run
        (private / "sock").rmdir()
    subprocess.run(["bash", "-e", "-c", steps["Remove private holdout files"]], env=env, check=True)
    assert not private.exists()

    def git(directory, *args):
        return subprocess.run(["git", "-C", str(directory), *args], check=True, capture_output=True, text=True).stdout

    remote, product, other = (temp / name for name in ("holdout-remote", "holdout-product", "holdout-other"))
    git(temp, "init", "--bare", "--initial-branch=main", str(remote))
    git(temp, "clone", str(remote), str(other))
    git(other, "checkout", "-b", "main")
    git(other, "-c", "user.name=Test", "-c", "user.email=test@localhost", "commit", "--allow-empty", "-m", "initial")
    git(other, "push", "origin", "main")
    git(temp, "clone", str(remote), str(product))

    metric = dict(time="2026-12-07T03:17:00Z", product_commit="a" * 40, baseline="2026-12-01",
                  scenarios=3, steps=4, matching_steps=3, match_rate=0.75)
    metrics_path = Path("metrics/holdout.jsonl")
    (other / metrics_path).parent.mkdir()
    previous = json.dumps(dict(metric, product_commit="b" * 40)) + "\n"
    (other / metrics_path).write_text(previous)
    git(other, "add", "--", str(metrics_path))
    git(other, "-c", "user.name=Test", "-c", "user.email=test@localhost", "commit", "-m", "concurrent measurement")
    git(other, "push", "origin", "main")

    artifact = runner / "holdout-metric" / "holdout-metric.json"
    artifact.parent.mkdir()
    line = json.dumps(metric) + "\n"
    artifact.write_text(line)
    land = next(step for step in jobs["land"]["steps"] if step.get("name") == "Append and push the holdout metric")
    land_env = {key: value for key, value in land["env"].items() if not value.startswith("${{")}
    run = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", land["run"]], cwd=product,
                         env=dict(env, **land_env, GITHUB_TOKEN="stub", DEFAULT_BRANCH="main"),
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert git(remote, "show", f"main:{metrics_path}") == previous + line
    assert git(remote, "log", "-1", "--format=%an%n%B", "main").strip() == (
        "github-actions[bot]\nmetrics: holdout measurement 2026-12-01 at aaaaaaa"
    )
    assert git(remote, "diff", "--name-only", "main^", "main").strip() == str(metrics_path)
    print("holdout run blocks: passed (stubbed replay and concurrent local pushes)")


def check_rerecord_steps(temp):
    jobs = yaml.safe_load((ROOT / RERECORD_WORKFLOW).read_text())["jobs"]
    steps = {step["name"]: step for job in jobs.values() for step in job["steps"] if "run" in step}
    for step in steps.values():
        subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)

    runner = temp / "rerecord-runner"
    tools = runner / "rerecord-tools"
    tools.mkdir(parents=True)
    corpus = tools / "corpus"
    corpus.write_text("""#!/bin/bash
set -e
case "$1" in
    fetch-*) phase=download ;;
    rerecord)
        phase=compare
        [[ "$2" == -mode && "$3" == holdout ]]
        printf '{"mode":"holdout","scenarios":1,"excluded_count":0,"carried_over_count":0,"steps":1,"changed_steps":0,"new_steps":0}\n' > "${!#}"
        ;;
    publish-baseline) phase=publish ;;
    pack-rerecord) touch "${!#}"; exit 0 ;;
    apply-rerecord)
        rm -- corpus/recordings/secretmanager/old.jsonl
        printf 'pass one\n' > corpus/recordings/secretmanager/new.jsonl
        mkdir -p issues/closed
        mv -- issues/open/stale.md issues/closed/stale.md
        if [[ "${EXTRA_PATH:-}" ]]; then printf 'unexpected\n' > "$EXTRA_PATH"; fi
        exit 0
        ;;
    *) exit 9 ;;
esac
printf 'private stdout\n'
printf 'private stderr\n' >&2
[[ "$STUB_FAIL" != "$phase" ]]
""")
    corpus.chmod(0o755)
    env = dict(os.environ, RUNNER_TEMP=str(runner), CORPUS_NAME="example",
               PASS1="1-1", PASS2="2-1", BASELINE="2026-12-09", PREVIOUS_BASELINE="2026-12-01")

    def run_step(name, cwd, **extra_env):
        step = steps[name]
        literals = {key: value for key, value in step.get("env", {}).items() if not value.startswith("${{")}
        return subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=cwd,
                              env=dict(env, **literals, **extra_env), capture_output=True, text=True)

    for phase, message in (("", ""), ("download", "holdout download failed"),
                           ("compare", "holdout re-recording failed"), ("publish", "holdout publication failed")):
        result = run_step("Prepare the holdout baseline", temp, STUB_FAIL=phase)
        assert (result.returncode, result.stdout, result.stderr) == (
            (1, "", message + "\n") if phase else (0, "", "")
        ), result
        assert run_step("Remove private holdout files", temp).returncode == 0
        assert not (runner / "holdout-private").exists()

    def git(directory, *args):
        return subprocess.run(["git", "-C", str(directory), *args], check=True, capture_output=True, text=True).stdout

    remote, seed, product = (temp / name for name in ("rerecord-remote", "rerecord-seed", "rerecord-product"))
    git(temp, "init", "--bare", "--initial-branch=main", str(remote))
    git(temp, "clone", str(remote), str(seed))
    git(seed, "checkout", "-b", "main")
    recordings = seed / "corpus/recordings/secretmanager"
    recordings.mkdir(parents=True)
    (recordings / "old.jsonl").write_text("old recording\n")
    (seed / "issues/open").mkdir(parents=True)
    (seed / "issues/open/stale.md").write_text("old issue\n")
    (seed / "README.md").write_text("preserve\n")
    (seed / "metrics/rerecord").mkdir(parents=True)
    previous_report = "metrics/rerecord/2026-12-01.json"
    (seed / previous_report).write_text('{"mode":"training"}\n')
    git(seed, "add", ".")
    git(seed, "-c", "user.name=Test", "-c", "user.email=test@localhost", "commit", "-m", "initial")
    git(seed, "push", "origin", "main")
    git(temp, "clone", str(remote), str(product))
    base = git(product, "rev-parse", "HEAD").strip()
    line = '{"metric":"stubbed"}\n'
    (runner / "rerecord-metric.json").write_text(line)

    replay = tools / "replay"
    replay.write_text("""#!/bin/bash
if [[ " $* " == *" -regenerate-tickets "* ]]; then
    printf '{"steps":1,"matching_steps":1}\n' > "${!#}"
    exit "$AFTER_EXIT"
fi
if [[ -n "$BEFORE_JSON" ]]; then printf '%s' "$BEFORE_JSON" > "${!#}"; fi
exit "$BEFORE_EXIT"
""")
    (tools / "emubox").touch()
    (tools / "product").mkdir()
    (tools / "product/emulator").touch()
    (tools / "product-commit.txt").write_text(base + "\n")
    training = runner / "rerecord-training"
    training.mkdir()
    summary = '{"mode":"training","steps":1,"matching_steps":0,"tool_errors":["stale recording"]}'
    for name, before_exit, before_json, after_exit, want in (
        ("clean before", 0, summary, 0, 0),
        ("stale before", 2, summary, 0, 0),
        ("failed before", 1, summary, 0, 1),
        ("missing before", 2, "", 0, 1),
        ("invalid before", 0, "{", 0, 1),
        ("missing count", 2, '{"steps":1}', 0, 1),
        ("fractional count", 2, '{"steps":1,"matching_steps":0.5}', 0, 1),
        ("boolean count", 2, '{"steps":true,"matching_steps":0}', 0, 1),
        ("multiple summaries", 2, summary + "\n" + summary, 0, 1),
        ("failed after", 2, summary, 2, 2),
    ):
        result = run_step("Replay training and regenerate tickets", product, PRODUCT_COMMIT=base,
                          GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1", CHECK_IMAGE="stub",
                          BEFORE_EXIT=str(before_exit), BEFORE_JSON=before_json, AFTER_EXIT=str(after_exit))
        assert result.returncode == want, (name, result)
        patch = runner / "rerecord-patch"
        assert (patch / "patch.tar").exists() == (want == 0), name
        if want == 0:
            assert json.loads((patch / "before.json").read_text()) == {"mode": "training", "steps": 1, "matching_steps": 0}
        shutil.rmtree(patch)
        shutil.rmtree(runner / "rerecord-sock")
        (runner / "rerecord-before.json").unlink(missing_ok=True)
        git(product, "reset", "--hard")
        git(product, "clean", "-fd")

    commit = "Commit the re-recorded baseline"
    moved = run_step(commit, product, PRODUCT_COMMIT="a" * 40)
    assert (moved.returncode, moved.stderr) == (1, "product moved during re-recording\n"), moved
    assert git(product, "status", "--porcelain") == ""
    training_report = training / "report.json"
    for invalid in (None, '{"mode":"holdout"}', '{"mode":"training"}{"more":true}', '{"mode":"training","bad":NaN}',
                    '{"mode":"training"}' + " " * (1 << 20)):
        if invalid is not None:
            training_report.write_text(invalid)
        result = run_step(commit, product, PRODUCT_COMMIT=base)
        assert result.returncode == 1 and git(product, "status", "--porcelain") == "", result
    real_report = training / "real.json"
    training_line = '{"mode":"training","changed":[{"step":"training-step"}]}\n'
    real_report.write_text(training_line)
    training_report.unlink()
    training_report.symlink_to(real_report)
    result = run_step(commit, product, PRODUCT_COMMIT=base)
    assert result.returncode == 1 and git(product, "status", "--porcelain") == "", result
    training_report.unlink()
    training_report.write_text(training_line)
    for extra_path in ("README.md", previous_report, "metrics/rerecord/other.json"):
        outside = run_step(commit, product, PRODUCT_COMMIT=base, EXTRA_PATH=extra_path)
        assert (outside.returncode, outside.stderr) == (1, "unexpected path modified during re-recording\n"), outside
        assert git(product, "rev-parse", "HEAD").strip() == base
        git(product, "reset", "--hard")
        git(product, "clean", "-fd")
    done = run_step(commit, product, PRODUCT_COMMIT=base)
    assert done.returncode == 0, done

    push = "Push the re-recording commit"
    push_env = {"PRODUCT_COMMIT": base, "GITHUB_TOKEN": "stub", "DEFAULT_BRANCH": "main"}
    git(seed, "-c", "user.name=Test", "-c", "user.email=test@localhost", "commit", "--allow-empty", "-m", "concurrent change")
    git(seed, "push", "origin", "main")
    rejected = run_step(push, product, **push_env)
    assert (rejected.returncode, rejected.stderr) == (1, "could not push re-recording commit\n"), rejected
    git(remote, "update-ref", "refs/heads/main", base)
    pushed = run_step(push, product, **push_env)
    assert pushed.returncode == 0, pushed
    assert git(remote, "rev-parse", "main^").strip() == base
    assert git(remote, "log", "-1", "--format=%an%n%B", "main").strip() == (
        "github-actions[bot]\ncorpus: re-record baseline 2026-12-09"
    )
    assert git(remote, "show", "main:corpus/HOLDOUT_BASELINE") == "2026-12-09\n"
    assert git(remote, "show", "main:metrics/rerecord.jsonl") == line
    assert git(remote, "show", "main:metrics/rerecord/2026-12-09.json") == training_line
    assert git(remote, "show", "main:" + previous_report) == '{"mode":"training"}\n'
    assert git(remote, "show", "main:corpus/recordings/secretmanager/new.jsonl") == "pass one\n"
    assert git(remote, "show", "main:issues/closed/stale.md") == "old issue\n"
    assert sorted(git(remote, "diff", "--name-only", "--no-renames", "main^", "main").splitlines()) == [
        "corpus/HOLDOUT_BASELINE", "corpus/recordings/secretmanager/new.jsonl",
        "corpus/recordings/secretmanager/old.jsonl", "issues/closed/stale.md",
        "issues/open/stale.md", "metrics/rerecord.jsonl", "metrics/rerecord/2026-12-09.json",
    ]
    print("re-recording run blocks: passed (private output and guarded local push)")


def check_run_steps(source, temp):
    job = yaml.safe_load(source)["jobs"]["external"]
    assert job["concurrency"] == {"group": "factory-external", "cancel-in-progress": False}
    steps = {step["name"]: step["run"] for step in job["steps"] if "run" in step}
    for script in steps.values():
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
    external = temp / "external"
    external.mkdir()
    summary = temp / "job-summary"
    docker_log = temp / "docker-log"
    env = dict(os.environ, RUNNER_TEMP=str(temp), GITHUB_STEP_SUMMARY=str(summary), MODE="acceptance")

    def step(name, expected=0, stub="", **values):
        run = subprocess.run(["bash", "-c", stub + steps[name]], env=dict(env, **values), capture_output=True, text=True)
        assert run.returncode == expected, (name, run.returncode, run.stderr)

    stop_stub = r'''
docker() {
  printf '%s\n' "$1" >> "$RUNNER_TEMP/docker-log"
  case "$1" in
    stop) return "$STOP_STATUS" ;;
    inspect)
      [[ "$*" == "inspect --format {{.State.ExitCode}} p0-ext-gateway" ]] || return 1
      if [[ -n "$EXIT_CODE" ]]; then printf '%s\n' "$EXIT_CODE"; else return 1; fi
      ;;
    logs|kill|rm|network) ;;
    *) return 1 ;;
  esac
}
'''
    for stopped, exit_code, killed, verdict in (
        ("0", "0", "false", 0),
        ("0", "1", "false", 1),
        ("0", "137", "true", 1),
        ("1", "0", "true", 1),
        ("1", "", "true", 1),
    ):
        docker_log.write_text("")
        step("Stop and remove the containers", stub=stop_stub, STOP_STATUS=stopped, EXIT_CODE=exit_code)
        assert (external / "gateway-exit").read_text() == f"{exit_code} {killed}\n"
        calls = docker_log.read_text().splitlines()
        assert calls.index("stop") < calls.index("inspect") < calls.index("rm")
        assert ("kill" in calls) == (stopped == "1")
        step(EXIT_CHECK, verdict)
    (external / "gateway-exit").unlink()
    step(EXIT_CHECK, 1)
    assert '-summary "$RUNNER_TEMP/external/summary.json"' in steps[RECONCILE]

    bin_dir = temp / "bin"
    bin_dir.mkdir()
    gateway = bin_dir / "gateway"
    gateway.write_text('#!/bin/bash\n[[ "$1" == reconcile ]] || exit 9\nexit "$RECONCILE_STATUS"\n')
    gateway.chmod(0o755)
    session = bin_dir / "session"
    session.write_text("""#!/bin/bash
[[ "$FACTORY_GCP_WIF_PROVIDER $FACTORY_GCP_SERVICE_ACCOUNT $FACTORY_STATE_BUCKET" == "provider account bucket" ]] || exit 9
printf '%s\n' "$@" >> "$RUNNER_TEMP/stop-args"
""")
    session.chmod(0o755)
    stop_args = temp / "stop-args"
    for result in (0, 1, 2, 4):
        stop_args.write_text("")
        step(RECONCILE, result, RECONCILE_STATUS=str(result), WORK_ID="work-1",
             RECORD_PROJECT="project", RECORD_PROJECT_NUMBER="1", RUN_PREFIX="run",
             FACTORY_GCP_WIF_PROVIDER="provider", FACTORY_GCP_SERVICE_ACCOUNT="account", FACTORY_STATE_BUCKET="bucket")
        expected = ["state", "stop", "-reason", "external reconcile mismatch", "-stage", "external", "-work-id", "work-1"]
        assert stop_args.read_text().splitlines() == (expected if result == 1 else [])

    client_stub = r'''
timeout() {
  [[ "$1 $2 $3" == "--signal=TERM --kill-after=10 300" ]] || return 2
  shift 3
  "$@"
}
docker() {
  [[ "$1" == run ]] || return 3
  if [[ "$CLIENT_STATUS" != 0 ]]; then return "$CLIENT_STATUS"; fi
  head -c 2097152 /dev/zero
}
'''
    params = dict(RUN_PREFIX="r123456789ab", CHECK_IMAGE="test-image", RECORD_PROJECT="example-project",
                  TEST_MEMBER="example-member", RESERVED_READ="1", RESERVED_WRITE="1")
    step("Run the acceptance client", 141, stub=client_stub, CLIENT_STATUS="0", **params)
    assert (external / "client.json").stat().st_size == 1048576
    step("Run the acceptance client", 47, stub=client_stub, CLIENT_STATUS="47", **params)

    (external / "client.json").write_text(json.dumps({"ok": True, "cases": [{"ok": True}, {"ok": False}]}))
    for outcome in ("match", "mismatch", "incomplete"):
        (external / "reconcile.json").write_text(json.dumps({"outcome": outcome, "expected": 2, "actual": 2}))
        summary.write_text("")
        step("Summarize the external calls")
        report = summary.read_text()
        for line in ("client: passed", f"reconcile: {outcome}", "client cases passed: 1", "audit log entries expected: 2"):
            assert f"- {line}\n" in report, report

    injected = "payload\n# injected heading"
    (external / "client.json").write_text(json.dumps({"ok": injected, "cases": []}))
    (external / "reconcile.json").write_text(json.dumps({"outcome": injected, "expected": "42", "actual": -1}))
    summary.write_text("")
    step("Summarize the external calls")
    report = summary.read_text()
    assert "- client: failed\n" in report and "- reconcile: unavailable\n" in report, report
    assert "payload" not in report and "injected" not in report, report
    assert "entries expected:" not in report and "entries found:" not in report, report
    repo = temp / "source"
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.DEVNULL).strip()

    git("init", "-q")
    (repo / "corpus/scenarios/secretmanager").mkdir(parents=True)
    scenario_file = repo / "corpus/scenarios/secretmanager/checked.yaml"
    scenario_file.write_text("first revision")
    (repo / "outside.txt").write_text("outside sparse checkout")
    git("add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "first revision")
    first = git("rev-parse", "HEAD")
    scenario_file.write_text("second revision")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qam", "second revision")
    git_stub = r'''
git() {
  if [[ "$1" == -C && "$3 $4 $5" == "remote add origin" ]]; then
    command git -C "$2" remote add origin "file://$LOCAL_CALLER"
  else
    command git "$@"
  fi
}
'''
    step("Check out training scenarios", stub=git_stub, GITHUB_TOKEN="test-token", CALLER_REPOSITORY="example/caller",
         CALLER_SHA=first, LOCAL_CALLER=str(repo))
    checkout = temp / "caller"
    assert (checkout / "corpus/scenarios/secretmanager/checked.yaml").read_text() == "first revision"
    assert not (checkout / "outside.txt").exists()
    assert "extraheader" not in (checkout / ".git/config").read_text()

    private = temp / "recorder-private"
    private.mkdir()
    recordings = private / "recordings"
    recordings.mkdir()
    (recordings / "secretmanager").mkdir()
    (recordings / "secretmanager/case-one.jsonl").write_text("recording")
    private_report = {
        "scenarios": 2, "recorded": 1, "abandoned": 1, "refused": [{"scenario": "private-case", "step": "private-step", "reason": "private-reason"}],
        "transient": [{"scenario": "private-case", "step": "private-step", "code": "UNAVAILABLE"}], "invalid": [],
        "residual": 0, "swept": 1, "incomplete": True, "calls": {"sm-read": 12},
    }
    publish_stub = r'''sudo() { return 0; }
'''
    corpus = bin_dir / "corpus"
    corpus.write_text('''#!/bin/bash
[[ "$1" == check && "$5" == policy/google-cloud-emulator.yaml && "$7" == 0 ]] || exit 9
printf '%s\n' '{"violations":[{"scenario":"private-case","step":"private-step"}]}'
printf 'private diagnostic\n' >&2
exit 1
''')
    corpus.chmod(0o755)
    preflight = subprocess.run(["bash", "-c", steps["Check record scenarios"]],
                               env=dict(env, SCENARIO_SET="holdout"), capture_output=True, text=True)
    assert (preflight.returncode, preflight.stdout, preflight.stderr) == (1, "Scenario violations: 1\n", "")
    corpus.write_text('''#!/bin/bash
[[ "$1" == publish-recordings && "$3" == example && "$5" == "$SCENARIO_SET" && "$7" == 2 &&
   "${12} ${13}" == "-gateway-audit $RUNNER_TEMP/gateway-out/audit.jsonl" ]] || exit 9
printf '%s\n' "$5" >> "$RUNNER_TEMP/publications"
printf '2\n'
''')
    publish = "Publish corpus recordings"
    report_path = private / "report.json"
    reconcile_path = private / "reconcile.json"
    report_path.write_text(json.dumps(private_report))
    params = dict(stub=publish_stub, PASS="2", CORPUS_NAME="example", SCENARIO_SET="holdout")
    for outcome, residual, expected_count in (("mismatch", 0, 0), ("match", 1, 0), ("incomplete", 0, 2)):
        reconcile_path.write_text(json.dumps({"outcome": outcome}))
        report_path.write_text(json.dumps(dict(private_report, residual=residual)))
        step(publish, **params)
        public_report = (external / "client.json").read_text()
        assert "private-" not in public_report and json.loads(public_report)["refused"] == 1
        assert json.loads(public_report)["abandoned"] == 1
        assert json.loads(public_report)["transient"] == 1 and json.loads(public_report)["invalid"] == 0
        assert json.loads((external / "uploaded.json").read_text()) == expected_count
        assert recordings.is_dir() and not (external / "training-recordings").exists()
    summary.write_text("")
    step("Summarize the external calls", MODE="record")
    assert summary.read_text().splitlines() == [
        "### P0 external recordings", "", "- recorded: 1", "- abandoned: 1", "- refused: 1", "- transient: 1", "- invalid: 0", "- residual: 0",
        "- swept: 1", "- incomplete: 1", "- uploaded objects: 2",
    ]
    step(publish, **dict(params, SCENARIO_SET="training"))
    assert (external / "training-recordings/secretmanager/case-one.jsonl").read_text() == "recording"
    assert (temp / "publications").read_text().splitlines() == ["holdout", "training"]

    # Exercise a record-mode reconcile with private resource names in every array.
    gateway.write_text('''#!/bin/bash
[[ "$1" == reconcile && "$3" == "$RUNNER_TEMP/gateway-out/audit.jsonl" ]] || exit 9
printf '%s\n' '{"outcome":"incomplete","missing_in_cloud_logs":[{"resource":"private-case"}],"unexpected_in_cloud_logs":[{"resource":"private-case"}],"leftover_resources":["private-case"],"unreconciled_forwarded":[{"resource":"private-case"}],"unfinished_intents":[{"resource":"private-case"}]}' > "${@: -1}"
exit 4
''')
    step(RECONCILE, 4, MODE="record", SCENARIO_SET="training", RECORD_PROJECT="project", RECORD_PROJECT_NUMBER="1", RUN_PREFIX="run")
    sanitized = (external / "reconcile.json").read_text()
    assert "private-case" not in sanitized and json.loads(sanitized)["leftover_resources"] == [None]
    (private / "reconcile.json").unlink()
    step(RECONCILE, 4, MODE="record", SCENARIO_SET="holdout", RECORD_PROJECT="project", RECORD_PROJECT_NUMBER="1", RUN_PREFIX="run")
    aggregate = json.loads((external / "reconcile.json").read_text())
    assert aggregate == {
        "outcome": "incomplete", "expected": None, "actual": None, "polls": None, "missing_in_cloud_logs": 1,
        "unexpected_in_cloud_logs": 1, "leftover_resources": 1, "unreconciled_forwarded": 1, "unfinished_intents": 1,
    }, aggregate

    # A result that jq cannot stage leaves no artifact copy and keeps the reconcile status.
    gateway.write_text('''#!/bin/bash
printf 'private-case {\n' > "${@: -1}"
exit "$RECONCILE_STATUS"
''')
    for scenario_set in ("training", "holdout"):
        for result in (1, 4):
            (private / "reconcile.json").unlink()
            (external / "reconcile.json").write_text("stale")
            stop_args.write_text("")
            run = subprocess.run(["bash", "-c", steps[RECONCILE]], capture_output=True, text=True, env=dict(
                env, MODE="record", SCENARIO_SET=scenario_set, RECONCILE_STATUS=str(result), WORK_ID="work-1",
                RECORD_PROJECT="project", RECORD_PROJECT_NUMBER="1", RUN_PREFIX="run",
                FACTORY_GCP_WIF_PROVIDER="provider", FACTORY_GCP_SERVICE_ACCOUNT="account", FACTORY_STATE_BUCKET="bucket"))
            assert (run.returncode, run.stdout, run.stderr) == (result, "", "Could not stage the reconcile result\n"), run
            assert not (external / "reconcile.json").exists() and (stop_args.read_text() != "") == (result == 1)

    # Holdout artifacts carry only the digest of the original gateway audit.
    gateway_out = temp / "gateway-out"
    gateway_out.mkdir()
    original_audit = ('{"seq":1,"resources":["private-case"],"resource_sha256":["private-digest"]}\n'
                      '{"seq":2,"resources":["private-case"],"resource_sha256":["private-digest"]}\n')
    (gateway_out / "audit.jsonl").write_text(original_audit)
    (gateway_out / "summary.json").write_text('{"clean_shutdown":true}')
    record_stop_stub = stop_stub + "sudo() { return 0; }\n"
    digest = {"sha256": hashlib.sha256(original_audit.encode()).hexdigest(), "lines": 2}
    for scenario_set, mode, staged in (("holdout", "record", None), ("training", "record", '{"seq":1}\n{"seq":2}\n'),
                                       ("", "acceptance", original_audit)):
        for name in ("audit.jsonl", "audit-digest.json", "summary.json"):
            (external / name).unlink(missing_ok=True)
        step("Stop and remove the containers", stub=record_stop_stub, STOP_STATUS="0", EXIT_CODE="0",
             MODE=mode, SCENARIO_SET=scenario_set)
        audit_copy = external / "audit.jsonl"
        assert (audit_copy.read_text() if audit_copy.exists() else None) == staged, (scenario_set, mode)
        assert (external / "summary.json").read_text() == '{"clean_shutdown":true}'
        digest_file = external / "audit-digest.json"
        assert (json.loads(digest_file.read_text()) if digest_file.exists() else None) == (digest if mode == "record" else None)
        assert (gateway_out / "audit.jsonl").read_text() == original_audit

    # The evidence step stores both originals and prints only fixed strings.
    corpus.write_text('''#!/bin/bash
[[ "$*" == "publish-evidence -corpus-name example -scenario-set holdout -pass 2 -gateway-audit $RUNNER_TEMP/gateway-out/audit.jsonl -reconcile $RUNNER_TEMP/recorder-private/reconcile.json" &&
   "$FACTORY_GCP_WIF_PROVIDER $FACTORY_GCP_SERVICE_ACCOUNT $FACTORY_STATE_BUCKET" == "provider account bucket" ]] || exit 9
printf '%s\n' "$EVIDENCE_COUNT"
printf 'private-case diagnostic\n' >&2
exit "$EVIDENCE_STATUS"
''')
    for status, count, expected in ((0, "2", (0, "Stored the gateway evidence\n", "")),
                                    (0, "0", (0, "No gateway evidence to store\n", "")),
                                    (1, "1", (1, "", "Could not store the gateway evidence\n"))):
        run = subprocess.run(["bash", "-c", steps[EVIDENCE]], capture_output=True, text=True, env=dict(
            env, CORPUS_NAME="example", SCENARIO_SET="holdout", PASS="2", EVIDENCE_STATUS=str(status), EVIDENCE_COUNT=count,
            FACTORY_GCP_WIF_PROVIDER="provider", FACTORY_GCP_SERVICE_ACCOUNT="account", FACTORY_STATE_BUCKET="bucket"))
        assert (run.returncode, run.stdout, run.stderr) == expected, run
    print("workflow run blocks: passed (stubbed Docker and timeout)")


def check_audit_notifications(temp):
    notify = temp / "bin" / "notify"
    notify.write_text('#!/bin/bash\nprintf "%s\\n" "$@"\n')
    notify.chmod(0o755)
    for workflow in AUDIT_WORKFLOWS:
        config = yaml.safe_load((ROOT / workflow).read_text())
        jobs = config["jobs"]
        if workflow == REFLECT_WORKFLOW:
            assert config[True]["workflow_call"]["inputs"]["audit_artifact_name"]["default"] == "p0-audit-reflect"
        assert jobs["record"]["outputs"]["stop_present"] == "${{ steps.audit.outputs.stop_present }}"
        step = next(step for step in jobs["notify"]["steps"] if step.get("name") == "Notify that the factory stopped")
        for name, output in (("STOP_SET", "stop_set"), ("STAGE", "stop_set_by"), ("REASON", "stop_reason")):
            assert step["env"][name] == "${{ needs.record.outputs." + output + " }}"
        for stop_set in ("true", "false"):
            env = dict(os.environ, RUNNER_TEMP=str(temp), REPO="example/repo", STAGE="work-start",
                       REASON="auth precheck failed", RUN_URL="https://github.com/example/repo/actions/runs/123",
                       STOP_SET=stop_set)
            run = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, check=True)
            expected = ["issue", "-repo", env["REPO"], "-kind", "stopped", "-stage", env["STAGE"],
                        "-reason", env["REASON"], "-run-url", env["RUN_URL"]]
            if stop_set == "false":
                expected.append("-if-missing")
            assert run.stdout.splitlines() == expected, (workflow, stop_set, run.stdout)
    print("audit notification run blocks: passed (stubbed notify)")


def check_reconcile_steps(temp):
    source = (ROOT / RECONCILE_WORKFLOW).read_text()
    jobs = yaml.safe_load(source)["jobs"]
    for job in jobs.values():
        for step in job["steps"]:
            if "run" in step:
                subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)

    if shutil.which("jq") is None:
        print("reconciliation run blocks: syntax checked (jq unavailable for listing fixture)")
        return

    listing = next(step["run"] for step in jobs["reconcile"]["steps"] if step.get("id") == "workflow-runs")
    pages = temp / "run-pages"
    env = dict(os.environ, RUNNER_TEMP=str(temp), GITHUB_REPOSITORY="example/repo",
               GITHUB_OUTPUT=str(temp / "listing-outputs"), PAGES=str(pages))
    # GitHub runs bash steps with -e and pipefail; the listing reads page files and a total file.
    stub = r"""
date() { printf '%s\n' 2026-11-20T00:00:00Z; }
gh() {
  if [[ $# == 2 && "$2" == 'repos/example/repo/actions/runs?per_page=100&page='* ]]; then
    printf '%s\n' "${2##*=}" >> "$PAGES/calls"
    cat "$PAGES/${2##*=}.json"
  elif [[ "$*" == 'api repos/example/repo/actions/runs?created=>=2026-11-20T00:00:00Z&per_page=1 --jq .total_count' ]]; then
    printf '%s\n' total >> "$PAGES/calls"
    cat "$PAGES/total"
  else
    return 2
  fi
}
"""

    def row(run_id, created_at, **fields):
        return {"id": run_id, "run_attempt": 1, "path": ".github/workflows/factory-p0.yml", "event": "schedule",
                "head_branch": "main", "status": "completed", "conclusion": "failure", "created_at": created_at,
                "body": "hidden", **fields}

    def newest_first(first_id, count, older_last=False):
        rows = [row(first_id + i, f"2026-12-01T{23 - i // 60:02d}:{59 - i % 60:02d}:00Z") for i in range(count)]
        if older_last:
            rows[-1]["created_at"] = "2026-11-19T00:00:00Z"
        return rows

    full = newest_first(1, 100)
    shifted = [*full[-2:], row(101, "2026-11-30T00:00:00Z")]
    out_of_order = [row(1, "2026-11-30T00:00:00Z"), row(2, "2026-12-01T00:00:00Z")]
    middle_older = newest_first(1, 100)
    middle_older[50]["created_at"] = "2026-11-19T00:00:00Z"
    malformed = "workflow run listing is malformed or out of order"
    cases = (
        ("stop on an older last row", [newest_first(1, 100, older_last=True)], "120", list(range(1, 100)), [1]),
        ("short page followed by an empty page", [full, [row(101, "2026-11-30T00:00:00Z"),
             row(102, "2026-11-29T00:00:00Z", head_branch=None, conclusion=None)], []],
         "3", list(range(1, 103)), [1, 2, 3]),
        ("short page followed by more rows", [full[:2], full[2:3]], "3",
         "workflow run listing has rows after a short page", [1, 2]),
        ("two new runs shifted page two", [full, shifted, []], "101", list(range(1, 102)), [1, 2, 3]),
        ("empty first page", [[]], "0", [], [1]),
        ("short page already past the window", [full[:2] + [row(3, "2026-11-19T00:00:00Z")]],
         "2", [1, 2], [1]),
        ("non-array workflow_runs", [None], "3", "incomplete workflow run listing", [1]),
        ("page limit", [newest_first(1, 100)] * 100, "3", "workflow run listing did not reach the start of the window",
         list(range(1, 101))),
        ("out-of-order created_at", [out_of_order, []], "3", malformed, [1, 2]),
        ("out-of-order duplicate on the same page", [[full[1], full[0], full[1]], []], "3", malformed, [1, 2]),
        ("older middle row on a full page", [middle_older, [row(101, "2026-11-30T00:00:00Z")], []], "3", malformed, [1, 2, 3]),
        ("non-string created_at", [[row(1, None)], []], "3", malformed, [1, 2]),
        ("non-number id", [[row("1", "2026-12-01T00:00:00Z")], []], "3", malformed, [1, 2]),
        ("negative total", [], "-1", "workflow run total is not a non-negative integer", []),
        ("null total", [], "null", "workflow run total is not a non-negative integer", []),
    )
    for name, listed, total, expected, calls in cases:
        shutil.rmtree(pages, ignore_errors=True)
        pages.mkdir()
        for number, runs in enumerate(listed, 1):
            (pages / f"{number}.json").write_text(json.dumps({"total_count": 1, "workflow_runs": runs}))
        (pages / "total").write_text(total + "\n")
        (temp / "listing-outputs").unlink(missing_ok=True)
        (temp / "runs.json").unlink(missing_ok=True)
        run = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", stub + listing], env=env, capture_output=True, text=True)
        actual_calls = (pages / "calls").read_text().split()
        assert actual_calls == ["total", *map(str, calls)], (name, actual_calls)
        if isinstance(expected, str):
            assert run.returncode != 0 and expected in run.stderr, (name, run.stderr)
            continue
        assert run.returncode == 0, (name, run.stderr)
        runs = json.loads((temp / "runs.json").read_text())
        assert [item["id"] for item in runs] == expected, name
        assert all("body" not in item for item in runs), name
        if name == "short page followed by an empty page":
            assert runs[-1]["conclusion"] is None and runs[-1]["head_branch"] is None
            assert runs[0]["head_branch"] == "main"
        outputs = (temp / "listing-outputs").read_text().splitlines()
        assert outputs == ["since=2026-11-20T00:00:00Z", f"total={total}"], (name, outputs)
    print("reconciliation run blocks: passed (stubbed GitHub listing)")


def check_ticket_steps(temp):
    caller = yaml.safe_load((ROOT / "poc/caller/factory-p0.yml").read_text())["jobs"]
    select = caller["task"]["steps"][0]["run"]
    output = temp / "task-output"
    for task, ticket, role, expected in (
        ("sm-versions", "", "probe", "sm-versions"),
        ("sm-versions", "fixture-issue-0123.md", "fixer", "ticket:fixture-issue-0123.md"),
        ("sm-versions", "fixture-issue.md", "probe", None),
        ("sm-versions", "../fixture-issue.md", "fixer", None),
        ("sm-versions", "Fixture-Issue.md", "fixer", None),
        ("sm-versions", "fixture-issue.md\nextra=1", "fixer", None),
    ):
        output.write_text("")
        run = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", select], capture_output=True, text=True,
                             env=dict(os.environ, TASK=task, TICKET=ticket, ROLE=role, GITHUB_OUTPUT=str(output)))
        assert (run.returncode == 0) == (expected is not None), (ticket, run.stderr)
        assert output.read_text() == (f"task={expected}\n" if expected else ""), (ticket, output.read_text())

    steps = {step.get("name"): step["run"] for step in yaml.safe_load((ROOT / RUN_WORKFLOW).read_text())["jobs"]["check"]["steps"]
             if "run" in step}
    runner = temp / "ticket-runner"
    (runner / "bin").mkdir(parents=True)
    (runner / "artifacts/p0-collected").mkdir(parents=True)
    for name, body in (("checkpatch", 'printf "%s\\n" "$@" > "$RUNNER_TEMP/checkpatch-args"\nprintf "{}\\n"\nexit 1\n'),
                       ("session", "exit 0\n")):
        (runner / "bin" / name).write_text("#!/bin/bash\n" + body)
        (runner / "bin" / name).chmod(0o755)
    env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_OUTPUT=str(runner / "outputs"), START_SECONDS="1", P0_CHECK_TIME="0")
    record = runner / "artifacts/p0-collected/record.partial.json"
    for task, work_id, expected in (
        ("sm-versions", "p0-20261201T000000Z-0123abcd", []),
        ("ticket:fixture-issue.md", "p0-20261201T000000Z-0123abcd", [
            "-manifest", f"{runner}/artifacts/p0-product/manifest.json", "-replay", f"{runner}/bin/replay",
            "-gate", f"{runner}/bin/gate", "-covercheck", f"{runner}/bin/covercheck", "-policy", "policy/google-cloud-emulator.yaml",
            "-emubox", f"{runner}/bin/emubox", "-work-id", "p0-20261201T000000Z-0123abcd"]),
        ("ticket:fixture-issue.md", "p0-20261201T000000Z-0123abcd\n", None),
        ("ticket:fixture-issue.md", None, None),
    ):
        record.write_text(json.dumps({"work_id": work_id}))
        (runner / "checkpatch-args").unlink(missing_ok=True)
        run = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", steps["Check the patch and merge the record"]],
                             capture_output=True, text=True, env=dict(env, TASK=task))
        if expected is None:
            assert run.returncode == 1 and "Invalid record work_id" in run.stderr, (work_id, run.stderr)
            assert not (runner / "checkpatch-args").exists()
            continue
        assert run.returncode == 0, run.stderr
        args = (runner / "checkpatch-args").read_text().splitlines()
        assert args[args.index("scripts/p0-regress-tree.sh") + 1:] == expected, (task, args)

    work = runner / "work"
    work.mkdir()
    (runner / "checkresult.json").write_text("{}\n")
    for name in ("gate-patch.diff", "gate-verdict.json", "after-steps.json", "after-metrics.json"):
        (work / name).write_text(name)
    run = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", steps["Stage the check artifact"]],
                         capture_output=True, text=True, env=env)
    assert run.returncode == 0, run.stderr
    assert sorted(path.name for path in runner.iterdir() if path.is_file() and path.suffix in (".diff", ".json")) == [
        "checkresult.json", "gate-patch.diff", "gate-verdict.json"]
    print("ticket run blocks: passed (stubbed checkpatch)")


if __name__ == "__main__":
    workflow = (ROOT / WORKFLOW).read_text()
    with tempfile.TemporaryDirectory(prefix="agent-factory-workflows-") as directory:
        temp = Path(directory)
        check_parsers(workflow, temp)
        check_run_steps(workflow, temp)
        check_audit_notifications(temp)
        check_reconcile_steps(temp)
        check_ticket_steps(temp)
        check_holdout_steps(temp)
        check_rerecord_steps(temp)
