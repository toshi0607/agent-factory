#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
if python3 -c 'import yaml' >/dev/null 2>&1; then
  parser=python
elif ruby -ryaml -e '' >/dev/null 2>&1; then
  parser=ruby
else
  printf 'Workflow validation requires PyYAML (python3) or YAML (ruby).\n' >&2
  exit 3
fi

# The external-call checks guard against accidental edits. The workflow is
# trusted input pinned by commit SHA. These checks are not a sandbox.
# Emit NUL-delimited fields to preserve multiline run blocks.
parse_workflow() {
  local -a args=("$1" "$verify_lockfile")
  if [[ $1 == .github/workflows/* ]]; then
    args+=("$lockfile" "${workflows[@]}")
  fi
  if [[ $parser == python ]]; then
    python3 - "${args[@]}" <<'PY'
import re
import sys
import yaml

workflow_file, verify_file = sys.argv[1:3]
reflect_file = ".github/workflows/p0-reflect.yml"
external_file = ".github/workflows/p0-external.yml"
reconcile_file = ".github/workflows/p0-reconcile.yml"
holdout_file = ".github/workflows/p0-holdout.yml"
holdout_caller = "poc/caller/factory-holdout.yml"
rerecord_file = ".github/workflows/p0-rerecord.yml"
rerecord_caller = "poc/caller/factory-rerecord.yml"
stage_jobs = {
    ".github/workflows/p0-run.yml": {"prepare", "start", "collect", "gate", "check", "record-probe"},
    ".github/workflows/p0-check-only.yml": {"gate", "check"},
    reflect_file: {"gate", "reflect"},
    external_file: {"external"},
}

def fail(file, message):
    sys.exit(f"{file}: {message}")

def emit(*values):
    if not all(isinstance(value, str) for value in values):
        fail(workflow_file, "expected string workflow fields")
    if any("\0" in value for value in values):
        fail(workflow_file, "NUL in a workflow field")
    sys.stdout.write("\0".join(values) + "\0")

def mapping_value(node, key):
    return next((value for name, value in node.value if name.value == key), None)

class StrictLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.peek_event().anchor is not None:
            raise yaml.YAMLError("aliases and anchors are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        names = [key.value for key, _ in node.value if isinstance(key, yaml.ScalarNode)]
        if len(names) != len(set(names)):
            raise yaml.YAMLError("duplicate mapping key")
        keys = set()
        for key, _ in node.value:
            if key.value == "<<" or key.tag == "tag:yaml.org,2002:merge":
                raise yaml.YAMLError("merge keys are not allowed")
            value = self.construct_object(key, deep=True)
            if value in keys:
                raise yaml.YAMLError("duplicate mapping key")
            keys.add(value)
        return super().construct_mapping(node, deep)

def has_commit(dependency):
    return (isinstance(dependency, dict) and isinstance(dependency.get("commit"), str) and
            re.fullmatch(r"sha1-[0-9a-f]{40}", dependency["commit"]) is not None)

def is_locked(uses, allowed=None):
    dependency = dependencies.get(uses)
    return (uses in (references if allowed is None else allowed) and has_commit(dependency) and
            dependency.get("ref") == uses.rpartition("@")[2])

references = None
used = set()
if len(sys.argv) > 3:
    lock_file = sys.argv[3]
    try:
        with open(lock_file, encoding="utf-8") as stream:
            lock = yaml.load(stream, Loader=StrictLoader)
    except (OSError, TypeError, ValueError, yaml.YAMLError) as error:
        fail(lock_file, f"could not parse lockfile: {error}")
    if not isinstance(lock, dict) or lock.get("version") != "v0.0.3":
        fail(lock_file, "set lockfile version to v0.0.3")
    workflows, dependencies = lock.get("workflows"), lock.get("dependencies")
    if not isinstance(workflows, dict) or not isinstance(dependencies, dict):
        fail(lock_file, "define workflows and dependencies as mappings")
    for path in workflows:
        if path not in sys.argv[4:]:
            fail(lock_file, f"remove the entry for unknown workflow {path!r}")
    references = workflows.get(workflow_file)
    if references is None and workflow_file == reconcile_file and workflow_file not in workflows:
        # This workflow is introduced before the lockfile is regenerated.
        # Reuse only these actions from an existing locked workflow.
        names = {"actions/checkout", "actions/setup-go", "actions/upload-artifact"}
        references = [ref for ref in workflows.get(".github/workflows/p0-run.yml", [])
                      if isinstance(ref, str) and ref.rpartition("@")[0] in names]
    if not isinstance(references, list) or not all(isinstance(ref, str) for ref in references):
        fail(workflow_file, f"list this workflow and its references under workflows in {lock_file}")
    for reference, dependency in dependencies.items():
        if not isinstance(dependency, dict):
            fail(lock_file, f"define dependency {reference!r} as a mapping")
        if any(type(dependency.get(key)) is not int for key in ("owner_id", "repo_id")):
            fail(lock_file, f"set owner_id and repo_id to integer IDs for dependency {reference!r}")
        children = dependency.get("uses", [])
        if not isinstance(children, list) or not all(
                isinstance(child, str) and has_commit(dependencies.get(child)) for child in children):
            fail(lock_file, f"lock each entry in uses for {reference!r} with a sha1 commit")

try:
    with open(workflow_file, encoding="utf-8") as stream:
        source = stream.read()
        loader = (StrictLoader if workflow_file in (verify_file, reconcile_file, holdout_file, holdout_caller, rerecord_file, rerecord_caller) or workflow_file in stage_jobs else yaml.SafeLoader)(source)
        root = loader.get_single_node()
        workflow = loader.construct_document(root) if root is not None else None
except (OSError, TypeError, ValueError, yaml.YAMLError):
    fail(workflow_file, "could not parse workflow YAML")
if not isinstance(workflow, dict):
    fail(workflow_file, "define the workflow as a mapping")
if workflow_file in stage_jobs:
    jobs = workflow.get("jobs")
    stage = stage_jobs[workflow_file]
    expected = stage | {"record", "notify"}
    if workflow_file == external_file:
        expected.add("outcome")
    if not isinstance(jobs, dict) or set(jobs) != expected:
        fail(workflow_file, "define only the expected stage, record, notify, and external outcome jobs")
    record = jobs["record"]
    needs = record.get("needs")
    if isinstance(needs, str):
        needs = [needs]
    if not isinstance(needs, list) or len(needs) != len(stage) or set(needs) != stage:
        fail(workflow_file, "make record need every stage job")
    if record.get("if") not in ("always()", "${{ always() }}"):
        fail(workflow_file, "run record with always()")
    for name, dependency in (("check", "gate"), ("gate", "collect")):
        if name in stage and dependency in stage:
            needs = jobs[name].get("needs")
            if needs != dependency and (not isinstance(needs, list) or dependency not in needs):
                fail(workflow_file, f"make {name} need {dependency}")
if workflow_file == ".github/workflows/p0-run.yml":
    # The check job runs agent-written code; it uploads only the record and the staged check files.
    uploads = [step.get("with") for step in jobs["check"].get("steps", [])
               if str(step.get("uses", "")).startswith("actions/upload-artifact@")]
    staged = "".join("${{ runner.temp }}/" + name + "\n" for name in
                     ("checkresult.json", "gen-patch.diff", "regress.log", "gate-patch.diff", "gate-verdict.json"))
    if uploads != [{"name": "p0-record", "path": "${{ runner.temp }}/record.json", "if-no-files-found": "error"},
                   {"name": "p0-check", "path": staged, "if-no-files-found": "error"}]:
        fail(workflow_file, "upload only the check record and the staged check files from job check")
rerecord_step_meta = {
    "Fetch the training passes": {
        "env": {
            "CORPUS_NAME": "${{ inputs.corpus_name }}",
            "PASS1": "${{ inputs.training_pass1 }}",
            "PASS2": "${{ inputs.training_pass2 }}",
            "FACTORY_GCP_WIF_PROVIDER": "${{ inputs.gcp_wif_provider }}",
            "FACTORY_GCP_SERVICE_ACCOUNT": "${{ inputs.gcp_rerecord_service_account }}",
            "FACTORY_STATE_BUCKET": "${{ inputs.state_bucket }}",
            "FACTORY_COMMIT": "${{ inputs.factory_ref }}",
        },
    },
    "Compare the training passes": {"working-directory": "product"},
    "Prepare the holdout baseline": {
        "env": {
            "CORPUS_NAME": "${{ inputs.corpus_name }}",
            "PASS1": "${{ inputs.holdout_pass1 }}",
            "PASS2": "${{ inputs.holdout_pass2 }}",
            "BASELINE": "${{ inputs.baseline }}",
            "PREVIOUS_BASELINE": "${{ inputs.previous_baseline }}",
            "FACTORY_GCP_WIF_PROVIDER": "${{ inputs.gcp_wif_provider }}",
            "FACTORY_GCP_SERVICE_ACCOUNT": "${{ inputs.gcp_rerecord_service_account }}",
            "FACTORY_STATE_BUCKET": "${{ inputs.state_bucket }}",
            "FACTORY_COMMIT": "${{ inputs.factory_ref }}",
        },
    },
    "Remove private holdout files": {"if": "always()"},
    "Replay training and regenerate tickets": {
        "shell": "bash",
        "working-directory": "product",
        "env": {"PRODUCT_COMMIT": "${{ github.sha }}"},
    },
    "Write and validate the re-recording metric": {
        "env": {
            "PRODUCT_COMMIT": "${{ github.sha }}",
            "BASELINE": "${{ inputs.baseline }}",
        },
    },
    "Commit the re-recorded baseline": {
        "shell": "bash",
        "working-directory": "product",
        "env": {
            "BASELINE": "${{ inputs.baseline }}",
            "PRODUCT_COMMIT": "${{ github.sha }}",
            "GIT_CONFIG_COUNT": "3",
            "GIT_CONFIG_KEY_0": "core.hooksPath",
            "GIT_CONFIG_VALUE_0": "/dev/null",
            "GIT_CONFIG_KEY_1": "commit.gpgsign",
            "GIT_CONFIG_VALUE_1": "false",
            "GIT_CONFIG_KEY_2": "core.attributesFile",
            "GIT_CONFIG_VALUE_2": "/dev/null",
        },
    },
    "Push the re-recording commit": {
        "shell": "bash",
        "working-directory": "product",
        "env": {
            "GITHUB_TOKEN": "${{ github.token }}",
            "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
            "PRODUCT_COMMIT": "${{ github.sha }}",
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_KEY_1": "core.hooksPath",
            "GIT_CONFIG_VALUE_1": "/dev/null",
        },
    },
}
if workflow_file in (rerecord_file, rerecord_caller):
    events = workflow.get(True, workflow.get("on"))
    event = "workflow_call" if workflow_file == rerecord_file else "workflow_dispatch"
    if (set(workflow) - {"name", True, "on", "permissions", "jobs"} or
            not isinstance(events, dict) or set(events) != {event}):
        fail(workflow_file, f"use only the {event} trigger and no top-level env or defaults")
    user_inputs = {"training_pass1", "training_pass2", "holdout_pass1", "holdout_pass2", "baseline", "previous_baseline"}
    infra_inputs = {"factory_ref", "gcp_wif_provider", "gcp_rerecord_service_account", "state_bucket", "corpus_name"}
    inputs = events[event].get("inputs", {})
    expected = user_inputs | infra_inputs if workflow_file == rerecord_file else user_inputs
    if set(inputs) != expected or any(value.get("type") != "string" or value.get("required") is not True
                                     for value in inputs.values()):
        fail(workflow_file, "require the pinned re-recording string inputs")
    jobs = workflow.get("jobs", {})
    if workflow_file == rerecord_caller:
        caller = jobs.get("rerecord", {})
        if (set(jobs) != {"rerecord"} or set(caller) != {"permissions", "uses", "with"} or
                caller.get("permissions") != {"id-token": "write", "contents": "write"}):
            fail(workflow_file, "grant only id-token: write and contents: write to the re-recording caller")
        if (set(caller["with"]) != expected | infra_inputs or
                any(caller["with"][name] != "${{ inputs." + name + " }}" for name in user_inputs) or
                caller["with"]["gcp_rerecord_service_account"] != "${{ vars.FACTORY_GCP_RERECORD_SERVICE_ACCOUNT }}"):
            fail(workflow_file, "use the re-recording service account and forward the dispatch inputs")
    else:
        permissions = {"build": {"contents": "read"}, "training": {"id-token": "write", "contents": "read"},
                       "holdout": {"id-token": "write"}, "tickets": {"contents": "read"}, "land": {"contents": "write"}}
        needs = {"build": None, "training": "build", "holdout": "build",
                 "tickets": ["build", "training"], "land": ["training", "holdout", "tickets"]}
        if set(jobs) != set(permissions):
            fail(workflow_file, "define only the five re-recording jobs")
        for name, allowed in permissions.items():
            job = jobs[name]
            if job.get("permissions") != allowed:
                fail(workflow_file, f"set only the pinned permissions for job {name}")
            if (job.get("needs") != needs[name] or job.get("runs-on") != "ubuntu-24.04" or
                    set(job) - {"needs", "runs-on", "timeout-minutes", "permissions", "steps",
                                *({"env"} if name in ("build", "tickets") else set())}):
                fail(workflow_file, f"use the pinned dependencies, runner and job keys for {name}")
        image = {"CHECK_IMAGE": "golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0"}
        if any(jobs[name].get("env") != image for name in ("build", "tickets")):
            fail(workflow_file, "pin the build and tickets images to the judge image digest")

        def artifact(action, name, path, **options):
            return ("actions/" + action + "-artifact", {"name": name, "path": "${{ runner.temp }}/" + path, **options})

        def download(name):
            return artifact("download", name, name)

        def upload(name, path=None):
            return artifact("upload", name, path or name, **{"if-no-files-found": "error"})

        def checkout(ref):
            return ("actions/checkout", {"ref": ref, "path": "product", "persist-credentials": False})

        source = checkout("${{ github.sha }}")
        default = checkout("${{ github.event.repository.default_branch }}")
        tools = download("rerecord-tools")
        training = download("rerecord-training")
        layout = {
            "training": [tools, source, "Fetch the training passes", "Compare the training passes", upload("rerecord-training")],
            "holdout": [tools, "Prepare the holdout baseline", upload("rerecord-holdout", "rerecord-holdout.json"), "Remove private holdout files"],
            "tickets": [source, tools, training, "Pull the check image", "Replay training and regenerate tickets", upload("rerecord-patch")],
            "land": [tools, training, download("rerecord-holdout"), download("rerecord-patch"),
                     "Write and validate the re-recording metric", default,
                     "Commit the re-recorded baseline", "Push the re-recording commit"],
        }
        for name, expected_steps in layout.items():
            steps = jobs[name].get("steps", [])
            actual = [(step["uses"].rpartition("@")[0], step.get("with")) if "uses" in step else step.get("name") for step in steps]
            if actual != expected_steps:
                fail(workflow_file, f"use the pinned steps in {name} and upload only the counts report from holdout")
            for step in steps:
                if "uses" in step and set(step) != {"uses", "with"}:
                    fail(workflow_file, f"set only uses and with on actions in {name}")
                if "run" in step:
                    meta = {key: value for key, value in step.items() if key not in ("name", "run")}
                    if meta != rerecord_step_meta.get(step["name"], {}):
                        fail(workflow_file, f"pin the keys and env of step {step['name']} in {name}")
if workflow_file == holdout_file:
    jobs = workflow.get("jobs")
    permissions = {"build": {"contents": "read"}, "measure": {"id-token": "write"},
                   "land": {"contents": "write"}}
    if not isinstance(jobs, dict) or jobs.keys() != permissions.keys():
        fail(workflow_file, "define only the build, measure and land jobs")
    for name, allowed in permissions.items():
        if not isinstance(jobs[name], dict) or jobs[name].get("permissions") != allowed:
            fail(workflow_file, f"set only the pinned permissions for job {name}")
    measure = jobs["measure"]
    if (measure.get("needs") != "build" or measure.get("timeout-minutes") != 20 or
            any(key in measure for key in ("container", "services", "continue-on-error"))):
        fail(workflow_file, "run measure after build with a 20-minute timeout and no job containers")
    if jobs["land"].get("needs") != "measure" or jobs["land"].get("if") != "inputs.land":
        fail(workflow_file, "run land after measure only when inputs.land is true")
    steps = measure.get("steps")
    if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
        fail(workflow_file, "define the measure steps as a list of mappings")
    if measure.get("env") != {"CHECK_IMAGE": "golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0"}:
        fail(workflow_file, "pin the measure image to the judge image digest")
    for step in steps:
        if step.get("name") == "Replay the holdout baseline" and set(step) != {"name", "run"}:
            fail(workflow_file, "run the pinned replay step unconditionally with its default shell and environment")
    baseline = [step for step in jobs["build"].get("steps", []) if step.get("id") == "baseline"]
    if (jobs["build"].get("outputs") != {"baseline": "${{ steps.baseline.outputs.baseline }}"} or
            len(baseline) != 1 or
            {key: value for key, value in baseline[0].items() if key != "run"} !=
            {"name": "Resolve baseline date", "id": "baseline", "shell": "bash", "working-directory": "product",
             "env": {"BASELINE": "${{ inputs.baseline }}"}}):
        fail(workflow_file, "resolve and export the baseline in build")
    baseline_users = [step.get("env", {}).get("BASELINE") for step in steps if "BASELINE" in step.get("env", {})]
    if baseline_users != ["${{ needs.build.outputs.baseline }}"] * 2:
        fail(workflow_file, "use the resolved build baseline in measure")
    actions = [step for step in steps if "uses" in step]
    if (len(actions) != 2 or not str(actions[0]["uses"]).startswith("actions/download-artifact@") or
            actions[0].get("with") != {"name": "holdout-tools", "path": "${{ runner.temp }}/holdout-tools"}):
        fail(workflow_file, "download only holdout-tools and use no checkout in measure")
    if (set(actions[1]) != {"uses", "with"} or not str(actions[1]["uses"]).startswith("actions/upload-artifact@") or
            actions[1].get("with") != {"name": "holdout-metric", "path": "${{ runner.temp }}/holdout-metric.json",
                                      "if-no-files-found": "error"}):
        fail(workflow_file, "upload only the holdout metric file from measure")
if workflow_file in (holdout_file, rerecord_file):
    build = workflow["jobs"]["build"]
    weekly = workflow_file == holdout_file
    keys = {"runs-on", "timeout-minutes", "permissions", "env", "steps"} | ({"outputs"} if weekly else set())
    if (set(build) != keys or build["runs-on"] != "ubuntu-24.04" or build["timeout-minutes"] != 20 or
            build["env"] != {"CHECK_IMAGE": "golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0"} or
            "defaults" in workflow or "env" in workflow):
        fail(workflow_file, "pin the baseline build runner, image and job keys")
    tool_artifact = "holdout-tools" if weekly else "rerecord-tools"
    checkout = {"ref": "${{ github.sha }}", "path": "product", "persist-credentials": False}
    steps = build["steps"]
    prepare = [("actions/checkout", checkout), "Resolve baseline date"] if weekly else [
        "Validate recording runs and dates", ("actions/checkout", checkout)]
    expected = ["Validate factory ref", *prepare,
                ("actions/checkout", {"repository": "toshi0607/agent-factory", "ref": "${{ inputs.factory_ref }}",
                                      "path": "factory", "persist-credentials": False}),
                ("actions/setup-go", {"go-version": "1.26.11", "check-latest": False, "cache": False}),
                "Populate the product module cache", "Populate the factory module cache",
                "Build the product emulator", "Build the factory tools",
                ("actions/upload-artifact", {"name": tool_artifact, "path": "${{ runner.temp }}/baseline-tools",
                                             "if-no-files-found": "error"})]
    actual = [(step["uses"].rpartition("@")[0], step.get("with")) if "uses" in step else step.get("name") for step in steps]
    if actual != expected or any(set(step) != {"uses", "with"} for step in steps if "uses" in step):
        fail(workflow_file, "use only the pinned baseline build steps")
    module_env = {"GOPROXY": "https://proxy.golang.org", "GOVCS": "*:off", "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local"}
    build_meta = {
        "Populate the product module cache": {"working-directory": "product", "env": module_env},
        "Populate the factory module cache": {"working-directory": "factory", "env": module_env},
        "Build the product emulator": {"env": {"PRODUCT_COMMIT": "${{ github.sha }}"}},
        "Build the factory tools": {},
    }
    for step in steps:
        if step.get("name") in build_meta and ("run" not in step or
                {key: value for key, value in step.items() if key not in ("name", "run")} != build_meta[step["name"]]):
            fail(workflow_file, f"pin the keys and env of step {step['name']} in build")
if workflow_file == holdout_caller:
    jobs = workflow.get("jobs")
    if (not isinstance(jobs, dict) or set(jobs) != {"holdout"} or
            jobs["holdout"].get("permissions") != {"id-token": "write", "contents": "write"}):
        fail(workflow_file, "grant only id-token: write and contents: write to the holdout caller")
if workflow_file == reconcile_file:
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or set(jobs) != {"reconcile", "notify"}:
        fail(workflow_file, "define only the reconcile and notify jobs")
    steps = jobs["reconcile"].get("steps", [])
    product = [step.get("with", {}) for step in steps
               if step.get("uses", "").startswith("actions/checkout@") and "repository" not in step.get("with", {})]
    if product != [{"ref": "${{ github.event.repository.default_branch }}", "path": "product",
                    "fetch-depth": 0, "persist-credentials": False}]:
        fail(workflow_file, "check out only the product default branch with full history and no persisted credentials")
    listings = [step for step in steps if step.get("id") == "workflow-runs"]
    if len(listings) != 1 or listings[0].get("env") != {"GH_TOKEN": "${{ github.token }}"}:
        fail(workflow_file, "pass the GitHub token to the run listing step through env")
    token = re.compile(r"""\bgithub\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])""", re.I)
    if len(token.findall(source)) != 2 or len(token.findall(yaml.safe_dump(workflow))) != 2:
        fail(workflow_file, "pass the GitHub token only to the run listing and notify issue steps")
if workflow_file in stage_jobs or workflow_file == reconcile_file:
    notify = jobs["notify"]
    parent = "reconcile" if workflow_file == reconcile_file else "record"
    if notify.get("needs") not in (parent, [parent]):
        fail(workflow_file, f"make notify need {parent}")
    guard = "${{ always() && (needs.record.outputs.stop_set == 'true' || needs.record.outputs.stop_present == 'true') }}"
    if parent == "reconcile":
        guard = "${{ always() && (needs.reconcile.outputs.stop_set == 'true' || needs.reconcile.outputs.stop_present == 'true') }}"
    if notify.get("if") != guard:
        fail(workflow_file, f"use the stop outputs from {parent} to guard notify")
    notice = [step for step in notify.get("steps", []) if step.get("env", {}).get("GITHUB_TOKEN") == "${{ github.token }}"]
    if len(notice) != 1 or not re.search(r'^\s*exec "\$RUNNER_TEMP/bin/notify" issue ', notice[0].get("run", ""), re.M):
        fail(workflow_file, "pass the GitHub token only to the notify issue invocation")
if workflow_file == reflect_file:
    reflect = jobs["reflect"]
    if "if" in reflect:
        fail(workflow_file, "remove the reflect job's if key")
    if reflect.get("needs") not in ("gate", ["gate"]):
        fail(workflow_file, "make the reflect job need the gate job")
    steps = reflect.get("steps", [])
    first = steps[0] if steps else {}
    if (first.get("id") != "verify-gate" or first.get("shell") != "bash" or "if" in first or "continue-on-error" in first or
            first.get("env") != {"GATE_ATTEMPT": "${{ needs.gate.outputs.attempt }}", "RUN_ATTEMPT": "${{ github.run_attempt }}"}):
        fail(workflow_file, "verify the gate attempt and OIDC isolation in the first reflect step")
    allowed_always = ["Upload reflect artifacts", "Summarize reflect"]
    for name, job in jobs.items():
        if "continue-on-error" in job:
            fail(workflow_file, f"remove continue-on-error from job {name}")
        for index, step in enumerate(job.get("steps", []), 1):
            if ("continue-on-error" in step and
                    not (name == "record" and step.get("uses") == "actions/download-artifact@v8.0.2"
                         and step["continue-on-error"] is True)):
                fail(workflow_file, f"remove continue-on-error from step {index} of job {name}")
            if (name == "record" and step.get("uses") == "actions/upload-artifact@v7.0.2"
                    and step.get("if") == "always()"):
                continue
            if "if" in step:
                step_name = step.get("name")
                # The exempt steps run last, so an exempt name cannot cover the commit or the push.
                if (name != "reflect" or step["if"] != "always()" or step_name not in allowed_always or
                        index <= len(job["steps"]) - 2 or step.get("id") is not None):
                    fail(workflow_file, f"remove if from step {index} of job {name}")
                allowed_always.remove(step_name)
    pushes = [step for step in steps if step.get("id") == "push"]
    auth = pushes[0].get("env", {}).get("GITHUB_TOKEN") if len(pushes) == 1 else None
    token = re.compile(r"""\b(?:github\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])|secrets\s*(?:\.\s*github_token\b|\[\s*['"]github_token['"]\s*\]))""", re.I)
    if (auth not in ("${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}") or
            not re.search(r'^\s*exec "\$RUNNER_TEMP/bin/reflect" push ', pushes[0].get("run", ""), re.M) or
            len(token.findall(source)) != 2 or len(token.findall(yaml.safe_dump(workflow))) != 2):
        fail(workflow_file, "pass the GitHub token only as GITHUB_TOKEN in the reflect push and notify issue steps")
if workflow_file == external_file:
    name, job = "external", jobs["external"]
    if not isinstance(job, dict) or job.get("permissions") != {"id-token": "write", "contents": "read"}:
        fail(workflow_file, f"set permissions for job {name} to id-token: write and contents: read only")
    if any(key in job for key in ("if", "continue-on-error", "uses", "services", "container")):
        fail(workflow_file, f"remove if, continue-on-error, uses, services, and container from job {name}")
    steps = job.get("steps")
    if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
        fail(workflow_file, f"define the steps of job {name} as a list of mappings")
    reserve = [index for index, step in enumerate(steps) if step.get("id") == "reserve"]
    if len(reserve) != 1 or "if" in steps[reserve[0]]:
        fail(workflow_file, f"define exactly one unconditional step with id reserve in job {name}")
    reserved = "steps.reserve.outputs.reserved == 'true'"
    always = "always() && " + reserved
    acceptance = "inputs.mode == 'acceptance'"
    record = "inputs.mode == 'record'"
    before = {
        "Check out training scenarios": record + " && inputs.scenario_set == 'training'",
        "Download holdout scenarios": record + " && inputs.scenario_set == 'holdout'",
        "Check record scenarios": record,
    }
    after = {
        "Pull the container image": reserved,
        "Start the gateway": reserved,
        "Run the acceptance client": reserved + " && " + acceptance,
        "Run the recorder": reserved + " && " + record,
        "Stop and remove the containers": always,
        "Settle the reservation": always,
        "Reconcile with Cloud Audit Logs": always,
        "Store the gateway evidence": always + " && " + record,
        "Check the gateway exit status": always,
        "Publish corpus recordings": always + " && " + record,
        "Summarize the external calls": always,
    }
    if [step.get("name") for step in steps[:reserve[0]] if step.get("name") in before] != list(before):
        fail(workflow_file, "prepare and check scenarios before reserving calls")
    final_steps = steps[reserve[0] + 1:]
    if [step.get("name") for step in final_steps[:-1]] != list(after) or len(final_steps) != len(after) + 1:
        fail(workflow_file, "run the external client, settlement, reconciliation, and publication steps in order")
    for index, step in enumerate(steps, 1):
        step_name = step.get("name")
        guard = before.get(step_name) if index <= reserve[0] + 1 else after.get(step_name, always)
        if step.get("if") != guard:
            fail(workflow_file, f"use the expected mode and reservation guard for step {index} of job {name}")
        if "continue-on-error" in step:
            fail(workflow_file, f"remove continue-on-error from step {index} of job {name}")
        if step.get("shell", "bash") != "bash":
            fail(workflow_file, f"use only bash for step {index} of job {name}")
    checkout = next(step for step in steps if step.get("name") == "Check out training scenarios")
    if checkout.get("env") != {
        "GITHUB_TOKEN": "${{ github.token }}", "CALLER_REPOSITORY": "${{ github.repository }}", "CALLER_SHA": "${{ github.sha }}",
    }:
        fail(workflow_file, "scope caller checkout credentials to the training checkout")
    # These steps write the artifact directory or read private results. Their
    # fields other than name, if, and run are compared here, their run text in bash.
    selection = {"MODE": "${{ inputs.mode }}", "SCENARIO_SET": "${{ inputs.scenario_set }}"}
    state = {"FACTORY_GCP_WIF_PROVIDER": "${{ inputs.gcp_wif_provider }}",
             "FACTORY_GCP_SERVICE_ACCOUNT": "${{ inputs.gcp_ext_state_service_account }}",
             "FACTORY_STATE_BUCKET": "${{ inputs.state_bucket }}"}
    corpus = {"CORPUS_NAME": "${{ inputs.corpus_name }}", "SCENARIO_SET": selection["SCENARIO_SET"], "PASS": "${{ inputs.pass }}", **state}
    pinned = {
        "Reserve the job's external calls": {
            "id": "reserve", "working-directory": "factory", "env": {**selection, **state},
        },
        "Stop and remove the containers": {"env": selection},
        "Settle the reservation": {"env": state},
        "Reconcile with Cloud Audit Logs": {"env": {
            **selection, **state, "FACTORY_GCP_EXTERNAL_SERVICE_ACCOUNT": "${{ inputs.gcp_ext_record_service_account }}",
            "RECORD_PROJECT": "${{ inputs.record_project }}", "RECORD_PROJECT_NUMBER": "${{ inputs.record_project_number }}",
        }},
        "Download holdout scenarios": {"env": {"CORPUS_NAME": corpus["CORPUS_NAME"], **state}},
        "Check record scenarios": {"working-directory": "factory", "env": {"SCENARIO_SET": selection["SCENARIO_SET"]}},
        "Store the gateway evidence": {"env": corpus},
        "Check the gateway exit status": {},
        "Publish corpus recordings": {"env": corpus},
        "Summarize the external calls": {"env": {"MODE": selection["MODE"]}},
    }
    artifact_dir = re.compile(r"runner\.temp|runner_temp|external", re.I)
    for index, step in enumerate(steps, 1):
        env = step.get("env", {})
        if step.get("name") in pinned:
            fields = {key: value for key, value in step.items() if key not in ("name", "if", "run")}
            if fields != pinned[step["name"]] or not isinstance(step.get("run"), str):
                fail(workflow_file, f"pin the keys and env of step {index} of job {name}")
        elif not isinstance(env, dict) or any(env.get(key, value) != value for key, value in selection.items()):
            fail(workflow_file, f"set MODE and SCENARIO_SET only from inputs in step {index} of job {name}")
        if any(artifact_dir.search(str(value)) for value in [*env.values(), step.get("working-directory", "")]):
            fail(workflow_file, f"keep the artifact directory out of env and working-directory in step {index} of job {name}")
    for scope in (job, workflow):
        env = scope.get("env", {})
        if not isinstance(env, dict) or set(env) & set(selection):
            fail(workflow_file, f"set MODE and SCENARIO_SET only in step env of job {name}")
        directory = scope.get("defaults", {}).get("run", {}).get("working-directory", "")
        if any(artifact_dir.search(str(value)) for value in [*env.values(), directory]):
            fail(workflow_file, f"keep the artifact directory out of env and working-directory in job {name}")
    if [str(step["uses"]).split("@")[0] for step in steps if "uses" in step] != [
        "actions/checkout", "actions/setup-go", "actions/upload-artifact",
    ]:
        fail(workflow_file, f"use only the checkout, setup-go, and upload-artifact actions in job {name}")
    artifact = final_steps[-1]
    path = artifact.get("with", {}).get("path", "").splitlines()
    names = ("audit.jsonl", "audit-digest.json", "summary.json", "reservation.json", "client.json", "reconcile.json",
             "gateway-exit", "gateway.log", "client.log", "training-recordings/**/*.jsonl")
    if not artifact.get("uses", "").startswith("actions/upload-artifact@") or path != [
        "${{ runner.temp }}/external/" + file for file in names
    ]:
        fail(workflow_file, "upload only the external evidence files and staged training recordings")
    # The receiver address goes to the gateway only. The other two mentions are
    # the input itself and the validation message.
    receiver = {"Validate inputs": "RECEIVER_URL", "Start the gateway": "FACTORY_RECEIVER_URL"}
    if source.count("receiver_url") != 4 or any(
        step.get("env", {}).get(receiver[step["name"]]) != "${{ inputs.receiver_url }}"
        for step in steps if step.get("name") in receiver
    ):
        fail(workflow_file, "pass receiver_url only to the validation and gateway steps")
    token = re.compile(r"""\b(?:github\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])|secrets\b)""", re.I)
    if len(token.findall(source)) != 2 or len(token.findall(yaml.safe_dump(workflow))) != 2:
        fail(workflow_file, "allow the GitHub token only in the training checkout and notify steps")
if workflow_file == verify_file:
    # Look up the literal key because YAML 1.1 resolves unquoted 'on' as a boolean.
    events_node = mapping_value(root, "on")
    events = loader.construct_object(events_node, deep=True) if events_node is not None else None
    if (not isinstance(events, dict) or set(events) != {"pull_request", "push"} or
            events["pull_request"] not in (None, {}) or events["push"] != {"branches": ["main"]}):
        fail(workflow_file, "trigger on pull_request without filters and pushes to main only")
    if "defaults" in workflow or "env" in workflow:
        fail(workflow_file, "remove top-level defaults and env")
jobs_node = mapping_value(root, "jobs")
emit("workflow", str(int(workflow.get("permissions") == {})))
default_dir = workflow.get("defaults", {}).get("run", {}).get("working-directory", "")
for name, job in workflow["jobs"].items():
    if workflow_file == verify_file:
        if set(job) != {"runs-on", "timeout-minutes", "permissions", "env", "steps"}:
            fail(workflow_file, f"set only runs-on, timeout-minutes, permissions, env, and steps in job {name}")
        if job["runs-on"] != "ubuntu-24.04" or job["env"] != {"GH_TOKEN": "${{ github.token }}"}:
            fail(workflow_file, f"use ubuntu-24.04 and set only GH_TOKEN to github.token in job {name}")
    permissions = job.get("permissions")
    oidc = permissions == "write-all" or isinstance(permissions, dict) and permissions.get("id-token") == "write"
    contents_write = permissions == "write-all" or isinstance(permissions, dict) and permissions.get("contents") == "write"
    actions = permissions in ("read-all", "write-all") or isinstance(permissions, dict) and permissions.get("actions") in ("read", "write")
    recovery_permissions = permissions == {"id-token": "write", "contents": "read", "actions": "read"}
    reconcile_caller_permissions = permissions == {"id-token": "write", "contents": "read", "actions": "read", "issues": "write"}
    issues_write = permissions == "write-all" or isinstance(permissions, dict) and permissions.get("issues") == "write"
    emit("job", name, str(int(oidc)), str(int(permissions == {})),
         str(int(permissions == {"contents": "read"})), str(int(actions)), str(int(recovery_permissions)), str(int(reconcile_caller_permissions)),
         str(int(contents_write)), str(int(permissions == {"contents": "write"})),
         str(int(permissions == {"id-token": "write", "contents": "read"})),
         str(int(permissions == {"id-token": "write", "contents": "write", "issues": "write"})),
         str(int(permissions == {"id-token": "write", "contents": "read", "issues": "write"})),
         str(int(issues_write)), str(int(permissions == {"issues": "write"})), job.get("uses", ""))
    if references is not None and job.get("uses") in references:
        uses = job["uses"]
        if not is_locked(uses):
            fail(workflow_file, f"lock reusable workflow {uses!r} in {lock_file} with a matching ref and sha1 commit")
        used.add(uses)
    job_dir = job.get("defaults", {}).get("run", {}).get("working-directory", default_dir)
    steps_node = mapping_value(mapping_value(jobs_node, name), "steps")
    for index, step in enumerate(job.get("steps", [])):
        if "continue-on-error" in step and re.search(r"""\baudit["']?\s+record\b""", step.get("run", "").replace("\\\n", "")):
            fail(workflow_file, f"remove continue-on-error from the audit record step of job {name}")
        run_node = mapping_value(steps_node.value[index], "run")
        run_line = 0 if run_node is None else run_node.start_mark.line + 1 + int(run_node.style in ("|", ">"))
        inputs = step.get("with", {})
        uses = step.get("uses", "")
        if workflow_file == verify_file:
            if set(step) - {"uses", "with", "run"}:
                fail(workflow_file, f"set only uses, with, or run on steps in job {name}")
            if isinstance(uses, str) and uses.startswith("actions/checkout@") and inputs != {"persist-credentials": False}:
                fail(workflow_file, f"set only persist-credentials: false on checkout in job {name}")
        locked = ""
        if references is not None and "uses" in step:
            uses = uses if isinstance(uses, str) else "<non-string>"
            locked = is_locked(uses)
            locked = str(int(locked))
            used.add(uses)
        persist = inputs.get("persist-credentials") is False
        factory = inputs.get("repository") == "toshi0607/agent-factory"
        factory_ref = inputs.get("ref") == "${{ inputs.factory_ref }}"
        ref_guard = (step.get("shell") == "bash" and "if" not in step and
                     step.get("continue-on-error", False) is False and
                     step.get("env", {}).get("FACTORY_REF") == "${{ inputs.factory_ref }}")
        pinned_go = inputs.get("go-version") == "1.26.11" and inputs.get("check-latest") is False
        artifact_path = inputs.get("path") if uses.startswith("actions/download-artifact@") else ""
        emit("step", uses, locked, str(int(persist)), str(int("repository" in inputs)),
             str(int(factory)), str(int(pinned_go)), str(int(factory_ref)), str(int(ref_guard)),
             step.get("run", ""), str(run_line), step.get("working-directory", job_dir),
             artifact_path if isinstance(artifact_path, str) else "",
             step["name"] if isinstance(step.get("name"), str) else "")
if references is not None:
    for reference in references:
        if reference not in used:
            fail(workflow_file, f"remove unused reference {reference!r} from {lock_file}")
PY
  else
    ruby -ryaml - "${args[@]}" <<'RUBY'
workflow_file, verify_file, lock_file, *workflow_files = ARGV
reflect_file = ".github/workflows/p0-reflect.yml"
external_file = ".github/workflows/p0-external.yml"
reconcile_file = ".github/workflows/p0-reconcile.yml"
holdout_file = ".github/workflows/p0-holdout.yml"
holdout_caller = "poc/caller/factory-holdout.yml"
rerecord_file = ".github/workflows/p0-rerecord.yml"
rerecord_caller = "poc/caller/factory-rerecord.yml"
stage_jobs = {
  ".github/workflows/p0-run.yml" => %w[prepare start collect gate check record-probe],
  ".github/workflows/p0-check-only.yml" => %w[gate check],
  reflect_file => %w[gate reflect],
  external_file => %w[external]
}


def emit(*values)
  abort "#{ARGV.fetch(0)}: expected string workflow fields" unless values.all? { |value| value.is_a?(String) }
  abort "#{ARGV.fetch(0)}: NUL in a workflow field" if values.any? { |value| value.include?("\0") }
  print values.join("\0"), "\0"
end

def mapping_value(node, key)
  pair = node.children.each_slice(2).find { |name, _| name.value == key }
  pair && pair.last
end

def validate_node(node, loader)
  if node.is_a?(Psych::Nodes::Alias) || node.respond_to?(:anchor) && node.anchor
    raise ArgumentError, "aliases and anchors are not allowed"
  end
  (node.children || []).each { |child| validate_node(child, loader) }
  return unless node.is_a?(Psych::Nodes::Mapping)

  names = node.children.each_slice(2).map(&:first).grep(Psych::Nodes::Scalar).map(&:value)
  raise ArgumentError, "duplicate mapping key" if names.size != names.uniq.size
  keys = {}
  node.children.each_slice(2) do |key, _|
    if key.is_a?(Psych::Nodes::Scalar) && (key.value == "<<" || key.tag == "tag:yaml.org,2002:merge")
      raise ArgumentError, "merge keys are not allowed"
    end
    value = loader.accept(key)
    raise ArgumentError, "duplicate mapping key" if keys.key?(value)
    keys[value] = true
  end
end

def strict_yaml(source)
  documents = YAML.parse_stream(source).children
  raise ArgumentError, "expected exactly one YAML document" unless documents.length == 1
  root = documents.first.root
  classes = Psych::ClassLoader::Restricted.new([], [])
  loader = Psych::Visitors::NoAliasRuby.new(Psych::ScalarScanner.new(classes), classes)
  validate_node(root, loader)
  [root, loader]
end

def has_commit?(dependency)
  dependency.is_a?(Hash) && dependency["commit"].is_a?(String) &&
    dependency["commit"].match?(/\Asha1-[0-9a-f]{40}\z/)
end

def locked?(uses, references, dependencies)
  dependency = dependencies[uses]
  references.include?(uses) && has_commit?(dependency) &&
    dependency["ref"] == uses.rpartition("@").last
end

references = nil
used = {}
if lock_file
  begin
    lock_root, lock_loader = strict_yaml(File.read(lock_file, encoding: "UTF-8"))
    lock = lock_loader.accept(lock_root)
  rescue SystemCallError, Psych::Exception, ArgumentError => error
    abort "#{lock_file}: could not parse lockfile: #{error}"
  end
  unless lock.is_a?(Hash) && lock["version"] == "v0.0.3"
    abort "#{lock_file}: set lockfile version to v0.0.3"
  end
  workflows, dependencies = lock.values_at("workflows", "dependencies")
  unless workflows.is_a?(Hash) && dependencies.is_a?(Hash)
    abort "#{lock_file}: define workflows and dependencies as mappings"
  end
  workflows.each_key do |path|
    abort "#{lock_file}: remove the entry for unknown workflow #{path.inspect}" unless workflow_files.include?(path)
  end
  references = workflows[workflow_file]
  if workflow_file == reconcile_file && !workflows.key?(workflow_file)
    # Reuse the existing locked actions until this workflow has its own entry.
    names = %w[actions/checkout actions/setup-go actions/upload-artifact]
    references = Array(workflows[".github/workflows/p0-run.yml"]).select do |ref|
      ref.is_a?(String) && names.include?(ref.rpartition("@").first)
    end
  end
  unless references.is_a?(Array) && references.all? { |ref| ref.is_a?(String) }
    abort "#{workflow_file}: list this workflow and its references under workflows in #{lock_file}"
  end
  dependencies.each do |reference, dependency|
    abort "#{lock_file}: define dependency #{reference.inspect} as a mapping" unless dependency.is_a?(Hash)
    unless dependency["owner_id"].is_a?(Integer) && dependency["repo_id"].is_a?(Integer)
      abort "#{lock_file}: set owner_id and repo_id to integer IDs for dependency #{reference.inspect}"
    end
    children = dependency.fetch("uses", [])
    unless children.is_a?(Array) && children.all? { |child| child.is_a?(String) && has_commit?(dependencies[child]) }
      abort "#{lock_file}: lock each entry in uses for #{reference.inspect} with a sha1 commit"
    end
  end
end

begin
  source = File.read(workflow_file, encoding: "UTF-8")
  if [verify_file, reconcile_file, holdout_file, holdout_caller, rerecord_file, rerecord_caller].include?(workflow_file) || stage_jobs.key?(workflow_file)
    root, loader = strict_yaml(source)
    workflow = loader.accept(root)
  else
    root = YAML.parse(source).root
    workflow = YAML.safe_load(source)
  end
rescue SystemCallError, Psych::Exception, ArgumentError
  abort "#{workflow_file}: could not parse workflow YAML"
end
abort "#{workflow_file}: define the workflow as a mapping" unless workflow.is_a?(Hash)
if stage_jobs.key?(workflow_file)
  jobs = workflow["jobs"]
  stage = stage_jobs.fetch(workflow_file)
  expected = stage + %w[record notify]
  expected << "outcome" if workflow_file == external_file
  unless jobs.is_a?(Hash) && jobs.keys.sort == expected.sort
    abort "#{workflow_file}: define only the expected stage, record, notify, and external outcome jobs"
  end
  record = jobs["record"]
  unless Array(record["needs"]).sort == stage.sort
    abort "#{workflow_file}: make record need every stage job"
  end
  unless ["always()", "${{ always() }}"].include?(record["if"])
    abort "#{workflow_file}: run record with always()"
  end
  {"check" => "gate", "gate" => "collect"}.each do |name, dependency|
    if stage.include?(name) && stage.include?(dependency) && !Array(jobs[name]["needs"]).include?(dependency)
      abort "#{workflow_file}: make #{name} need #{dependency}"
    end
  end
end
if workflow_file == ".github/workflows/p0-run.yml"
  # The check job runs agent-written code; it uploads only the record and the staged check files.
  uploads = Array(jobs["check"]["steps"]).select do |step|
    step.is_a?(Hash) && step.fetch("uses", "").to_s.start_with?("actions/upload-artifact@")
  end.map { |step| step["with"] }
  staged = %w[checkresult.json gen-patch.diff regress.log gate-patch.diff gate-verdict.json].map do |name|
    "${{ runner.temp }}/#{name}\n"
  end.join
  unless uploads == [{"name" => "p0-record", "path" => "${{ runner.temp }}/record.json", "if-no-files-found" => "error"},
                     {"name" => "p0-check", "path" => staged, "if-no-files-found" => "error"}]
    abort "#{workflow_file}: upload only the check record and the staged check files from job check"
  end
end
rerecord_step_meta = {
  "Fetch the training passes" => {
    "env" => {
      "CORPUS_NAME" => "${{ inputs.corpus_name }}",
      "PASS1" => "${{ inputs.training_pass1 }}",
      "PASS2" => "${{ inputs.training_pass2 }}",
      "FACTORY_GCP_WIF_PROVIDER" => "${{ inputs.gcp_wif_provider }}",
      "FACTORY_GCP_SERVICE_ACCOUNT" => "${{ inputs.gcp_rerecord_service_account }}",
      "FACTORY_STATE_BUCKET" => "${{ inputs.state_bucket }}",
      "FACTORY_COMMIT" => "${{ inputs.factory_ref }}",
    },
  },
  "Compare the training passes" => {"working-directory" => "product"},
  "Prepare the holdout baseline" => {
    "env" => {
      "CORPUS_NAME" => "${{ inputs.corpus_name }}",
      "PASS1" => "${{ inputs.holdout_pass1 }}",
      "PASS2" => "${{ inputs.holdout_pass2 }}",
      "BASELINE" => "${{ inputs.baseline }}",
      "PREVIOUS_BASELINE" => "${{ inputs.previous_baseline }}",
      "FACTORY_GCP_WIF_PROVIDER" => "${{ inputs.gcp_wif_provider }}",
      "FACTORY_GCP_SERVICE_ACCOUNT" => "${{ inputs.gcp_rerecord_service_account }}",
      "FACTORY_STATE_BUCKET" => "${{ inputs.state_bucket }}",
      "FACTORY_COMMIT" => "${{ inputs.factory_ref }}",
    },
  },
  "Remove private holdout files" => {"if" => "always()"},
  "Replay training and regenerate tickets" => {
    "shell" => "bash",
    "working-directory" => "product",
    "env" => {"PRODUCT_COMMIT" => "${{ github.sha }}"},
  },
  "Write and validate the re-recording metric" => {
    "env" => {
      "PRODUCT_COMMIT" => "${{ github.sha }}",
      "BASELINE" => "${{ inputs.baseline }}",
    },
  },
  "Commit the re-recorded baseline" => {
    "shell" => "bash",
    "working-directory" => "product",
    "env" => {
      "BASELINE" => "${{ inputs.baseline }}",
      "PRODUCT_COMMIT" => "${{ github.sha }}",
      "GIT_CONFIG_COUNT" => "3",
      "GIT_CONFIG_KEY_0" => "core.hooksPath",
      "GIT_CONFIG_VALUE_0" => "/dev/null",
      "GIT_CONFIG_KEY_1" => "commit.gpgsign",
      "GIT_CONFIG_VALUE_1" => "false",
      "GIT_CONFIG_KEY_2" => "core.attributesFile",
      "GIT_CONFIG_VALUE_2" => "/dev/null",
    },
  },
  "Push the re-recording commit" => {
    "shell" => "bash",
    "working-directory" => "product",
    "env" => {
      "GITHUB_TOKEN" => "${{ github.token }}",
      "DEFAULT_BRANCH" => "${{ github.event.repository.default_branch }}",
      "PRODUCT_COMMIT" => "${{ github.sha }}",
      "GIT_CONFIG_COUNT" => "2",
      "GIT_CONFIG_KEY_0" => "http.https://github.com/.extraheader",
      "GIT_CONFIG_KEY_1" => "core.hooksPath",
      "GIT_CONFIG_VALUE_1" => "/dev/null",
    },
  },
}
if [rerecord_file, rerecord_caller].include?(workflow_file)
  event = workflow_file == rerecord_file ? "workflow_call" : "workflow_dispatch"
  events = workflow["on"] || workflow[true]
  unless (workflow.keys - ["name", true, "on", "permissions", "jobs"]).empty? &&
         events.is_a?(Hash) && events.keys == [event]
    abort "#{workflow_file}: use only the #{event} trigger and no top-level env or defaults"
  end
  user_inputs = %w[training_pass1 training_pass2 holdout_pass1 holdout_pass2 baseline previous_baseline]
  infra_inputs = %w[factory_ref gcp_wif_provider gcp_rerecord_service_account state_bucket corpus_name]
  inputs = events[event].fetch("inputs", {})
  expected = workflow_file == rerecord_file ? user_inputs + infra_inputs : user_inputs
  unless inputs.keys.sort == expected.sort && inputs.values.all? { |value| value["type"] == "string" && value["required"] == true }
    abort "#{workflow_file}: require the pinned re-recording string inputs"
  end
  jobs = workflow.fetch("jobs", {})
  if workflow_file == rerecord_caller
    caller = jobs.fetch("rerecord", {})
    unless jobs.keys == ["rerecord"] && caller.keys.sort == %w[permissions uses with] &&
           caller["permissions"] == {"id-token" => "write", "contents" => "write"}
      abort "#{workflow_file}: grant only id-token: write and contents: write to the re-recording caller"
    end
    unless caller["with"].keys.sort == (expected | infra_inputs).sort &&
           user_inputs.all? { |name| caller["with"][name] == "${{ inputs.#{name} }}" } &&
           caller["with"]["gcp_rerecord_service_account"] == "${{ vars.FACTORY_GCP_RERECORD_SERVICE_ACCOUNT }}"
      abort "#{workflow_file}: use the re-recording service account and forward the dispatch inputs"
    end
  else
    permissions = {"build" => {"contents" => "read"}, "training" => {"id-token" => "write", "contents" => "read"},
                   "holdout" => {"id-token" => "write"}, "tickets" => {"contents" => "read"}, "land" => {"contents" => "write"}}
    needs = {"build" => nil, "training" => "build", "holdout" => "build",
             "tickets" => %w[build training], "land" => %w[training holdout tickets]}
    unless jobs.keys.sort == permissions.keys.sort
      abort "#{workflow_file}: define only the five re-recording jobs"
    end
    permissions.each do |name, allowed|
      job = jobs[name]
      unless job["permissions"] == allowed
        abort "#{workflow_file}: set only the pinned permissions for job #{name}"
      end
      keys = %w[needs runs-on timeout-minutes permissions steps]
      keys << "env" if %w[build tickets].include?(name)
      unless job["needs"] == needs[name] && job["runs-on"] == "ubuntu-24.04" && (job.keys - keys).empty?
        abort "#{workflow_file}: use the pinned dependencies, runner and job keys for #{name}"
      end
    end
    image = {"CHECK_IMAGE" => "golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0"}
    unless %w[build tickets].all? { |name| jobs[name]["env"] == image }
      abort "#{workflow_file}: pin the build and tickets images to the judge image digest"
    end
    download = ->(name) { ["actions/download-artifact", {"name" => name, "path" => "${{ runner.temp }}/#{name}"}] }
    upload = ->(name, path = name) { ["actions/upload-artifact",
      {"name" => name, "path" => "${{ runner.temp }}/#{path}", "if-no-files-found" => "error"}] }
    checkout = ->(ref) { ["actions/checkout", {"ref" => ref, "path" => "product", "persist-credentials" => false}] }
    source = checkout.call("${{ github.sha }}")
    default = checkout.call("${{ github.event.repository.default_branch }}")
    tools = download.call("rerecord-tools")
    training = download.call("rerecord-training")
    layout = {
      "training" => [tools, source, "Fetch the training passes", "Compare the training passes", upload.call("rerecord-training")],
      "holdout" => [tools, "Prepare the holdout baseline", upload.call("rerecord-holdout", "rerecord-holdout.json"), "Remove private holdout files"],
      "tickets" => [source, tools, training, "Pull the check image", "Replay training and regenerate tickets", upload.call("rerecord-patch")],
      "land" => [tools, training, download.call("rerecord-holdout"), download.call("rerecord-patch"),
                 "Write and validate the re-recording metric", default,
                 "Commit the re-recorded baseline", "Push the re-recording commit"],
    }
    layout.each do |name, expected_steps|
      steps = jobs[name].fetch("steps", [])
      actual = steps.map { |step| step.key?("uses") ? [step["uses"].rpartition("@")[0], step["with"]] : step["name"] }
      unless actual == expected_steps
        abort "#{workflow_file}: use the pinned steps in #{name} and upload only the counts report from holdout"
      end
      steps.each do |step|
        if step.key?("uses") && step.keys.sort != %w[uses with]
          abort "#{workflow_file}: set only uses and with on actions in #{name}"
        end
        if step.key?("run") && step.reject { |key, _| %w[name run].include?(key) } != rerecord_step_meta.fetch(step["name"], {})
          abort "#{workflow_file}: pin the keys and env of step #{step["name"]} in #{name}"
        end
      end
    end
  end
end
if workflow_file == holdout_file
  jobs = workflow["jobs"]
  permissions = {"build" => {"contents" => "read"}, "measure" => {"id-token" => "write"},
                 "land" => {"contents" => "write"}}
  unless jobs.is_a?(Hash) && jobs.keys.sort == permissions.keys.sort
    abort "#{workflow_file}: define only the build, measure and land jobs"
  end
  permissions.each do |name, allowed|
    unless jobs[name].is_a?(Hash) && jobs[name]["permissions"] == allowed
      abort "#{workflow_file}: set only the pinned permissions for job #{name}"
    end
  end
  measure = jobs["measure"]
  unless measure["needs"] == "build" && measure["timeout-minutes"] == 20 &&
         (%w[container services continue-on-error] & measure.keys).empty?
    abort "#{workflow_file}: run measure after build with a 20-minute timeout and no job containers"
  end
  unless jobs["land"]["needs"] == "measure" && jobs["land"]["if"] == "inputs.land"
    abort "#{workflow_file}: run land after measure only when inputs.land is true"
  end
  steps = measure["steps"]
  unless steps.is_a?(Array) && steps.all? { |step| step.is_a?(Hash) }
    abort "#{workflow_file}: define the measure steps as a list of mappings"
  end
  unless measure["env"] == {"CHECK_IMAGE" => "golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0"}
    abort "#{workflow_file}: pin the measure image to the judge image digest"
  end
  steps.each do |step|
    if step["name"] == "Replay the holdout baseline" && step.keys.sort != %w[name run]
      abort "#{workflow_file}: run the pinned replay step unconditionally with its default shell and environment"
    end
  end
  baseline = jobs["build"].fetch("steps", []).select { |step| step["id"] == "baseline" }
  unless jobs["build"]["outputs"] == {"baseline" => "${{ steps.baseline.outputs.baseline }}"} && baseline.size == 1 &&
         baseline[0].reject { |key, _| key == "run" } ==
           {"name" => "Resolve baseline date", "id" => "baseline", "shell" => "bash", "working-directory" => "product",
            "env" => {"BASELINE" => "${{ inputs.baseline }}"}}
    abort "#{workflow_file}: resolve and export the baseline in build"
  end
  baseline_users = steps.map { |step| step.dig("env", "BASELINE") }.compact
  unless baseline_users == ["${{ needs.build.outputs.baseline }}"] * 2
    abort "#{workflow_file}: use the resolved build baseline in measure"
  end
  actions = steps.select { |step| step.key?("uses") }
  unless actions.size == 2 && actions[0]["uses"].to_s.start_with?("actions/download-artifact@") &&
         actions[0]["with"] == {"name" => "holdout-tools", "path" => "${{ runner.temp }}/holdout-tools"}
    abort "#{workflow_file}: download only holdout-tools and use no checkout in measure"
  end
  unless actions[1].keys.sort == %w[uses with] && actions[1]["uses"].to_s.start_with?("actions/upload-artifact@") &&
         actions[1]["with"] == {"name" => "holdout-metric", "path" => "${{ runner.temp }}/holdout-metric.json",
                               "if-no-files-found" => "error"}
    abort "#{workflow_file}: upload only the holdout metric file from measure"
  end
end
if [holdout_file, rerecord_file].include?(workflow_file)
  build = workflow["jobs"]["build"]
  weekly = workflow_file == holdout_file
  keys = %w[runs-on timeout-minutes permissions env steps]
  keys << "outputs" if weekly
  unless build.keys.sort == keys.sort && build["runs-on"] == "ubuntu-24.04" && build["timeout-minutes"] == 20 &&
         build["env"] == {"CHECK_IMAGE" => "golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0"} &&
         (%w[defaults env] & workflow.keys).empty?
    abort "#{workflow_file}: pin the baseline build runner, image and job keys"
  end
  tool_artifact = weekly ? "holdout-tools" : "rerecord-tools"
  checkout = ["actions/checkout", {"ref" => "${{ github.sha }}", "path" => "product", "persist-credentials" => false}]
  steps = build["steps"]
  prepare = weekly ? [checkout, "Resolve baseline date"] : ["Validate recording runs and dates", checkout]
  expected = ["Validate factory ref", *prepare,
              ["actions/checkout", {"repository" => "toshi0607/agent-factory", "ref" => "${{ inputs.factory_ref }}",
                                    "path" => "factory", "persist-credentials" => false}],
              ["actions/setup-go", {"go-version" => "1.26.11", "check-latest" => false, "cache" => false}],
              "Populate the product module cache", "Populate the factory module cache",
              "Build the product emulator", "Build the factory tools",
              ["actions/upload-artifact", {"name" => tool_artifact, "path" => "${{ runner.temp }}/baseline-tools",
                                           "if-no-files-found" => "error"}]]
  actual = steps.map { |step| step.key?("uses") ? [step["uses"].rpartition("@")[0], step["with"]] : step["name"] }
  unless actual == expected && steps.all? { |step| !step.key?("uses") || step.keys.sort == %w[uses with] }
    abort "#{workflow_file}: use only the pinned baseline build steps"
  end
  module_env = {"GOPROXY" => "https://proxy.golang.org", "GOVCS" => "*:off", "GOENV" => "off", "GOWORK" => "off", "GOTOOLCHAIN" => "local"}
  build_meta = {
    "Populate the product module cache" => {"working-directory" => "product", "env" => module_env},
    "Populate the factory module cache" => {"working-directory" => "factory", "env" => module_env},
    "Build the product emulator" => {"env" => {"PRODUCT_COMMIT" => "${{ github.sha }}"}},
    "Build the factory tools" => {},
  }
  steps.each do |step|
    if build_meta.key?(step["name"]) && (!step.key?("run") ||
        step.reject { |key, _| %w[name run].include?(key) } != build_meta[step["name"]])
      abort "#{workflow_file}: pin the keys and env of step #{step['name']} in build"
    end
  end
end
if workflow_file == holdout_caller
  jobs = workflow["jobs"]
  unless jobs.is_a?(Hash) && jobs.keys == ["holdout"] &&
         jobs["holdout"]["permissions"] == {"id-token" => "write", "contents" => "write"}
    abort "#{workflow_file}: grant only id-token: write and contents: write to the holdout caller"
  end
end
if workflow_file == reconcile_file
  jobs = workflow["jobs"]
  unless jobs.is_a?(Hash) && jobs.keys.sort == %w[notify reconcile]
    abort "#{workflow_file}: define only the reconcile and notify jobs"
  end
  steps = jobs["reconcile"].fetch("steps", [])
  product = steps.select do |step|
    step.fetch("uses", "").start_with?("actions/checkout@") && !step.fetch("with", {}).key?("repository")
  end.map { |step| step["with"] }
  unless product == [{"ref" => "${{ github.event.repository.default_branch }}", "path" => "product",
                      "fetch-depth" => 0, "persist-credentials" => false}]
    abort "#{workflow_file}: check out only the product default branch with full history and no persisted credentials"
  end
  listings = steps.select { |step| step["id"] == "workflow-runs" }
  unless listings.size == 1 && listings.first["env"] == {"GH_TOKEN" => "${{ github.token }}"}
    abort "#{workflow_file}: pass the GitHub token to the run listing step through env"
  end
  token = /\bgithub\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])/i
  unless source.scan(token).size == 2 && workflow.to_yaml.scan(token).size == 2
    abort "#{workflow_file}: pass the GitHub token only to the run listing and notify issue steps"
  end
end
if stage_jobs.key?(workflow_file) || workflow_file == reconcile_file
  notify = jobs["notify"]
  parent = workflow_file == reconcile_file ? "reconcile" : "record"
  unless [parent, [parent]].include?(notify["needs"])
    abort "#{workflow_file}: make notify need #{parent}"
  end
  guard = if parent == "reconcile"
            "${{ always() && (needs.reconcile.outputs.stop_set == 'true' || needs.reconcile.outputs.stop_present == 'true') }}"
          else
            "${{ always() && (needs.record.outputs.stop_set == 'true' || needs.record.outputs.stop_present == 'true') }}"
          end
  unless notify["if"] == guard
    abort "#{workflow_file}: use the stop outputs from #{parent} to guard notify"
  end
  notice = notify.fetch("steps", []).select { |step| step.dig("env", "GITHUB_TOKEN") == "${{ github.token }}" }
  unless notice.size == 1 && notice.first.fetch("run", "").match?(/^\s*exec "\$RUNNER_TEMP\/bin\/notify" issue /)
    abort "#{workflow_file}: pass the GitHub token only to the notify issue invocation"
  end
end
if workflow_file == reflect_file
  reflect = jobs["reflect"]
  abort "#{workflow_file}: remove the reflect job's if key" if reflect.key?("if")
  unless ["gate", ["gate"]].include?(reflect["needs"])
    abort "#{workflow_file}: make the reflect job need the gate job"
  end
  steps = reflect.fetch("steps", [])
  first = steps.first || {}
  unless first["id"] == "verify-gate" && first["shell"] == "bash" && !first.key?("if") && !first.key?("continue-on-error") &&
         first["env"] == {"GATE_ATTEMPT" => "${{ needs.gate.outputs.attempt }}", "RUN_ATTEMPT" => "${{ github.run_attempt }}"}
    abort "#{workflow_file}: verify the gate attempt and OIDC isolation in the first reflect step"
  end
  allowed_always = ["Upload reflect artifacts", "Summarize reflect"]
  jobs.each do |name, job|
    abort "#{workflow_file}: remove continue-on-error from job #{name}" if job.key?("continue-on-error")
    job.fetch("steps", []).each.with_index(1) do |step, index|
      if step.key?("continue-on-error") && !(name == "record" && step["uses"] == "actions/download-artifact@v8.0.2" &&
                                             step["continue-on-error"] == true)
        abort "#{workflow_file}: remove continue-on-error from step #{index} of job #{name}"
      end
      next if name == "record" && step["uses"] == "actions/upload-artifact@v7.0.2" && step["if"] == "always()"

      # The exempt steps run last, so an exempt name cannot cover the commit or the push.
      if step.key?("if") && !(name == "reflect" && step["if"] == "always()" && index > job["steps"].length - 2 &&
                              !step.key?("id") && allowed_always.delete(step["name"]))
        abort "#{workflow_file}: remove if from step #{index} of job #{name}"
      end
    end
  end
  pushes = steps.select { |step| step["id"] == "push" }
  auth = pushes.first.dig("env", "GITHUB_TOKEN") if pushes.size == 1
  token = /\b(?:github\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])|secrets\s*(?:\.\s*github_token\b|\[\s*['"]github_token['"]\s*\]))/i
  unless ["${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}"].include?(auth) &&
         pushes.first.fetch("run", "").match?(/^\s*exec "\$RUNNER_TEMP\/bin\/reflect" push /) &&
         source.scan(token).size == 2 && workflow.to_yaml.scan(token).size == 2
    abort "#{workflow_file}: pass the GitHub token only as GITHUB_TOKEN in the reflect push and notify issue steps"
  end
end
if workflow_file == external_file
  name, job = "external", jobs["external"]
  unless job.is_a?(Hash) && job["permissions"] == {"id-token" => "write", "contents" => "read"}
    abort "#{workflow_file}: set permissions for job #{name} to id-token: write and contents: read only"
  end
  if %w[if continue-on-error uses services container].any? { |key| job.key?(key) }
    abort "#{workflow_file}: remove if, continue-on-error, uses, services, and container from job #{name}"
  end
  steps = job["steps"]
  unless steps.is_a?(Array) && steps.all? { |step| step.is_a?(Hash) }
    abort "#{workflow_file}: define the steps of job #{name} as a list of mappings"
  end
  reserve = steps.each_index.select { |index| steps[index]["id"] == "reserve" }
  if reserve.size != 1 || steps[reserve.first].key?("if")
    abort "#{workflow_file}: define exactly one unconditional step with id reserve in job #{name}"
  end
  reserved = "steps.reserve.outputs.reserved == 'true'"
  always = "always() && " + reserved
  acceptance = "inputs.mode == 'acceptance'"
  record = "inputs.mode == 'record'"
  before = {
    "Check out training scenarios" => record + " && inputs.scenario_set == 'training'",
    "Download holdout scenarios" => record + " && inputs.scenario_set == 'holdout'",
    "Check record scenarios" => record
  }
  after = {
    "Pull the container image" => reserved,
    "Start the gateway" => reserved,
    "Run the acceptance client" => reserved + " && " + acceptance,
    "Run the recorder" => reserved + " && " + record,
    "Stop and remove the containers" => always,
    "Settle the reservation" => always,
    "Reconcile with Cloud Audit Logs" => always,
    "Store the gateway evidence" => always + " && " + record,
    "Check the gateway exit status" => always,
    "Publish corpus recordings" => always + " && " + record,
    "Summarize the external calls" => always
  }
  unless steps.take(reserve.first).map { |step| step["name"] }.select { |n| before.key?(n) } == before.keys
    abort "#{workflow_file}: prepare and check scenarios before reserving calls"
  end
  final_steps = steps.drop(reserve.first + 1)
  unless final_steps.size == after.size + 1 && final_steps.take(after.size).map { |step| step["name"] } == after.keys
    abort "#{workflow_file}: run the external client, settlement, reconciliation, and publication steps in order"
  end
  steps.each.with_index(1) do |step, index|
    step_name = step["name"]
    guard = index <= reserve.first + 1 ? before[step_name] : after.fetch(step_name, always)
    unless step["if"] == guard
      abort "#{workflow_file}: use the expected mode and reservation guard for step #{index} of job #{name}"
    end
    abort "#{workflow_file}: remove continue-on-error from step #{index} of job #{name}" if step.key?("continue-on-error")
    unless step.fetch("shell", "bash") == "bash"
      abort "#{workflow_file}: use only bash for step #{index} of job #{name}"
    end
  end
  checkout = steps.find { |step| step["name"] == "Check out training scenarios" }
  unless checkout["env"] == {
    "GITHUB_TOKEN" => "${{ github.token }}", "CALLER_REPOSITORY" => "${{ github.repository }}", "CALLER_SHA" => "${{ github.sha }}"
  }
    abort "#{workflow_file}: scope caller checkout credentials to the training checkout"
  end
  # These steps write the artifact directory or read private results. Their
  # fields other than name, if, and run are compared here, their run text in bash.
  selection = {"MODE" => "${{ inputs.mode }}", "SCENARIO_SET" => "${{ inputs.scenario_set }}"}
  state = {"FACTORY_GCP_WIF_PROVIDER" => "${{ inputs.gcp_wif_provider }}",
           "FACTORY_GCP_SERVICE_ACCOUNT" => "${{ inputs.gcp_ext_state_service_account }}",
           "FACTORY_STATE_BUCKET" => "${{ inputs.state_bucket }}"}
  corpus = {"CORPUS_NAME" => "${{ inputs.corpus_name }}", "SCENARIO_SET" => selection["SCENARIO_SET"],
            "PASS" => "${{ inputs.pass }}"}.merge(state)
  pinned = {
    "Reserve the job's external calls" => {
      "id" => "reserve", "working-directory" => "factory", "env" => selection.merge(state)
    },
    "Stop and remove the containers" => {"env" => selection},
    "Settle the reservation" => {"env" => state},
    "Reconcile with Cloud Audit Logs" => {"env" => selection.merge(state).merge(
      "FACTORY_GCP_EXTERNAL_SERVICE_ACCOUNT" => "${{ inputs.gcp_ext_record_service_account }}",
      "RECORD_PROJECT" => "${{ inputs.record_project }}", "RECORD_PROJECT_NUMBER" => "${{ inputs.record_project_number }}"
    )},
    "Download holdout scenarios" => {"env" => {"CORPUS_NAME" => corpus["CORPUS_NAME"]}.merge(state)},
    "Check record scenarios" => {"working-directory" => "factory", "env" => {"SCENARIO_SET" => selection["SCENARIO_SET"]}},
    "Store the gateway evidence" => {"env" => corpus},
    "Check the gateway exit status" => {},
    "Publish corpus recordings" => {"env" => corpus},
    "Summarize the external calls" => {"env" => {"MODE" => selection["MODE"]}}
  }
  artifact_dir = /runner\.temp|runner_temp|external/i
  steps.each.with_index(1) do |step, index|
    env = step.fetch("env", {})
    if pinned.key?(step["name"])
      fields = step.reject { |key, _| %w[name if run].include?(key) }
      unless fields == pinned[step["name"]] && step["run"].is_a?(String)
        abort "#{workflow_file}: pin the keys and env of step #{index} of job #{name}"
      end
    elsif !env.is_a?(Hash) || selection.any? { |key, value| env.fetch(key, value) != value }
      abort "#{workflow_file}: set MODE and SCENARIO_SET only from inputs in step #{index} of job #{name}"
    end
    if [*env.values, step.fetch("working-directory", "")].any? { |value| value.to_s.match?(artifact_dir) }
      abort "#{workflow_file}: keep the artifact directory out of env and working-directory in step #{index} of job #{name}"
    end
  end
  [job, workflow].each do |scope|
    env = scope.fetch("env", {})
    unless env.is_a?(Hash) && (env.keys & selection.keys).empty?
      abort "#{workflow_file}: set MODE and SCENARIO_SET only in step env of job #{name}"
    end
    directory = scope.dig("defaults", "run", "working-directory") || ""
    if [*env.values, directory].any? { |value| value.to_s.match?(artifact_dir) }
      abort "#{workflow_file}: keep the artifact directory out of env and working-directory in job #{name}"
    end
  end
  unless steps.select { |step| step.key?("uses") }.map { |step| step["uses"].to_s.split("@").first } ==
         %w[actions/checkout actions/setup-go actions/upload-artifact]
    abort "#{workflow_file}: use only the checkout, setup-go, and upload-artifact actions in job #{name}"
  end
  artifact = final_steps.last
  names = %w[audit.jsonl audit-digest.json summary.json reservation.json client.json reconcile.json gateway-exit gateway.log client.log training-recordings/**/*.jsonl]
  unless artifact.fetch("uses", "").start_with?("actions/upload-artifact@") &&
         artifact.dig("with", "path").to_s.lines.map(&:chomp) == names.map { |file| "${{ runner.temp }}/external/#{file}" }
    abort "#{workflow_file}: upload only the external evidence files and staged training recordings"
  end
  # The receiver address goes to the gateway only. The other two mentions are
  # the input itself and the validation message.
  receiver = {"Validate inputs" => "RECEIVER_URL", "Start the gateway" => "FACTORY_RECEIVER_URL"}
  unless source.scan("receiver_url").size == 4 && steps.select { |step| receiver.key?(step["name"]) }.all? { |step|
    step.dig("env", receiver[step["name"]]) == "${{ inputs.receiver_url }}"
  }
    abort "#{workflow_file}: pass receiver_url only to the validation and gateway steps"
  end
  token = /\b(?:github\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])|secrets\b)/i
  unless source.scan(token).size == 2 && workflow.to_yaml.scan(token).size == 2
    abort "#{workflow_file}: allow the GitHub token only in the training checkout and notify steps"
  end
end
if workflow_file == verify_file
  # Look up the literal key because YAML 1.1 resolves unquoted 'on' as a boolean.
  events_node = mapping_value(root, "on")
  events = loader.accept(events_node) if events_node
  unless events.is_a?(Hash) && events.size == 2 && events.key?("pull_request") &&
         [nil, {}].include?(events["pull_request"]) && events["push"] == {"branches" => ["main"]}
    abort "#{workflow_file}: trigger on pull_request without filters and pushes to main only"
  end
  if workflow.key?("defaults") || workflow.key?("env")
    abort "#{workflow_file}: remove top-level defaults and env"
  end
end
jobs_node = mapping_value(root, "jobs")
emit("workflow", workflow["permissions"] == {} ? "1" : "0")
default_dir = workflow.dig("defaults", "run", "working-directory") || ""
workflow.fetch("jobs").each do |name, job|
  if workflow_file == verify_file
    unless job.size == 5 && (%w[runs-on timeout-minutes permissions env steps] - job.keys).empty?
      abort "#{workflow_file}: set only runs-on, timeout-minutes, permissions, env, and steps in job #{name}"
    end
    unless job["runs-on"] == "ubuntu-24.04" && job["env"] == {"GH_TOKEN" => "${{ github.token }}"}
      abort "#{workflow_file}: use ubuntu-24.04 and set only GH_TOKEN to github.token in job #{name}"
    end
  end
  permissions = job["permissions"]
  oidc = permissions == "write-all" || permissions.is_a?(Hash) && permissions["id-token"] == "write"
  contents_write = permissions == "write-all" || permissions.is_a?(Hash) && permissions["contents"] == "write"
  actions = ["read-all", "write-all"].include?(permissions) || permissions.is_a?(Hash) && ["read", "write"].include?(permissions["actions"])
  recovery_permissions = permissions == {"id-token" => "write", "contents" => "read", "actions" => "read"}
  reconcile_caller_permissions = permissions == {"id-token" => "write", "contents" => "read", "actions" => "read", "issues" => "write"}
  issues_write = permissions == "write-all" || permissions.is_a?(Hash) && permissions["issues"] == "write"
  emit("job", name, oidc ? "1" : "0", permissions == {} ? "1" : "0",
       permissions == {"contents" => "read"} ? "1" : "0", actions ? "1" : "0",
       recovery_permissions ? "1" : "0", reconcile_caller_permissions ? "1" : "0", contents_write ? "1" : "0",
       permissions == {"contents" => "write"} ? "1" : "0",
       permissions == {"id-token" => "write", "contents" => "read"} ? "1" : "0",
       permissions == {"id-token" => "write", "contents" => "write", "issues" => "write"} ? "1" : "0",
       permissions == {"id-token" => "write", "contents" => "read", "issues" => "write"} ? "1" : "0",
       issues_write ? "1" : "0", permissions == {"issues" => "write"} ? "1" : "0", job.fetch("uses", ""))
  if references && references.include?(job["uses"])
    uses = job["uses"]
    unless locked?(uses, references, dependencies)
      abort "#{workflow_file}: lock reusable workflow #{uses.inspect} in #{lock_file} with a matching ref and sha1 commit"
    end
    used[uses] = true
  end
  job_dir = job.dig("defaults", "run", "working-directory") || default_dir
  steps_node = mapping_value(mapping_value(jobs_node, name), "steps")
  job.fetch("steps", []).each_with_index do |step, index|
    if step.key?("continue-on-error") && step.fetch("run", "").gsub("\\\n", "").match?(/\baudit["']?\s+record\b/)
      abort "#{workflow_file}: remove continue-on-error from the audit record step of job #{name}"
    end
    run_node = mapping_value(steps_node.children[index], "run")
    run_line = run_node ? run_node.start_line + 1 : 0
    run_line += 1 if run_node && [Psych::Nodes::Scalar::LITERAL, Psych::Nodes::Scalar::FOLDED].include?(run_node.style)
    uses = step.fetch("uses", "")
    if workflow_file == verify_file
      unless (step.keys - %w[uses with run]).empty?
        abort "#{workflow_file}: set only uses, with, or run on steps in job #{name}"
      end
      if uses.is_a?(String) && uses.start_with?("actions/checkout@") && step["with"] != {"persist-credentials" => false}
        abort "#{workflow_file}: set only persist-credentials: false on checkout in job #{name}"
      end
    end
    locked = ""
    if references && step.key?("uses")
      uses = "<non-string>" unless uses.is_a?(String)
      locked = locked?(uses, references, dependencies)
      locked = locked ? "1" : "0"
      used[uses] = true
    end
    persist = step.dig("with", "persist-credentials") == false
    has_repository = (step["with"] || {}).key?("repository")
    factory = step.dig("with", "repository") == "toshi0607/agent-factory"
    factory_ref = step.dig("with", "ref") == "${{ inputs.factory_ref }}"
    ref_guard = step["shell"] == "bash" && !step.key?("if") && step.fetch("continue-on-error", false) == false &&
                step.dig("env", "FACTORY_REF") == "${{ inputs.factory_ref }}"
    pinned_go = step.dig("with", "go-version") == "1.26.11" && step.dig("with", "check-latest") == false
    artifact_path = uses.start_with?("actions/download-artifact@") && step.dig("with", "path")
    emit("step", uses, locked, persist ? "1" : "0", has_repository ? "1" : "0",
         factory ? "1" : "0", pinned_go ? "1" : "0",
         factory_ref ? "1" : "0", ref_guard ? "1" : "0",
         step.fetch("run", ""), run_line.to_s, step.fetch("working-directory", job_dir),
         artifact_path.is_a?(String) ? artifact_path : "",
         step["name"].is_a?(String) ? step["name"] : "")
  end
end
if references
  references.each do |reference|
    abort "#{workflow_file}: remove unused reference #{reference.inspect} from #{lock_file}" unless used.key?(reference)
  end
end
RUBY
  fi
}

fail() {
  printf '%s: %s\n' "$file" "$*" >&2
  exit 1
}

pinned='@([[:xdigit:]]{40})$'
action_version='^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+(/[^/@[:space:]]+)*@v[0-9]+\.[0-9]+\.[0-9]+$'
lockfile=.github/workflows/actions.lock
verify_lockfile=.github/workflows/verify-lockfile.yml
reflect_workflow=.github/workflows/p0-reflect.yml
external_workflow=.github/workflows/p0-external.yml
external_caller=poc/caller/factory-p0-external.yml
holdout_workflow=.github/workflows/p0-holdout.yml
holdout_caller=poc/caller/factory-holdout.yml
rerecord_workflow=.github/workflows/p0-rerecord.yml
rerecord_caller=poc/caller/factory-rerecord.yml
reconcile_workflow=.github/workflows/p0-reconcile.yml
reconcile_caller=poc/caller/factory-reconcile.yml
forbidden='(^|[^[:alnum:]_.-])(docker|make|go[[:space:]]+(test|run|generate))([^[:alnum:]_.-]|$)'
# The external-call job runs containers; its docker commands are pinned below instead.
forbidden_external='(^|[^[:alnum:]_.-])(make|go[[:space:]]+(test|run|generate))([^[:alnum:]_.-]|$)'
docker_command='(^|[^[:alnum:]_.-])docker[[:blank:]]+([^[:blank:];&|<>]+)([[:blank:]]+([^[:blank:];&|<>]+))?'
build='(^|[^[:alnum:]_.-])go[[:space:]]+build([^[:alnum:]_.-]|$)'
# Match literal -o arguments in run blocks, including quoted paths and -o=path.
build_output=$'(^|[^[:alnum:]_.-])go[[:blank:]]+build[[:blank:]]+([^;&|[:cntrl:]]*[[:blank:]])?-o([[:blank:]]+|=)("[^"]+"|\'[^\']+\'|[^[:space:];&|]+)'
change_dir='(^|[^[:alnum:]_.-])(cd|pushd|popd)([^[:alnum:]_.-]|$)'
session_path='\$(RUNNER_TEMP|\{RUNNER_TEMP\})(/bin)?/session'
session_command="(^|[;&|])[[:blank:]]*((if|elif|then|else|do|!|exec)[[:blank:]]+)*(\"$session_path\"|$session_path)([[:blank:];&|<>]|$)"
factory_ref_guard=$(cat <<'BASH'
if [[ ! "$FACTORY_REF" =~ ^[0-9a-f]{40}$ ]]; then
  printf 'factory_ref must be a full lowercase commit SHA\n' >&2
  exit 1
fi
BASH
)
reflect_push_guard=$(cat <<'BASH'
credential="$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w 0)"
printf '::add-mask::%s\n' "$credential"
GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $credential"
printf '::add-mask::%s\n' "$GIT_CONFIG_VALUE_0"
BASH
)
external_client_run=$(cat <<'BASH'
set -euo pipefail
timeout --signal=TERM --kill-after=10 300 docker run --name p0-ext-client --network p0-ext-net \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
  --pids-limit 64 --memory 256m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --mount type=bind,source="$RUNNER_TEMP/bin/extclient",target=/opt/factory/extclient,readonly \
  "$CHECK_IMAGE" /opt/factory/extclient -addr gateway:8443 \
  -project "$RECORD_PROJECT" -run "$RUN_PREFIX" -test-member "$TEST_MEMBER" \
  -reserved-read "$RESERVED_READ" -reserved-write "$RESERVED_WRITE" \
  | head -c 1048576 > "$RUNNER_TEMP/external/client.json"
BASH
)
external_recorder_run=$(cat <<'BASH'
set -euo pipefail
private="$RUNNER_TEMP/recorder-private"
scenarios="$private/holdout"
if [[ "$SCENARIO_SET" == training ]]; then
  scenarios="$RUNNER_TEMP/caller/corpus/scenarios"
fi
mkdir -m 0700 "$private/recordings"
sudo chown 65534:65534 "$private/recordings"
# The recorder needs up to 60 seconds after SIGTERM for cleanup and its sweep.
timeout --signal=TERM --kill-after=75 1500 docker run --name p0-ext-client --network p0-ext-net \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
  --pids-limit 64 --memory 256m --log-driver=none --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --mount type=bind,source="$RUNNER_TEMP/bin/recorder",target=/opt/factory/recorder,readonly \
  --mount type=bind,source="$GITHUB_WORKSPACE/factory/policy/google-cloud-emulator.yaml",target=/etc/factory/policy.yaml,readonly \
  --mount type=bind,source="$RUNNER_TEMP/gateway/reservation.json",target=/etc/factory/reservation.json,readonly \
  --mount type=bind,source="$scenarios",target=/scenarios,readonly \
  --mount type=bind,source="$private/recordings",target=/out \
  "$CHECK_IMAGE" /opt/factory/recorder -addr gateway:8443 -scenarios /scenarios -out /out \
  -project "$RECORD_PROJECT" -project-number "$RECORD_PROJECT_NUMBER" -run "$RUN_PREFIX" \
  -test-member "$TEST_MEMBER" -recorder-account "$RECORDER_ACCOUNT" -pass "$PASS" \
  -reservation /etc/factory/reservation.json 2>/dev/null \
  | head -c 1048576 > "$private/report.json"
BASH
)
# The only lines that may stage the gateway audit for the artifact. Holdout
# record runs stage nothing; leading blanks are ignored when comparing.
external_audit_copy=$(cat <<'BASH'
audit="$out/audit.jsonl"
if [[ -f "$audit" && ! -L "$audit" ]]; then
if [[ "$MODE" != record ]]; then
cp -- "$audit" "$RUNNER_TEMP/external/audit.jsonl"
elif [[ "$SCENARIO_SET" == training ]]; then
# Reconcile and publication use the original. Holdout artifacts get no per-call audit.
jq -Rc 'fromjson? | del(.resources, .resource_sha256)' "$audit" > "$RUNNER_TEMP/external/audit.jsonl" 2>/dev/null
fi
fi
BASH
)
external_audit_read='audit="$RUNNER_TEMP/external/audit.jsonl"'
# The steps that write the artifact directory, read the full reconcile result,
# or publish recordings, compared as whole run blocks.
IFS= read -r -d '' external_stop_step <<'BASH' || true
set -euo pipefail
if [[ "$MODE" == record ]]; then
  docker rm --force p0-ext-client >/dev/null 2>&1 || true
fi
killed=false
if ! docker stop --time 15 p0-ext-gateway >/dev/null 2>&1; then
  killed=true
  docker kill p0-ext-gateway >/dev/null 2>&1 || true
fi
gateway_exit="$(docker inspect --format '{{.State.ExitCode}}' p0-ext-gateway 2>/dev/null || true)"
# Docker stop sends SIGKILL if the gateway does not exit in time.
if [[ "$gateway_exit" == 137 ]]; then
  killed=true
fi
printf '%s %s\n' "$gateway_exit" "$killed" > "$RUNNER_TEMP/external/gateway-exit"
names=(gateway client)
if [[ "$MODE" == record ]]; then
  names=(gateway)
fi
for name in "${names[@]}"; do
  { docker logs "p0-ext-$name" 2>&1 || true; } | head -c 1048576 > "$RUNNER_TEMP/external/$name.log" || true
done
docker rm --force p0-ext-client p0-ext-gateway >/dev/null 2>&1 || true
docker network rm p0-ext-net >/dev/null 2>&1 || true
out="$RUNNER_TEMP/gateway-out"
if [[ -d "$out" && ! -L "$out" ]]; then
  sudo chown -R "$(id -u):$(id -g)" "$out"
  if [[ -f "$out/summary.json" && ! -L "$out/summary.json" ]]; then
    cp -- "$out/summary.json" "$RUNNER_TEMP/external/summary.json"
  fi
  audit="$out/audit.jsonl"
  if [[ -f "$audit" && ! -L "$audit" ]]; then
    if [[ "$MODE" != record ]]; then
      cp -- "$audit" "$RUNNER_TEMP/external/audit.jsonl"
    elif [[ "$SCENARIO_SET" == training ]]; then
      # Reconcile and publication use the original. Holdout artifacts get no per-call audit.
      jq -Rc 'fromjson? | del(.resources, .resource_sha256)' "$audit" > "$RUNNER_TEMP/external/audit.jsonl" 2>/dev/null
    fi
  fi
  if [[ "$MODE" == record && -f "$audit" && ! -L "$audit" ]]; then
    # The audit event records the hash of the original that reconcile reads.
    sum="$(sha256sum -- "$audit")"
    lines="$(wc -l < "$audit")"
    jq -n --arg sha256 "${sum%% *}" --argjson lines "$lines" '{sha256: $sha256, lines: $lines}' \
      > "$RUNNER_TEMP/external/audit-digest.json"
  fi
fi
BASH
IFS= read -r -d '' external_reconcile_step <<'BASH' || true
set -euo pipefail
audit="$RUNNER_TEMP/external/audit.jsonl"
result="$RUNNER_TEMP/external/reconcile.json"
if [[ "$MODE" == record ]]; then
  audit="$RUNNER_TEMP/gateway-out/audit.jsonl"
  result="$RUNNER_TEMP/recorder-private/reconcile.json"
fi
status=0
"$RUNNER_TEMP/bin/gateway" reconcile -audit "$audit" \
  -summary "$RUNNER_TEMP/external/summary.json" \
  -project "$RECORD_PROJECT" -project-number "$RECORD_PROJECT_NUMBER" -run "$RUN_PREFIX" \
  -out "$result" || status=$?
if [[ $status == 1 ]]; then
  (
    exec "$RUNNER_TEMP/bin/session" state stop -reason "external reconcile mismatch" -stage external -work-id "$WORK_ID"
  )
fi
staged=0
if [[ "$MODE" == record && "$SCENARIO_SET" == holdout && -f "$result" ]]; then
  # Holdout artifacts keep only the outcome and counts.
  jq '
    def number: if type == "number" then . else null end;
    def size: if type == "array" then length else null end;
    {
      outcome: (.outcome | if type == "string" then . else null end),
      expected: (.expected | number), actual: (.actual | number), polls: (.polls | number),
      missing_in_cloud_logs: (.missing_in_cloud_logs | size),
      unexpected_in_cloud_logs: (.unexpected_in_cloud_logs | size),
      leftover_resources: (.leftover_resources | size),
      unreconciled_forwarded: (.unreconciled_forwarded | size),
      unfinished_intents: (.unfinished_intents | size)
    }
  ' "$result" > "$RUNNER_TEMP/external/reconcile.json" 2>/dev/null || staged=$?
elif [[ "$MODE" == record && -f "$result" ]]; then
  jq '
    .missing_in_cloud_logs |= ((. // []) | map(del(.resource))) |
    .unexpected_in_cloud_logs |= ((. // []) | map(del(.resource))) |
    .leftover_resources |= ((. // []) | map(null)) |
    .unreconciled_forwarded |= ((. // []) | map(del(.resource))) |
    .unfinished_intents |= ((. // []) | map(del(.resource)))
  ' "$result" > "$RUNNER_TEMP/external/reconcile.json" 2>/dev/null || staged=$?
fi
# A staging failure leaves no partial result and keeps the reconcile status.
if [[ "$staged" != 0 ]]; then
  rm -f -- "$RUNNER_TEMP/external/reconcile.json"
  printf 'Could not stage the reconcile result\n' >&2
fi
exit "$status"
BASH
IFS= read -r -d '' external_holdout_step <<'BASH' || true
exec "$RUNNER_TEMP/bin/corpus" fetch-holdout -corpus-name "$CORPUS_NAME" \
  -dir "$RUNNER_TEMP/recorder-private/holdout"
BASH
IFS= read -r -d '' external_check_scenarios_step <<'BASH' || true
set -euo pipefail
if [[ "$SCENARIO_SET" == training ]]; then
  dir="$RUNNER_TEMP/caller/corpus/scenarios"
else
  dir="$RUNNER_TEMP/recorder-private/holdout"
fi
status=0
"$RUNNER_TEMP/bin/corpus" check -scenarios "$dir" -policy policy/google-cloud-emulator.yaml -min-per-rpc 0 \
  > "$RUNNER_TEMP/recorder-private/check.json" 2>/dev/null || status=$?
# Never emit scenario data, even when a request or YAML file is invalid.
count="$(jq -er '.violations | arrays | length' "$RUNNER_TEMP/recorder-private/check.json" 2>/dev/null)" || {
  printf 'Could not check record scenarios\n' >&2
  exit 1
}
printf 'Scenario violations: %s\n' "$count"
[[ "$status" == 0 && "$count" == 0 ]]
BASH
IFS= read -r -d '' external_evidence_step <<'BASH' || true
set -euo pipefail
# Keep the original audit and the full reconcile result whatever the outcome.
# The command prints only the number of stored files.
if ! stored="$("$RUNNER_TEMP/bin/corpus" publish-evidence -corpus-name "$CORPUS_NAME" -scenario-set "$SCENARIO_SET" \
    -pass "$PASS" -gateway-audit "$RUNNER_TEMP/gateway-out/audit.jsonl" \
    -reconcile "$RUNNER_TEMP/recorder-private/reconcile.json" 2>/dev/null)"; then
  printf 'Could not store the gateway evidence\n' >&2
  exit 1
fi
if [[ "$stored" == 0 ]]; then
  printf 'No gateway evidence to store\n'
else
  printf 'Stored the gateway evidence\n'
fi
BASH
IFS= read -r -d '' external_publish_step <<'BASH' || true
set -euo pipefail
private="$RUNNER_TEMP/recorder-private"
dir="$RUNNER_TEMP/external"
printf '0\n' > "$dir/uploaded.json"
if ! jq -es '
  def count: type == "number" and . >= 0 and floor == .;
  select(length == 1) | .[0] |
  select((.scenarios | count) and (.recorded | count) and (.abandoned | count) and (.residual | count) and
         (.swept | count) and (.incomplete | type == "boolean") and (.refused | type == "array") and
         (.transient | type == "array") and (.invalid | type == "array")) |
  {scenarios, recorded, abandoned, residual, swept, incomplete, refused: (.refused | length),
   transient: (.transient | length), invalid: (.invalid | length)}
' "$private/report.json" > "$private/counts.json" 2>/dev/null; then
  printf '%s\n' '{"recorded":0,"abandoned":0,"refused":0,"transient":0,"invalid":0,"residual":0,"swept":0,"incomplete":true}' > "$dir/client.json"
  printf 'Recorder report unavailable\n' >&2
  exit 1
fi
if [[ "$SCENARIO_SET" == holdout ]]; then
  cp -- "$private/counts.json" "$dir/client.json"
else
  cp -- "$private/report.json" "$dir/client.json"
fi
if ! jq -e '.residual == 0' "$private/counts.json" >/dev/null ||
   ! jq -e '.outcome == "match" or .outcome == "incomplete"' "$private/reconcile.json" >/dev/null 2>&1; then
  exit 0
fi
recordings="$private/recordings"
[[ -d "$recordings" && ! -L "$recordings" ]]
sudo chown -R -P "$(id -u):$(id -g)" "$recordings"
if [[ "$SCENARIO_SET" == training ]]; then
  # Stage regular files only, without following links out of the client output.
  find -P "$recordings" -type f -name '*.jsonl' -print0 | while IFS= read -r -d '' file; do
    relative="${file#"$recordings/"}"
    [[ "$relative" =~ ^[a-z0-9-]{1,64}/[a-z0-9-]{3,60}\.jsonl$ ]] || exit 1
    target="$dir/training-recordings/$relative"
    mkdir -p "${target%/*}"
    cp -- "$file" "$target"
  done
fi
"$RUNNER_TEMP/bin/corpus" publish-recordings -corpus-name "$CORPUS_NAME" -scenario-set "$SCENARIO_SET" \
  -pass "$PASS" -dir "$recordings" -report "$private/report.json" \
  -gateway-audit "$RUNNER_TEMP/gateway-out/audit.jsonl" > "$dir/uploaded.json"
BASH
IFS= read -r -d '' external_summary_step <<'BASH' || true
set -euo pipefail
dir="$RUNNER_TEMP/external"
count() {
  local value
  if [[ -f "$dir/$2" && ! -L "$dir/$2" ]] &&
     value="$(jq -er "($3) | numbers" "$dir/$2" 2>/dev/null)" &&
     [[ "$value" =~ ^[0-9]+$ ]]; then
    printf -- '- %s: %s\n' "$1" "$value"
  fi
}
if [[ "$MODE" == record ]]; then
  {
    printf '### P0 external recordings\n\n'
    count 'recorded' client.json '.recorded'
    count 'abandoned' client.json '.abandoned'
    count 'refused' client.json '.refused | if type == "array" then length else . end'
    count 'transient' client.json '.transient | if type == "array" then length else . end'
    count 'invalid' client.json '.invalid | if type == "array" then length else . end'
    count 'residual' client.json '.residual'
    count 'swept' client.json '.swept'
    count 'incomplete' client.json 'if .incomplete == false then 0 else 1 end'
    count 'uploaded objects' uploaded.json '.'
  } >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi
{
  printf '### P0 external calls\n\n'
  if [[ -f "$dir/client.json" && ! -L "$dir/client.json" ]] &&
     jq -es 'length == 1 and .[0].ok == true' "$dir/client.json" >/dev/null 2>&1; then
    printf -- '- client: passed\n'
  else
    printf -- '- client: failed\n'
  fi
  if [[ -f "$dir/reconcile.json" && ! -L "$dir/reconcile.json" ]] &&
     outcome="$(jq -ers 'select(length == 1) | .[0].outcome | select(IN("match", "mismatch", "incomplete"))' "$dir/reconcile.json" 2>/dev/null)"; then
    printf -- '- reconcile: %s\n' "$outcome"
  else
    printf -- '- reconcile: unavailable\n'
  fi
  count 'client cases passed' client.json '[.cases[] | select(.ok == true)] | length'
  count 'client cases total' client.json '.cases | length'
  count 'gateway forwarded calls' summary.json '[.categories[].forwarded] | add // 0'
  count 'gateway refused calls' summary.json '[.categories[].refused] | add // 0'
  count 'audit log entries expected' reconcile.json '.expected'
  count 'audit log entries found' reconcile.json '.actual'
  count 'missing audit log entries' reconcile.json '.missing_in_cloud_logs | length'
  count 'unexpected audit log entries' reconcile.json '.unexpected_in_cloud_logs | length'
  count 'leftover resources' reconcile.json '.leftover_resources | length'
} >> "$GITHUB_STEP_SUMMARY"
BASH
IFS= read -r -d '' external_reserve_step <<'BASH' || true
set -euo pipefail
mkdir -m 0700 "$RUNNER_TEMP/gateway" "$RUNNER_TEMP/external"
reservation="$RUNNER_TEMP/gateway/reservation.json"
args=()
if [[ "$MODE" == record ]]; then
  scenarios="$RUNNER_TEMP/recorder-private/holdout"
  if [[ "$SCENARIO_SET" == training ]]; then
    scenarios="$RUNNER_TEMP/caller/corpus/scenarios"
  fi
  args=(-job-budget record_job_calls -scenarios "$scenarios")
fi
status=0
"$RUNNER_TEMP/bin/gateway" reserve -policy policy/google-cloud-emulator.yaml \
  -work-id "$WORK_ID" -out "$reservation" "${args[@]}" || status=$?
case "$status" in
  0) ;;
  5)
    printf '::notice::monthly budget exhausted; the external-call stage did not start\n'
    printf 'reserved=false\n' >> "$GITHUB_OUTPUT"
    exit 0
    ;;
  *) exit "$status" ;;
esac
printf 'reserved=true\n' >> "$GITHUB_OUTPUT"
chmod 0644 "$reservation"
cp -- "$reservation" "$RUNNER_TEMP/external/reservation.json"
if [[ "$MODE" == acceptance ]]; then
  reserved_read="$(jq -er '.reserved["sm-read"]' "$reservation")"
  reserved_write="$(jq -er '.reserved["sm-write"]' "$reservation")"
  if [[ ! "$reserved_read" =~ ^[1-9][0-9]{0,5}$ || ! "$reserved_write" =~ ^[1-9][0-9]{0,5}$ ]]; then
    printf 'The reservation has no Secret Manager read and write counts\n' >&2
    exit 1
  fi
  printf 'RESERVED_READ=%s\nRESERVED_WRITE=%s\n' "$reserved_read" "$reserved_write" >> "$GITHUB_ENV"
fi
BASH
IFS= read -r -d '' external_settle_step <<'BASH' || true
set -euo pipefail
exec "$RUNNER_TEMP/bin/gateway" settle -reservation "$RUNNER_TEMP/gateway/reservation.json" \
  -summary "$RUNNER_TEMP/external/summary.json"
BASH
IFS= read -r -d '' external_exit_step <<'BASH' || true
set -euo pipefail
status="$RUNNER_TEMP/external/gateway-exit"
if [[ ! -f "$status" || $(<"$status") != '0 false' ]]; then
  printf 'The gateway did not exit cleanly\n' >&2
  exit 1
fi
BASH
# The only lines outside the pinned steps that may name the private directories.
external_private_lines='Build gateway, client, and session CLI|mkdir -m 0700 "$RUNNER_TEMP/recorder-private"
Start the gateway|mkdir -m 0700 "$RUNNER_TEMP/gateway-out"
Start the gateway|cp -- "$RUNNER_TEMP/gateway/reservation.json" "$RUNNER_TEMP/gateway-out/reservation.json"
Start the gateway|sudo chown -R 65534:65534 "$RUNNER_TEMP/gateway-out"'
external_gateway_create=$(cat <<'BASH'
docker create --name p0-ext-gateway --network bridge \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
  --pids-limit 256 --memory 512m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --mount type=bind,source="$RUNNER_TEMP/bin/gateway",target=/opt/factory/gateway,readonly \
  --mount type=bind,source="$GITHUB_WORKSPACE/factory/policy/google-cloud-emulator.yaml",target=/etc/factory/policy.yaml,readonly \
  --mount type=bind,source="$RUNNER_TEMP/gateway-out",target=/out \
  -e FACTORY_GCP_WIF_PROVIDER -e FACTORY_GCP_SERVICE_ACCOUNT -e FACTORY_STATE_BUCKET \
  -e FACTORY_GCP_EXTERNAL_SERVICE_ACCOUNT -e FACTORY_COMMIT -e FACTORY_RECEIVER_URL \
  -e GITHUB_RUN_ID -e GITHUB_RUN_ATTEMPT \
  -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN \
  "$CHECK_IMAGE" /opt/factory/gateway serve -listen 0.0.0.0:8443 -listen-any \
  -policy /etc/factory/policy.yaml -project "$RECORD_PROJECT" -run "$RUN_PREFIX" -test-member "$TEST_MEMBER" \
  -audit /out/audit.jsonl -summary /out/summary.json \
  -reservation /out/reservation.json -work-id "$WORK_ID" >/dev/null
BASH
)
external_network=$(cat <<'BASH'
docker network create --internal --opt com.docker.network.bridge.gateway_mode_ipv4=isolated p0-ext-net >/dev/null
if [[ "$(docker network inspect --format '{{.Internal}}' p0-ext-net)" != true ]]; then
  printf 'The client network is not internal\n' >&2
  exit 1
fi
BASH
)
external_docker_substitutions=$(cat <<'BASH'
if [[ "$(docker network inspect --format '{{.Internal}}' p0-ext-net)" != true ]]; then
logs="$(docker logs p0-ext-gateway 2>&1 || true)"
if [[ "$(docker inspect --format '{{.State.Running}}' p0-ext-gateway)" != true ]]; then
gateway_exit="$(docker inspect --format '{{.State.ExitCode}}' p0-ext-gateway 2>/dev/null || true)"
BASH
)
external_connect='docker network connect --alias gateway p0-ext-net p0-ext-gateway'
reflect_gate_guard=$(cat <<'BASH'
if [[ -z "$GATE_ATTEMPT" || "$GATE_ATTEMPT" != "$RUN_ATTEMPT" ]]; then
  printf 'the reflect job must run in the same attempt as its gate: re-run all jobs\n' >&2
  exit 1
fi
if [[ ${ACTIONS_ID_TOKEN_REQUEST_URL+x} ]]; then
  printf 'the reflect job must not have OIDC access\n' >&2
  exit 1
fi
BASH
)
# The p0-run check steps that pass the ticket tools to checkpatch and stage the
# check artifact, compared as whole run blocks.
IFS= read -r -d '' run_check_step <<'BASH' || true
ticket=()
if [[ "$TASK" == ticket:* ]]; then
  record="$RUNNER_TEMP/artifacts/p0-collected/record.partial.json"
  if ! work_id="$(jq -ers 'select(length == 1) | .[0].work_id | @json' "$record")" ||
    [[ ! "$work_id" =~ ^\"p0-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\"$ ]]; then
    printf 'Invalid record work_id\n' >&2
    exit 1
  fi
  # Replay and gate run here as trusted tools; emubox runs each emulator in a container.
  ticket=(-manifest "$RUNNER_TEMP/artifacts/p0-product/manifest.json" -replay "$RUNNER_TEMP/bin/replay" \
    -gate "$RUNNER_TEMP/bin/gate" -covercheck "$RUNNER_TEMP/bin/covercheck" -policy policy/google-cloud-emulator.yaml \
    -emubox "$RUNNER_TEMP/bin/emubox" -work-id "${work_id//\"/}")
fi
status=0
"$RUNNER_TEMP/bin/checkpatch" -product-archive "$RUNNER_TEMP/artifacts/p0-product/product.tar.gz" \
  -patch "$RUNNER_TEMP/artifacts/p0-collected/patch.diff" -task "$TASK" -p0check "$RUNNER_TEMP/bin/p0check" \
  -work "$RUNNER_TEMP/work" -runner docker -image "$CHECK_IMAGE" -modcache "$RUNNER_TEMP/modcache" \
  -gen-script scripts/p0-gen-tree.sh -build-script scripts/p0-build-tree.sh \
  -regress-script scripts/p0-regress-tree.sh "${ticket[@]}" \
  > "$RUNNER_TEMP/checkresult.json" || status=$?
printf 'checkpatch exited %s\n' "$status"
printf 'status=%s\n' "$status" >> "$GITHUB_OUTPUT"
exec "$RUNNER_TEMP/bin/session" merge -record "$RUNNER_TEMP/artifacts/p0-collected/record.partial.json" \
  -check "$RUNNER_TEMP/checkresult.json" -runner-start "$START_SECONDS" \
  -runner-check "$(( $(date +%s) - P0_CHECK_TIME ))" -out "$RUNNER_TEMP/record.json"
BASH
IFS= read -r -d '' run_stage_step <<'BASH' || true
result="$RUNNER_TEMP/checkresult.json"
generated="$RUNNER_TEMP/work/gen-patch.diff"
regress="$RUNNER_TEMP/work/regress-out/regress.log"
if [[ -f "$result" && ! -L "$result" && -s "$result" ]]; then
  if [[ -f "$generated" && ! -L "$generated" ]]; then
    cp -- "$generated" "$RUNNER_TEMP/gen-patch.diff"
  fi
  if [[ -f "$regress" && ! -L "$regress" ]]; then
    cp -- "$regress" "$RUNNER_TEMP/regress.log"
  fi
  # Ticket work: only the gate patch and verdict leave the work directory.
  for name in gate-patch.diff gate-verdict.json; do
    if [[ -f "$RUNNER_TEMP/work/$name" && ! -L "$RUNNER_TEMP/work/$name" ]]; then
      cp -- "$RUNNER_TEMP/work/$name" "$RUNNER_TEMP/$name"
    fi
  done
  printf 'ready=true\n' >> "$GITHUB_OUTPUT"
fi
BASH

workflow_path() {
  local value=$1 directory=$2 part result=
  local -a parts
  local temp_expression='^\$\{\{[[:blank:]]*runner\.temp[[:blank:]]*\}\}'
  local workspace_expression='^\$\{\{[[:blank:]]*github\.workspace[[:blank:]]*\}\}'
  if [[ $value =~ $temp_expression ]]; then
    value=/@runner-temp${value#"${BASH_REMATCH[0]}"}
  elif [[ $value =~ $workspace_expression ]]; then
    value=/@workspace${value#"${BASH_REMATCH[0]}"}
  else
    case $value in
      '$RUNNER_TEMP'|'$RUNNER_TEMP/'*) value=/@runner-temp${value#'$RUNNER_TEMP'} ;;
      '${RUNNER_TEMP}'|'${RUNNER_TEMP}/'*) value=/@runner-temp${value#'${RUNNER_TEMP}'} ;;
      '$GITHUB_WORKSPACE'|'$GITHUB_WORKSPACE/'*) value=/@workspace${value#'$GITHUB_WORKSPACE'} ;;
      '${GITHUB_WORKSPACE}'|'${GITHUB_WORKSPACE}/'*) value=/@workspace${value#'${GITHUB_WORKSPACE}'} ;;
      /*) ;;
      *) value=$directory/$value ;;
    esac
  fi
  IFS=/ read -r -a parts <<< "$value"
  for part in "${parts[@]}"; do
    case $part in
      ''|.) ;;
      ..) result=${result%/*} ;;
      *) result+=/$part ;;
    esac
  done
  printf '%s\n' "${result:-/}"
}

validate_artifact_paths() {
  local name=$1 downloads=$2 outputs=$3 download output
  while IFS= read -r download; do
    [[ -n $download ]] || continue
    [[ $download != /@runner-temp ]] || fail "download artifacts into a dedicated subdirectory of runner.temp in job $name"
    while IFS= read -r output; do
      # The -o argument may name a file or a directory.
      if [[ $output == "$download" || $output == "${download%/}/"* ]]; then
        fail "use separate directories for artifact downloads and go build -o outputs in job $name"
      fi
    done <<< "$outputs"
  done <<< "$downloads"
}

validate_session_invocations() {
  local script=$1 line_number=$2 line
  while IFS= read -r line; do
    if [[ ! $line =~ ^[[:blank:]]*(exec[[:blank:]]|#) && $line =~ $session_command ]]; then
      printf '%s:%s: start the session invocation with exec\n' "$file" "$line_number" >&2
      exit 1
    fi
    ((++line_number))
  done <<< "$script"
}

# Check the literal Docker commands and reject the common forms of indirection.
validate_external_docker() {
  local script=${1//$'\\\n'/} match line commands subcommand action creates=0
  local remaining= replacement
  local indirect="(^|[^[:alnum:]_])(eval|xargs)([^[:alnum:]_]|$)|\"docker\"|'docker'|\\\\docker|=[\"']?docker"
  local docker_assignment="(^|[^[:alnum:]_])[[:alpha:]_][[:alnum:]_]*=([^[:space:]\"';|&<>]*docker|\"[^\"]*docker|'[^']*docker)"
  local substitution='\$\([^()]*\)|`[^`]*`|\([^()]*\)'
  local docker_word='(^|[^[:alnum:]_])docker([^[:alnum:]_]|$)'
  [[ $1 != *$'\t'* ]] || fail "remove tabs from run steps of job $name"
  [[ ! $script =~ $indirect ]] || fail "remove Docker indirection from job $name"

  # Compare without line continuations: bash 3.2 drops them inside $(cat <<'BASH').
  local pinned_client=${external_client_run//$'\\\n'/}
  local pinned_recorder=${external_recorder_run//$'\\\n'/}
  local pinned_create=${external_gateway_create//$'\\\n'/}
  while IFS= read -r line; do
    line=${line#"${line%%[![:blank:]]*}"}
    if [[ $'\n'$external_docker_substitutions$'\n' != *$'\n'"$line"$'\n'* ]]; then
      [[ ! $line =~ $docker_assignment ]] || fail "remove Docker assignments from job $name"
      remaining+="$line"$'\n'
    fi
    commands=$line
    while [[ $commands =~ $docker_command ]]; do
      match=${BASH_REMATCH[0]}
      subcommand=${BASH_REMATCH[2]}
      action=${BASH_REMATCH[4]}
      case "$subcommand:$action" in
        run:*)
          case "${script%$'\n'}" in
            "$pinned_client") ((++external_clients)) ;;
            "$pinned_recorder") ((++external_recorders)) ;;
            *) fail "run the client container only with the pinned acceptance or recorder command in job $name" ;;
          esac
          ;;
        create:*)
          ((++creates))
          [[ $line == "$pinned_create" ]] ||
            fail "create the gateway container only with the pinned docker create command in job $name"
          ;;
        network:connect)
          ((++external_connects))
          [[ $line == "$external_connect" ]] ||
            fail "connect only the gateway to the internal network in job $name"
          ;;
        network:create|network:inspect)
          [[ $'\n'$script$'\n' == *$'\n'"$external_network"$'\n'* ]] ||
            fail "create and inspect the internal network with the pinned commands in job $name"
          if [[ $action == create ]]; then
            [[ $line == "${external_network%%$'\n'*}" ]] ||
              fail "use the pinned network creation line in job $name"
            ((++external_network_creates))
          else
            [[ $line == "${external_docker_substitutions%%$'\n'*}" ]] ||
              fail "use the pinned network inspection line in job $name"
            ((++external_network_inspects))
          fi
          ;;
        kill:*)
          [[ $line == 'docker kill p0-ext-gateway >/dev/null 2>&1 || true' ]] ||
            fail "kill only the gateway with the pinned docker kill command in job $name"
          ;;
        network:rm|pull:*|start:*|logs:*|stop:*|rm:*|inspect:*) ;;
        *) fail "use only the pinned docker commands in job $name" ;;
      esac
      commands=${commands#*"$match"}
    done
  done <<< "$script"

  # Peel off innermost groups first, retaining any Docker word for the outer group.
  while [[ $remaining =~ $substitution ]]; do
    match=${BASH_REMATCH[0]}
    replacement=' '
    if [[ $match =~ $docker_word ]]; then
      case $match in
        '$('*|'`'*) fail "use Docker in command substitutions only on the pinned lines in job $name" ;;
      esac
      replacement=' docker '
    fi
    remaining=${remaining/"$match"/"$replacement"}
  done
  if [[ $1 == *ACTIONS_ID_TOKEN_REQUEST* ]] && ((creates != 1)); then
    fail "pass ACTIONS_ID_TOKEN_REQUEST_* only to the gateway container in job $name"
  fi
  ((external_creates += creates)) || true
}

# Allow references to the artifact copy of the gateway audit only in the pinned block and the acceptance reconcile input.
validate_external_audit() {
  local line normalized=$'\n' block=$'\n'"$external_audit_copy"$'\n' read_line=$'\n'"$external_audit_read"$'\n'
  while IFS= read -r line; do
    normalized+="${line#"${line%%[![:blank:]]*}"}"$'\n'
  done <<< "$1"
  if [[ $normalized == *"$block"* ]]; then
    normalized=${normalized/"$block"/$'\n'}
    ((++external_audit_copies))
  fi
  normalized=${normalized//"$read_line"/$'\n'}
  [[ $normalized != *external/audit.jsonl* ]] ||
    fail "stage the gateway audit only with the pinned block that skips holdout runs in job $name"
}

# Compare the pinned steps in full. The client and recorder steps are compared in
# full by validate_external_docker. Other steps may not name the artifact directory,
# may name the private directories only on the listed lines, and may read MODE and
# SCENARIO_SET only.
validate_external_staging() {
  local step=$1 script=${2//$'\\\n'/} pinned= line
  local artifact_word='(^|[^[:alnum:]_-])external([^[:alnum:]_-]|$)'
  local private_word='recorder-private|gateway-out'
  local pinned_client=${external_client_run//$'\\\n'/}
  local pinned_recorder=${external_recorder_run//$'\\\n'/}
  local pinned_create=${external_gateway_create//$'\\\n'/}
  local selection_word='(^|[^[:alnum:]_${])(MODE|SCENARIO_SET)([^[:alnum:]_]|$)|\{(MODE|SCENARIO_SET)([^}]|$)'
  case $step in
    "Reserve the job's external calls") pinned=$external_reserve_step ;;
    'Settle the reservation') pinned=$external_settle_step ;;
    'Check the gateway exit status') pinned=$external_exit_step ;;
    'Stop and remove the containers') pinned=$external_stop_step ;;
    'Reconcile with Cloud Audit Logs') pinned=$external_reconcile_step ;;
    'Store the gateway evidence') pinned=$external_evidence_step ;;
    'Download holdout scenarios') pinned=$external_holdout_step ;;
    'Check record scenarios') pinned=$external_check_scenarios_step ;;
    'Publish corpus recordings') pinned=$external_publish_step ;;
    'Summarize the external calls') pinned=$external_summary_step ;;
  esac
  if [[ -n $pinned ]]; then
    pinned=${pinned//$'\\\n'/}
    [[ $script == "$pinned" ]] || fail "use the pinned run text for the step '$step' in job $name"
    ((++external_pinned))
    return
  fi
  case "${script%$'\n'}" in
    "$pinned_client"|"$pinned_recorder") return ;;
  esac
  while IFS= read -r line; do
    line=${line#"${line%%[![:blank:]]*}"}
    [[ ! $line =~ $artifact_word ]] || fail "write artifact files only in the pinned steps of job $name"
    if [[ $line =~ $private_word && $'\n'$external_private_lines$'\n' != *$'\n'"$step|$line"$'\n'* &&
          "$step|$line" != "Start the gateway|$pinned_create" ]]; then
      fail "name the private directories only in the pinned steps of job $name"
    fi
    [[ ! $line =~ $selection_word ]] || fail "assign MODE and SCENARIO_SET only through step env in job $name"
  done <<< "$script"
}

IFS= read -r -d '' baseline_product_cache <<'BASH' || true
export GOMODCACHE="$RUNNER_TEMP/product-modcache"
go mod download
BASH

IFS= read -r -d '' baseline_factory_cache <<'BASH' || true
export GOMODCACHE="$RUNNER_TEMP/factory-modcache"
go mod download
BASH

IFS= read -r -d '' baseline_build_product <<'BASH' || true
tools="$RUNNER_TEMP/baseline-tools"
[[ "$(git -C product rev-parse HEAD)" == "$PRODUCT_COMMIT" ]]
mkdir -p "$tools/product" "$RUNNER_TEMP/baseline-gocache"
docker pull "$CHECK_IMAGE"
docker run --rm --network none --log-driver=none --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,exec,size=512m \
  -e HOME=/tmp -e GOCACHE=/gocache -e GOMODCACHE=/modcache -e GOFLAGS=-mod=readonly \
  -e GOPROXY=off -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  -v "$GITHUB_WORKSPACE/product:/tree:ro" -v "$RUNNER_TEMP/product-modcache:/modcache:ro" \
  -v "$RUNNER_TEMP/baseline-gocache:/gocache" -v "$tools/product:/out" \
  -v "$GITHUB_WORKSPACE/factory/scripts/p0-build-tree.sh:/p0-build-tree.sh:ro" \
  "$CHECK_IMAGE" bash /p0-build-tree.sh /tree /out
rm -- "$tools/product/build.log"
printf '%s\n' "$PRODUCT_COMMIT" > "$tools/product-commit.txt"
BASH

IFS= read -r -d '' baseline_build_factory <<'BASH' || true
tools="$RUNNER_TEMP/baseline-tools"
docker run --rm --network none --log-driver=none --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,exec,size=512m \
  -e HOME=/tmp -e GOCACHE=/gocache -e GOMODCACHE=/modcache -e GOFLAGS=-mod=readonly \
  -e GOPROXY=off -e GOSUMDB=off -e GOENV=off -e GOWORK=off -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  -v "$GITHUB_WORKSPACE/factory:/tree:ro" -v "$RUNNER_TEMP/factory-modcache:/modcache:ro" \
  -v "$RUNNER_TEMP/baseline-gocache:/gocache" -v "$tools:/out" -w /tree \
  "$CHECK_IMAGE" bash -euc '
    for tool in replay gate emubox corpus; do
      go build -buildvcs=false -o "/out/$tool" "./cmd/$tool"
    done
    cp -- policy/google-cloud-emulator.yaml /out/policy.yaml
  '
BASH

IFS= read -r -d '' holdout_replay_step <<'BASH' || true
umask 077
private="$RUNNER_TEMP/holdout-private"
tools="$RUNNER_TEMP/holdout-tools"
mkdir "$private/sock"
# emubox mounts only the binary and socket directories and disables networking and logging.
if ! "$tools/replay" -mode holdout -scenarios "$private/scenarios" -recordings "$private/recordings" \
  -policy "$tools/policy.yaml" -emulator "$tools/emubox" -emulator-socket-dir "$private/sock" \
  -emulator-arg -image -emulator-arg "$CHECK_IMAGE" \
  -emulator-arg -binary-dir -emulator-arg "$tools/product" \
  -emulator-arg -label -emulator-arg "holdout-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" \
  -emulator-arg -socket-root -emulator-arg "$private/sock" -emulator-arg -- \
  -emulator-arg -project-number -emulator-arg example-project=123456789012 \
  -out "$private/summary.json" >/dev/null 2>&1; then
  printf 'holdout replay failed\n' >&2
  exit 1
fi
BASH

IFS= read -r -d '' rerecord_fetch_training_step <<'BASH' || true
corpus="$RUNNER_TEMP/rerecord-tools/corpus"
chmod +x "$corpus"
"$corpus" fetch-recordings -corpus-name "$CORPUS_NAME" -scenario-set training -pass 1 -run "$PASS1" -dir "$RUNNER_TEMP/training-pass1"
"$corpus" fetch-recordings -corpus-name "$CORPUS_NAME" -scenario-set training -pass 2 -run "$PASS2" -dir "$RUNNER_TEMP/training-pass2"
BASH

IFS= read -r -d '' rerecord_compare_training_step <<'BASH' || true
tools="$RUNNER_TEMP/rerecord-tools"
output="$RUNNER_TEMP/rerecord-training"
[[ ! -L corpus && ! -L corpus/scenarios && ! -L corpus/recordings ]]
mkdir -p corpus/recordings "$output"
"$tools/corpus" rerecord -mode training -old corpus/recordings -scenarios corpus/scenarios -policy "$tools/policy.yaml" \
  -a "$RUNNER_TEMP/training-pass1" -b "$RUNNER_TEMP/training-pass2" \
  -out-recordings "$output/recordings" -report "$output/report.json"
BASH

IFS= read -r -d '' rerecord_prepare_holdout_step <<'BASH' || true
umask 077
private="$RUNNER_TEMP/holdout-private"
tools="$RUNNER_TEMP/rerecord-tools"
mkdir "$private"
chmod +x "$tools/corpus"
if ! {
  "$tools/corpus" fetch-holdout -corpus-name "$CORPUS_NAME" -dir "$private/scenarios" &&
  "$tools/corpus" fetch-holdout-baseline -corpus-name "$CORPUS_NAME" -baseline "$PREVIOUS_BASELINE" -dir "$private/old" &&
  "$tools/corpus" fetch-recordings -corpus-name "$CORPUS_NAME" -scenario-set holdout -pass 1 -run "$PASS1" -dir "$private/pass1" &&
  "$tools/corpus" fetch-recordings -corpus-name "$CORPUS_NAME" -scenario-set holdout -pass 2 -run "$PASS2" -dir "$private/pass2"
} >/dev/null 2>&1; then
  printf 'holdout download failed\n' >&2
  exit 1
fi
if ! "$tools/corpus" rerecord -mode holdout -old "$private/old" -scenarios "$private/scenarios" -policy "$tools/policy.yaml" \
  -a "$private/pass1" -b "$private/pass2" -out-recordings "$private/new" \
  -report "$RUNNER_TEMP/rerecord-holdout.json" >/dev/null 2>&1; then
  printf 'holdout re-recording failed\n' >&2
  exit 1
fi
if ! "$tools/corpus" publish-baseline -corpus-name "$CORPUS_NAME" -baseline "$BASELINE" \
  -dir "$private/new" >/dev/null 2>&1; then
  printf 'holdout publication failed\n' >&2
  exit 1
fi
BASH

IFS= read -r -d '' rerecord_cleanup_holdout_step <<'BASH' || true
rm -rf -- "$RUNNER_TEMP/holdout-private"
BASH

IFS= read -r -d '' rerecord_pull_image_step <<'BASH' || true
docker pull "$CHECK_IMAGE"
BASH

IFS= read -r -d '' rerecord_regenerate_tickets_step <<'BASH' || true
tools="$RUNNER_TEMP/rerecord-tools"
training="$RUNNER_TEMP/rerecord-training"
patch="$RUNNER_TEMP/rerecord-patch"
sock="$RUNNER_TEMP/rerecord-sock"
label="rerecord-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
[[ "$(cat -- "$tools/product-commit.txt")" == "$PRODUCT_COMMIT" && "$(git rev-parse HEAD)" == "$PRODUCT_COMMIT" ]]
[[ ! -L corpus && ! -L corpus/scenarios && ! -L corpus/recordings ]]
chmod +x "$tools/replay" "$tools/emubox" "$tools/product/emulator" "$tools/corpus"
mkdir "$patch" "$sock"
mkdir -p corpus/recordings "$training/recordings"
# emubox runs the emulator with --network none and --log-driver=none, mounting only the binary and socket dirs.
replay=("$tools/replay" -mode training -scenarios corpus/scenarios -recordings corpus/recordings
  -policy "$tools/policy.yaml" -emulator "$tools/emubox" -emulator-socket-dir "$sock"
  -emulator-arg -image -emulator-arg "$CHECK_IMAGE"
  -emulator-arg -binary-dir -emulator-arg "$tools/product"
  -emulator-arg -label -emulator-arg "$label"
  -emulator-arg -socket-root -emulator-arg "$sock" -emulator-arg --
  -emulator-arg -project-number -emulator-arg example-project=123456789012)
before="$RUNNER_TEMP/rerecord-before.json"
status=0
"${replay[@]}" -out "$before" || status=$?
[[ "$status" == 0 || "$status" == 2 ]] || exit "$status"
python3 -I - "$before" > "$patch/before.json" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as source:
        summary = json.load(source, parse_constant=int)
    counts = ("steps", "matching_steps")
    if not isinstance(summary, dict) or any(type(summary.get(key)) is not int for key in counts):
        raise ValueError
    print(json.dumps({key: summary.get(key) for key in ("mode", *counts)}))
except (OSError, ValueError, RecursionError):
    sys.exit("invalid before replay summary")
PY
rm -rf -- corpus/recordings
mv -- "$training/recordings" corpus/recordings
"${replay[@]}" -regenerate-tickets -issues issues -corpus-commit "$PRODUCT_COMMIT" -out "$patch/after.json"
"$tools/corpus" pack-rerecord -product . -file "$patch/patch.tar"
BASH

IFS= read -r -d '' rerecord_write_metric_step <<'BASH' || true
tools="$RUNNER_TEMP/rerecord-tools"
patch="$RUNNER_TEMP/rerecord-patch"
metric="$RUNNER_TEMP/rerecord-metric.json"
chmod +x "$tools/corpus"
[[ "$(cat -- "$tools/product-commit.txt")" == "$PRODUCT_COMMIT" ]]
"$tools/corpus" rerecord-metric -training-report "$RUNNER_TEMP/rerecord-training/report.json" \
  -holdout-report "$RUNNER_TEMP/rerecord-holdout/rerecord-holdout.json" -before "$patch/before.json" -after "$patch/after.json" \
  -product-commit "$PRODUCT_COMMIT" -baseline "$BASELINE" -time "$(date -u +%FT%TZ)" -out "$metric"
"$tools/corpus" check-rerecord-metric -file "$metric"
BASH

IFS= read -r -d '' rerecord_commit_baseline_step <<'BASH' || true
set -euo pipefail
if [[ "$(git rev-parse HEAD)" != "$PRODUCT_COMMIT" ]]; then
  printf 'product moved during re-recording\n' >&2
  exit 1
fi
[[ -z "$(git status --porcelain --untracked-files=all)" ]]
[[ "$BASELINE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || exit 1
metric=metrics/rerecord.jsonl
report="metrics/rerecord/$BASELINE.json"
training_report="$RUNNER_TEMP/rerecord-training/report.json"
pointer=corpus/HOLDOUT_BASELINE
[[ ! -L metrics && ! -L "$metric" && ( ! -e "$metric" || -f "$metric" ) ]] || exit 1
[[ ! -L metrics/rerecord && ! -L "$report" && ( ! -e "$report" || -f "$report" ) ]] || exit 1
[[ ! -L corpus && ! -L "$pointer" && ( ! -e "$pointer" || -f "$pointer" ) ]]
[[ -f "$training_report" && ! -L "$training_report" ]] || exit 1
python3 -I - "$training_report" <<'PY'
import json
import sys

try:
    limit = 1 << 20
    with open(sys.argv[1], "rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError
    report = json.loads(data.decode("utf-8"), parse_constant=int)
    if not isinstance(report, dict) or report.get("mode") != "training":
        raise ValueError
except (OSError, ValueError, RecursionError):
    sys.exit("invalid training re-recording report")
PY
"$RUNNER_TEMP/rerecord-tools/corpus" apply-rerecord -product . -file "$RUNNER_TEMP/rerecord-patch/patch.tar"
mkdir -p metrics/rerecord corpus
install -m 0644 -- "$training_report" "$report"
if [[ -s "$metric" && "$(tail -c 1 -- "$metric" | wc -l)" -eq 0 ]]; then
  printf '\n' >> "$metric"
fi
cat -- "$RUNNER_TEMP/rerecord-metric.json" >> "$metric"
printf '%s\n' "$BASELINE" > "$pointer"

allowed_path() {
  local file="$1"
  [[ "$file" == "$metric" || "$file" == "$report" || "$file" == "$pointer" ||
     "$file" =~ ^corpus/recordings/[a-z0-9-]{1,64}/[a-z0-9-]{3,60}\.jsonl$ ||
     ( "$file" =~ ^issues/(open|closed)/[A-Za-z0-9][A-Za-z0-9._-]{0,249}\.md$ && "$file" != *..* ) ]] ||
    { printf 'unexpected path modified during re-recording\n' >&2; return 1; }
}
changed="$RUNNER_TEMP/rerecord-paths"
git status --porcelain=v1 -z --untracked-files=all --no-renames --ignore-submodules=none > "$changed"
while IFS= read -r -d '' entry; do
  allowed_path "${entry:3}"
done < "$changed"
shopt -s nullglob
files=(corpus/recordings/*/*.jsonl issues/open/*.md issues/closed/*.md "$metric" "$report" "$pointer")
printf '%s\0' "${files[@]}" | git --literal-pathspecs add -f --pathspec-from-file=- --pathspec-file-nul
git add -u
git diff --cached --name-only -z --no-renames --ignore-submodules=none > "$changed"
while IFS= read -r -d '' file; do
  allowed_path "$file"
done < "$changed"
git diff --quiet --ignore-submodules=none
[[ -z "$(git ls-files --others --exclude-standard)" ]]
git ls-files -s -z -- corpus/recordings issues/open issues/closed "$metric" "$report" "$pointer" > "$changed"
while IFS= read -r -d '' entry; do
  file="${entry#*$'\t'}"
  case "$file" in
    corpus/recordings/*/*.jsonl|issues/open/*.md|issues/closed/*.md|"$metric"|"$report"|"$pointer") ;;
    *) continue ;;
  esac
  # Check stored bytes even if product attributes request text conversion.
  read -r mode hash stage <<< "${entry%%$'\t'*}"
  [[ "$mode" == 100644 && "$stage" == 0 && "$hash" == "$(git hash-object --no-filters -- "$file")" ]]
done < "$changed"
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit -m "corpus: re-record baseline $BASELINE"
BASH

IFS= read -r -d '' rerecord_push_baseline_step <<'BASH' || true
set -euo pipefail
credential="$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 | tr -d '\n')"
printf '::add-mask::%s\n' "$credential"
export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $credential"
printf '::add-mask::%s\n' "$GIT_CONFIG_VALUE_0"
unset GITHUB_TOKEN
[[ "$(git rev-parse HEAD^)" == "$PRODUCT_COMMIT" ]]
target="refs/heads/$DEFAULT_BRANCH"
git check-ref-format "$target"
if ! git push --force-with-lease="$target:$PRODUCT_COMMIT" origin "HEAD:$target" >/dev/null 2>&1; then
  printf 'could not push re-recording commit\n' >&2
  exit 1
fi
BASH

IFS= read -r -d '' holdout_baseline <<'BASH' || true
pointer=corpus/HOLDOUT_BASELINE
if [[ -e "$pointer" || -L "$pointer" ]]; then
  if [[ -L corpus || -L "$pointer" || ! -f "$pointer" || "$(wc -c < "$pointer")" -gt 11 ]]; then
    printf 'baseline pointer must contain one YYYY-MM-DD date\n' >&2
    exit 1
  fi
  BASELINE="$(cat -- "$pointer")"
  if ! cmp -s -- "$pointer" <(printf '%s\n' "$BASELINE") &&
     ! cmp -s -- "$pointer" <(printf '%s' "$BASELINE"); then
    printf 'baseline pointer must contain one YYYY-MM-DD date\n' >&2
    exit 1
  fi
fi
if [[ ! "$BASELINE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ||
      "$(date -u -d "$BASELINE" +%F 2>/dev/null)" != "$BASELINE" ]]; then
  printf 'baseline must be a valid YYYY-MM-DD date\n' >&2
  exit 1
fi
printf 'baseline=%s\n' "$BASELINE" >> "$GITHUB_OUTPUT"
BASH

validate_workflow() {
  local record name= oidc empty contents_read actions recovery_permissions reconcile_caller_permissions uses locked persist repository factory pinned_go
  local contents_write contents_write_only oidc_contents_read caller_read caller_write issues_write issues_only
  local factory_ref ref_guard checked_ref step_number script run_line directory artifact_path step_name ref_step privileged_forbidden
  local downloads= outputs= commands output match
  local verify_job=0 verify_checkout=0 verify_runs=0
  local external_clients=0 external_recorders=0 external_creates=0 external_connects=0
  local external_network_creates=0 external_network_inspects=0 external_audit_copies=0 external_pinned=0
  local run_check_pinned=0 run_pinned holdout_replays=0 pinned_step pinned_rerecord=0 pinned_baseline=0 pinned_build=0
  while IFS= read -r -d '' record; do
    case $record in
      workflow)
        IFS= read -r -d '' empty
        [[ $empty == 1 ]] || fail 'set top-level permissions to {}'
        ;;
      job)
        validate_artifact_paths "$name" "$downloads" "$outputs"
        downloads=
        outputs=
        IFS= read -r -d '' name
        IFS= read -r -d '' oidc
        IFS= read -r -d '' empty
        IFS= read -r -d '' contents_read
        IFS= read -r -d '' actions
        IFS= read -r -d '' recovery_permissions
        IFS= read -r -d '' reconcile_caller_permissions
        IFS= read -r -d '' contents_write
        IFS= read -r -d '' contents_write_only
        IFS= read -r -d '' oidc_contents_read
        IFS= read -r -d '' caller_write
        IFS= read -r -d '' caller_read
        IFS= read -r -d '' issues_write
        IFS= read -r -d '' issues_only
        IFS= read -r -d '' uses
        [[ ${uses%%@*} != *[[:upper:]]* ]] || fail "use a lowercase reusable workflow name in job $name"
        if [[ $file == "$verify_lockfile" ]]; then
          [[ $verify_job == 0 ]] || fail 'define exactly one job'
          verify_job=1
          [[ $contents_read == 1 ]] || fail "set permissions for job $name to contents: read"
        fi
        case "$file:$name" in
          poc/caller/factory-p0.yml:reflect)
            [[ $caller_write == 1 ]] || fail "grant only contents: write, id-token: write, and issues: write to job $name" ;;
          poc/caller/factory-p0.yml:run|poc/caller/factory-p0-check.yml:check|"$external_caller":external)
            [[ $caller_read == 1 ]] || fail "grant only contents: read, id-token: write, and issues: write to job $name" ;;
          "$reconcile_caller":reconcile)
            [[ $reconcile_caller_permissions == 1 ]] || fail "grant only id-token: write, contents: read, actions: read, and issues: write to job $name" ;;
          "$reconcile_workflow":notify|.github/workflows/p0-run.yml:notify|.github/workflows/p0-check-only.yml:notify|          "$reflect_workflow":notify|"$external_workflow":notify)
            [[ $issues_only == 1 ]] || fail "grant only issues: write to job $name" ;;
          "$external_workflow":outcome)
            [[ $empty == 1 && -z $uses ]] || fail 'run the outcome job with permissions: {} and no reusable workflow' ;;
          *)
            [[ $issues_write == 0 ]] || fail "grant issues: write only to notify and the callers that invoke it" ;;
        esac
        if [[ $oidc == 1 ]]; then
          case "$file:$name" in
            .github/workflows/p0-run.yml:start|.github/workflows/p0-run.yml:collect|            .github/workflows/p0-auth-check.yml:auth-check|.github/workflows/p0-recover.yml:recover|            "$external_workflow":external|"$external_workflow":record|            .github/workflows/p0-run.yml:gate|.github/workflows/p0-run.yml:record|            .github/workflows/p0-check-only.yml:gate|.github/workflows/p0-check-only.yml:record|            "$reflect_workflow":gate|"$reflect_workflow":record|            poc/caller/factory-p0.yml:run|poc/caller/factory-p0.yml:reflect|            poc/caller/factory-p0-check.yml:check|poc/caller/factory-p0-auth.yml:auth|            poc/caller/factory-p0-recover.yml:recover|"$external_caller":external|"$reconcile_workflow":reconcile|"$reconcile_caller":reconcile|"$holdout_workflow":measure|"$holdout_caller":holdout|"$rerecord_caller":rerecord|"$rerecord_workflow":training|"$rerecord_workflow":holdout) ;;
            *) fail "remove id-token: write from job $name" ;;
          esac
        fi
        case "$file:$name" in
          .github/workflows/*:gate|.github/workflows/*:record|"$external_workflow":external)
            [[ $oidc_contents_read == 1 ]] || fail "set permissions for job $name to id-token: write and contents: read only" ;;
          "$reflect_workflow":reflect)
            [[ $contents_write_only == 1 ]] || fail "set permissions for job $name to contents: write only" ;;
          poc/caller/factory-p0.yml:reflect|"$holdout_workflow":land|"$holdout_caller":holdout|"$rerecord_caller":rerecord|"$rerecord_workflow":land) ;;
          *)
            [[ $contents_write == 0 ]] || fail "grant contents: write only to reflect, holdout and re-recording landing, and their callers" ;;
        esac
        step_number=0
        checked_ref=0
        if [[ $file == .github/workflows/p0-recover.yml || $file == poc/caller/factory-p0-recover.yml ]]; then
          [[ $recovery_permissions == 1 ]] || fail "set recovery job permissions to id-token: write, contents: read, and actions: read"
        elif [[ $file:$name == "$reconcile_workflow":reconcile ]]; then
          [[ $recovery_permissions == 1 ]] || fail "set permissions for job $name to id-token: write, contents: read, and actions: read only"
        elif [[ $actions == 1 && $file:$name != "$reconcile_caller":reconcile ]]; then
          fail "grant actions access only to recovery, reconciliation, and their callers"
        fi
        if [[ $file == .github/workflows/p0-check-only.yml && $name == check ]]; then
          [[ $contents_read == 1 ]] || fail "set check-only job permissions to contents: read"
        elif [[ $name == check && $file != poc/caller/factory-p0-check.yml && $empty != 1 ]]; then
          fail 'set the check job permissions to {}'
        fi
        if [[ -n $uses && ! $uses =~ $pinned ]]; then
          # The caller templates are pinned when installed in the product repository.
          if [[ $file:$name == "$reconcile_caller":reconcile && $uses == toshi0607/agent-factory/.github/workflows/p0-reconcile.yml@FACTORY_SHA ]]; then
            :
          elif [[ $file:$name == "$holdout_caller":holdout && $uses == toshi0607/agent-factory/.github/workflows/p0-holdout.yml@FACTORY_SHA ]]; then
            :
          elif [[ $file:$name == "$rerecord_caller":rerecord && $uses == toshi0607/agent-factory/.github/workflows/p0-rerecord.yml@FACTORY_SHA ]]; then
            :
          elif [[ $file != poc/caller/* || ! $uses =~ ^toshi0607/agent-factory/\.github/workflows/p0-(run|auth-check|check-only|recover|reflect|external)\.yml@FACTORY_SHA$ ]]; then
            fail "pin the reusable workflow for job $name to a full commit SHA"
          fi
        fi
        ;;
      step)
        IFS= read -r -d '' uses
        IFS= read -r -d '' locked
        IFS= read -r -d '' persist
        IFS= read -r -d '' repository
        IFS= read -r -d '' factory
        IFS= read -r -d '' pinned_go
        IFS= read -r -d '' factory_ref
        IFS= read -r -d '' ref_guard
        IFS= read -r -d '' script
        IFS= read -r -d '' run_line
        IFS= read -r -d '' directory
        IFS= read -r -d '' artifact_path
        IFS= read -r -d '' step_name
        [[ ${uses%%@*} != *[[:upper:]]* ]] || fail "use a lowercase action name in job $name"
        if [[ $file:$name == "$external_workflow":outcome && -n $uses ]]; then
          fail 'use only shell steps in the outcome job'
        fi
        ((++step_number))
        if [[ $file == .github/workflows/* && $run_line != 0 ]]; then
          validate_session_invocations "$script" "$run_line"
        fi
        if [[ $file == "$reflect_workflow" && $script == *'exec "$RUNNER_TEMP/bin/reflect" push '* ]]; then
          [[ $script == "$reflect_push_guard"$'\n'* ]] || fail 'mask the base64 credential and full header before using either in reflect push'
        fi
        ref_step=1
        if [[ $file == "$reflect_workflow" && $name == reflect ]]; then
          ref_step=2
          if [[ $step_number == 1 && ${script%$'\n'} != "$reflect_gate_guard" ]]; then
            fail 'verify the gate attempt and OIDC isolation in the first reflect step'
          fi
        fi
        if [[ $step_number == "$ref_step" && $ref_guard == 1 ]]; then
          if [[ ${script%$'\n'} == "$factory_ref_guard" ]]; then
            checked_ref=1
          elif [[ $script == "$factory_ref_guard"$'\n'* ]]; then
            case "$file:$name" in
              .github/workflows/p0-run.yml:start|.github/workflows/p0-run.yml:collect|.github/workflows/p0-recover.yml:recover|"$reflect_workflow":reflect|"$external_workflow":external)
                checked_ref=1 ;;
            esac
          fi
        fi
        if [[ -n $locked ]]; then
          [[ $uses =~ $action_version ]] || fail "use a full version tag for action '$uses' in job $name"
          [[ $locked == 1 ]] || fail "lock action '$uses' in job $name in $lockfile with a matching ref and sha1 commit"
        elif [[ -n $uses && ! $uses =~ $pinned ]]; then
          fail "pin each action in job $name to a full commit SHA"
        fi
        if [[ $uses == actions/checkout@* && $persist != 1 ]]; then
          fail "set persist-credentials: false on checkout in job $name"
        fi
        if [[ $file == "$verify_lockfile" ]]; then
          if [[ -n $uses ]]; then
            [[ $verify_checkout == 0 && $uses == actions/checkout@* && $repository == 0 ]] ||
              fail "use a single actions/checkout step without a repository input in job $name"
            verify_checkout=1
          fi
          if [[ $run_line != 0 ]]; then
            case "$verify_runs:$script" in
              '0:gh extension install github/gh-actions-lock --pin v0.4.0'|'1:gh actions-lock --verify') ((++verify_runs)) ;;
              *) fail "run only the pinned gh actions-lock extension install and then gh actions-lock --verify in job $name" ;;
            esac
          fi
        fi
        if [[ ( $oidc == 1 || $issues_only == 1 ) && $uses == actions/checkout@* && $factory != 1 ]]; then
          if [[ ( $file:$name != "$reconcile_workflow":reconcile && $file:$name != "$rerecord_workflow":training ) ||
                $repository != 0 ]]; then
            fail "only check out toshi0607/agent-factory in privileged job $name"
          fi
        fi
        if [[ $file == .github/workflows/* && $uses == actions/checkout@* && $factory == 1 ]]; then
          [[ $factory_ref == 1 ]] || fail "use inputs.factory_ref for the factory checkout in job $name"
          [[ $checked_ref == 1 ]] || fail "make step $ref_step in job $name unconditionally validate factory_ref in bash"
        fi
        if [[ $uses == actions/setup-go@* && $pinned_go != 1 ]]; then
          fail "set go-version to '1.26.11' and check-latest to false in job $name"
        fi
        if [[ $uses == actions/download-artifact@* ]]; then
          artifact_path=${artifact_path#"${artifact_path%%[![:space:]]*}"}
          artifact_path=${artifact_path%"${artifact_path##*[![:space:]]}"}
          [[ -n $artifact_path ]] || fail "set an explicit artifact download path in job $name"
          downloads+=$(workflow_path "$artifact_path" /@workspace)$'\n'
        fi
        commands=${script//$'\\\n'/}
        while [[ $commands =~ $build_output ]]; do
          match=${BASH_REMATCH[0]}
          output=${BASH_REMATCH[4]}
          case $output in
            \"*\"|\'*\') output=${output:1:${#output}-2} ;;
          esac
          outputs+=$(workflow_path "$output" "$(workflow_path "$directory" /@workspace)")$'\n'
          commands=${commands#*"$match"}
        done
        if [[ $script == *'${{'* ]]; then
          fail "pass expressions into run steps of job $name through env"
        fi
        if [[ $file == .github/workflows/p0-run.yml && $name == check ]]; then
          run_pinned=
          case $step_name in
            'Check the patch and merge the record') run_pinned=$run_check_step ;;
            'Stage the check artifact') run_pinned=$run_stage_step ;;
          esac
          if [[ -n $run_pinned ]]; then
            run_pinned=${run_pinned//$'\\\n'/}
            commands=${script//$'\\\n'/}
            [[ $commands == "$run_pinned" ]] || fail "use the pinned run text for the step '$step_name' in job $name"
            ((++run_check_pinned))
          fi
        fi
        if [[ $file == "$external_workflow" ]]; then
          validate_external_docker "$script"
          validate_external_audit "$script"
          if [[ $name == external ]]; then
            validate_external_staging "$step_name" "$script"
          fi
        fi
        pinned_step=
        if [[ ( $file == "$holdout_workflow" || $file == "$rerecord_workflow" ) && $name == build ]]; then
          case "$step_name" in
            'Populate the product module cache') pinned_step=$baseline_product_cache ;;
            'Populate the factory module cache') pinned_step=$baseline_factory_cache ;;
            'Build the product emulator') pinned_step=$baseline_build_product ;;
            'Build the factory tools') pinned_step=$baseline_build_factory ;;
          esac
          if [[ -n $pinned_step ]]; then
            [[ ${script%$'\n'} == "${pinned_step%$'\n'}" ]] ||
              fail "use the pinned run text for the step '$step_name' in job $name"
            ((++pinned_build))
            pinned_step=
          fi
        fi
        case "$file:$name:$step_name" in
          "$rerecord_workflow":training:'Fetch the training passes') pinned_step=$rerecord_fetch_training_step ;;
          "$rerecord_workflow":training:'Compare the training passes') pinned_step=$rerecord_compare_training_step ;;
          "$rerecord_workflow":holdout:'Prepare the holdout baseline') pinned_step=$rerecord_prepare_holdout_step ;;
          "$rerecord_workflow":holdout:'Remove private holdout files') pinned_step=$rerecord_cleanup_holdout_step ;;
          "$rerecord_workflow":tickets:'Pull the check image') pinned_step=$rerecord_pull_image_step ;;
          "$rerecord_workflow":tickets:'Replay training and regenerate tickets') pinned_step=$rerecord_regenerate_tickets_step ;;
          "$rerecord_workflow":land:'Write and validate the re-recording metric') pinned_step=$rerecord_write_metric_step ;;
          "$rerecord_workflow":land:'Commit the re-recorded baseline') pinned_step=$rerecord_commit_baseline_step ;;
          "$rerecord_workflow":land:'Push the re-recording commit') pinned_step=$rerecord_push_baseline_step ;;
          "$holdout_workflow":build:'Resolve baseline date') pinned_step=$holdout_baseline ;;
        esac
        if [[ -n $pinned_step ]]; then
          [[ ${script%$'\n'} == "${pinned_step%$'\n'}" ]] ||
            fail "use the pinned run text for the step '$step_name' in job $name"
          if [[ $file == "$rerecord_workflow" ]]; then
            ((++pinned_rerecord))
          else
            ((++pinned_baseline))
          fi
        fi
        if [[ $file:$name == "$holdout_workflow":measure && $step_name == 'Replay the holdout baseline' ]]; then
          [[ $script == "$holdout_replay_step" ]] ||
            fail 'use the pinned holdout replay command with stdout and stderr redirected'
          ((++holdout_replays))
        fi
        if [[ $oidc == 1 || $issues_only == 1 || $file == "$reflect_workflow" ]]; then
          script=${script//$'\\\n'/}
          privileged_forbidden=$forbidden
          if [[ $file == "$external_workflow" && $name == external ]]; then
            privileged_forbidden=$forbidden_external
          fi
          if [[ $file:$name == "$holdout_workflow":measure && $step_name == 'Pull the check image' &&
                $script == 'docker pull "$CHECK_IMAGE"' ]]; then
            continue
          fi
          if [[ $script =~ $privileged_forbidden || $script =~ (^|[^[:alnum:]_.-])go[[:space:]]+-C ]]; then
            fail "move product build and execution commands out of privileged job $name"
          fi
          if [[ $script =~ $build ]]; then
            directory=${directory#./}
            case $directory in
              factory|factory/*) ;;
              *) fail "run factory builds in the factory directory in privileged job $name" ;;
            esac
            if [[ /$directory/ == */../* || $script =~ $change_dir || $script == *../product* ]]; then
              fail "keep the build inside the factory directory in privileged job $name"
            fi
          fi
        fi
        ;;
      *) fail "unknown workflow record type" ;;
    esac
  done
  validate_artifact_paths "$name" "$downloads" "$outputs"
  if [[ $file == "$external_workflow" && -n $name ]]; then
    [[ $external_clients == 1 && $external_recorders == 1 ]] ||
      fail "define exactly one isolated acceptance command and one isolated recorder command in job $name"
    [[ $external_creates == 1 ]] || fail "create exactly one container with docker create (the gateway) in job $name"
    [[ $external_connects == 1 ]] || fail "connect exactly one container to the internal network in job $name"
    [[ $external_network_creates == 1 && $external_network_inspects == 1 ]] ||
      fail "create and inspect exactly one internal network in job $name"
    [[ $external_audit_copies == 1 ]] ||
      fail "stage the gateway audit exactly once with the pinned block in job $name"
    [[ $external_pinned == 10 ]] ||
      fail "define each pinned artifact, reconciliation, evidence, and publication step once in job external"
  fi
  if [[ $file == .github/workflows/p0-run.yml ]]; then
    [[ $run_check_pinned == 2 ]] || fail "define each pinned checkpatch and staging step once in job check"
  fi
  if [[ $file == "$holdout_workflow" ]]; then
    [[ $holdout_replays == 1 ]] || fail 'define the pinned holdout replay step once in measure'
    [[ $pinned_baseline == 1 ]] || fail 'define the pinned baseline resolution step once in build'
  fi
  if [[ $file == "$rerecord_workflow" ]]; then
    [[ $pinned_rerecord == 9 ]] || fail 'define each pinned re-recording run step once'
  fi
  if [[ $file == "$holdout_workflow" || $file == "$rerecord_workflow" ]]; then
    [[ $pinned_build == 4 ]] || fail 'define each pinned baseline build step once'
  fi
  if [[ $file == "$verify_lockfile" ]]; then
    [[ $verify_job == 1 ]] || fail 'define exactly one job'
    [[ $verify_checkout == 1 ]] || fail "use a single actions/checkout step in job $name"
    [[ $verify_runs == 2 ]] || fail "install the pinned gh actions-lock extension and then run gh actions-lock --verify in job $name"
  fi
}

file=$verify_lockfile
[[ -f $file ]] || fail 'missing required workflow'
file=$reflect_workflow
[[ -f $file ]] || fail 'missing required workflow'
shopt -s nullglob
workflows=(.github/workflows/*.yml .github/workflows/*.yaml)
for file in "${workflows[@]}" poc/caller/*.yml poc/caller/*.yaml; do
  allowed_secret=''
  case $file in
    .github/workflows/p0-run.yml|.github/workflows/p0-recover.yml)
      allowed_secret='          FACTORY_WORKER_URL: ${{ secrets.worker_url }}' ;;
    "$reflect_workflow")
      allowed_secret='          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}' ;;
    poc/caller/factory-p0.yml|poc/caller/factory-p0-recover.yml)
      allowed_secret='      worker_url: ${{ secrets.FACTORY_WORKER_URL }}' ;;
  esac
  if grep -F 'secrets.' "$file" | grep -Fvx "$allowed_secret" >/dev/null; then
    fail 'remove secrets references from the workflow'
  fi
  parse_workflow "$file" | validate_workflow
done

if gh actions-lock --version >/dev/null 2>&1; then
  file=$lockfile
  gh actions-lock --verify-local || fail 'gh actions-lock --verify-local failed'
else
  printf '%s: skipped offline gh actions-lock check (extension unavailable)\n' "$lockfile" >&2
fi
