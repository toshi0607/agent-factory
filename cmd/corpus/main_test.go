package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const fixturePolicy = "testdata/policy.yaml"

func putFile(t *testing.T, dest string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCommand[T any](t *testing.T, code int, args ...string) T {
	t.Helper()
	var result T
	var stdout, stderr bytes.Buffer
	if got := run(args, &stdout, &stderr); got != code {
		t.Fatalf("exit = %d want %d, stdout = %s, stderr = %s", got, code, &stdout, &stderr)
	}
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("output %s: %v", &stdout, err)
		}
	}
	return result
}

func TestCheckAndSplitCommands(t *testing.T) {
	const body = `name: secretmanager/SLUG
rpc_under_test: GetSecret
cost: free
steps:
  - id: get
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-SLUG-a'}
cleanup: []
`
	dir, training, holdout := t.TempDir(), t.TempDir(), t.TempDir()
	source := make(map[string][]byte)
	for _, slug := range []string{"aaa", "bbb", "ccc", "ddd", "eee", "fff", "ggg", "hhh"} {
		name := filepath.Join("secretmanager", slug+".yaml")
		source[name] = []byte(strings.ReplaceAll(body, "SLUG", slug))
		putFile(t, filepath.Join(dir, name), source[name])
	}
	args := []string{"check", "-scenarios", dir, "-policy", fixturePolicy}
	valid := runCommand[scenario.Report](t, 0, args...)
	if valid.Scenarios != 8 || len(valid.Violations) != 0 || valid.PerRPC["GetSecret"] != 8 {
		t.Fatalf("default threshold: %+v", valid)
	}
	tooFew := runCommand[scenario.Report](t, 1, append(args, "-min-per-rpc", "9")...)
	if len(tooFew.Violations) != 1 || tooFew.Violations[0].Rule != "min-per-rpc" {
		t.Fatalf("check: %+v", tooFew)
	}
	unchecked := runCommand[scenario.Report](t, 0, append(args, "-min-per-rpc", "0")...)
	if len(unchecked.Violations) != 0 {
		t.Fatalf("check without threshold: %+v", unchecked)
	}
	result := runCommand[splitReport](t, 0, "split", "-scenarios", dir, "-training-out", training, "-holdout-out", holdout)
	if result != (splitReport{Training: 5, Holdout: 3}) {
		t.Fatalf("split: %+v", result)
	}
	indexed := runCommand[struct{ Files int }](t, 0, "index", "-dir", holdout)
	if indexed.Files != 3 {
		t.Fatalf("index: %+v", indexed)
	}
	if _, err := os.Stat(filepath.Join(holdout, "INDEX.json")); err != nil {
		t.Fatal(err)
	}
	for name, contents := range source {
		original, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(original, contents) {
			t.Fatalf("source changed: %s, %v", name, err)
		}
		a, aErr := os.ReadFile(filepath.Join(training, name))
		b, bErr := os.ReadFile(filepath.Join(holdout, name))
		if (bytes.Equal(a, contents) && aErr == nil) == (bytes.Equal(b, contents) && bErr == nil) {
			t.Fatalf("expected exactly one copy of %s: training %v, holdout %v", name, aErr, bErr)
		}
	}
}

func putRecording(t *testing.T, dir, name string, pass int, hash string, steps ...recording.Step) {
	t.Helper()
	if len(hash) == 1 {
		hash = strings.Repeat(hash, 64)
	}
	var buf bytes.Buffer
	w, err := recording.NewWriter(&buf, recording.Header{
		Scenario: name, ScenarioSHA256: hash, Pass: pass,
		RecordedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Modules: map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if err := w.WriteStep(step); err != nil {
			t.Fatal(err)
		}
	}
	putFile(t, filepath.Join(dir, name+".jsonl"), buf.Bytes())
}

func get(id, response string) recording.Step {
	return recording.Step{
		ID: id, RPC: "google.cloud.secretmanager.v1.SecretManagerService/GetSecret",
		Request: json.RawMessage(`{}`), Response: json.RawMessage(response),
	}
}

func TestDoubleCommand(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	same := get("get", `{"etag":"a"}`)
	changed := get("get", `{"etag":"b"}`)
	putRecording(t, a, "secretmanager/stable", 1, "a", same)
	putRecording(t, b, "secretmanager/stable", 2, "a", changed)
	putRecording(t, a, "secretmanager/hash", 1, "a", same)
	putRecording(t, b, "secretmanager/hash", 2, "b", same)
	putRecording(t, a, "secretmanager/ids", 1, "a", get("a", "{}"))
	putRecording(t, b, "secretmanager/ids", 2, "a", get("b", "{}"))
	putRecording(t, a, "secretmanager/length", 1, "a", same)
	putRecording(t, b, "secretmanager/length", 2, "a", same, get("extra", "{}"))
	putRecording(t, a, "secretmanager/differ", 1, "a", same, get("next", `{"labels":{"a":"1","b":"2","c":"3"}}`), same)
	putRecording(t, b, "secretmanager/differ", 2, "a", changed, get("next", `{"labels":{"d":"4","e":"5","f":"6"}}`), changed)

	args := []string{"double", "-a", a, "-b", b, "-policy", fixturePolicy}
	r := runCommand[doubleReport](t, 0, args...)
	if r.Scenarios != 5 || r.Stable != 1 || r.Steps != 8 || r.MatchingSteps != 3 || r.MatchRate != 0.375 {
		t.Fatalf("report: %+v", r)
	}
	if len(r.Unstable) != 4 {
		t.Fatalf("unstable: %+v", r.Unstable)
	}
	first := r.Unstable[0]
	if first.Scenario != "secretmanager/differ" || first.Step != "next" || len(first.Diffs) != 5 ||
		first.Diffs[0].Path != `labels["a"]` || first.Diffs[4].Path != `labels["e"]` {
		t.Fatalf("first differences: %+v", first)
	}
	for i, want := range []string{"scenario_sha256 mismatch", "step id mismatch", "step missing in pass 1"} {
		if !strings.HasPrefix(r.Unstable[i+1].Reason, want) {
			t.Errorf("unexpected structural mismatch: %+v", r.Unstable[i+1])
		}
	}
	if again := runCommand[doubleReport](t, 0, args...); !reflect.DeepEqual(r, again) {
		t.Fatalf("double changed on a second run: %+v", again)
	}
}

func TestDoubleReportsMissingRecordings(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	step := get("get", "{}")
	putRecording(t, a, "secretmanager/both", 1, "a", step)
	putRecording(t, b, "secretmanager/both", 2, "a", step)
	putRecording(t, a, "secretmanager/only-first", 1, "a", step)
	putRecording(t, b, "secretmanager/only-second", 2, "a") // No steps, but still not a match.
	r := runCommand[doubleReport](t, 0, "double", "-a", a, "-b", b, "-policy", fixturePolicy)
	want := doubleReport{Scenarios: 3, Stable: 1, Steps: 2, MatchingSteps: 1, MatchRate: 0.5, Unstable: []instability{
		{Scenario: "secretmanager/only-first", Diffs: []compare.Diff{}, Reason: "recording missing in pass 2"},
		{Scenario: "secretmanager/only-second", Diffs: []compare.Diff{}, Reason: "recording missing in pass 1"},
	}}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("report = %+v, want %+v", r, want)
	}
}

func TestDoubleToolErrors(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		right      func(*testing.T, string)
	}{
		{"wrong pass", "expected pass 2", func(t *testing.T, dir string) {
			putRecording(t, dir, "secretmanager/example-case", 1, "a")
		}},
		{"unreadable recording", "invalid character", func(t *testing.T, dir string) {
			putFile(t, filepath.Join(dir, "secretmanager/example-case.jsonl"), []byte("broken"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := t.TempDir(), t.TempDir()
			putRecording(t, a, "secretmanager/example-case", 1, "a")
			tc.right(t, b)
			var out, stderr bytes.Buffer
			code := run([]string{"double", "-a", a, "-b", b, "-policy", fixturePolicy}, &out, &stderr)
			if code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("exit = %d, output = %s, error = %s", code, &out, &stderr)
			}
		})
	}
}

func TestRealPolicyLoads(t *testing.T) {
	p, err := policy.Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := extpolicy.Load(p, protoregistry.GlobalFiles); err != nil {
		t.Fatal(err)
	}
}

const queueScenario = `name: cloudtasks/queue-case
rpc_under_test: CreateQueue
cost: free
steps:
  - id: create
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: 'projects/${PROJECT}/locations/example-region'
      queue:
        name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-queue-case-a'
        rate_limits: {max_concurrent_dispatches: 2}
        retry_config: {max_attempts: 2, min_backoff: 1s, max_backoff: 4s}
  - id: update
    rpc: google.cloud.tasks.v2.CloudTasks/UpdateQueue
    request:
      queue: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-queue-case-b'}
      update_mask: retryConfig.maxAttempts
cleanup:
  - id: cleanup-a
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-queue-case-a'}
  - id: cleanup-b
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-queue-case-b'}
`

func TestCheckCloudTasks(t *testing.T) {
	for _, tc := range []struct {
		name, body, rule, step string
	}{
		{"valid", queueScenario, "", ""},
		{"missing create cleanup", strings.Replace(queueScenario, "/queues/${RUN}-queue-case-a'}", "/queues/${RUN}-queue-case-b'}", 1), "cleanup", "create"},
		{"missing upsert cleanup", strings.Split(queueScenario, "  - id: cleanup-b")[0], "cleanup", "update"},
		{"literal run", strings.Replace(queueScenario, "${RUN}-queue-case-a", "runtest-queue-case-a", 1), "resource", "create"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			putFile(t, filepath.Join(dir, "cloudtasks", "queue-case.yaml"), []byte(tc.body))
			code := 0
			if tc.rule != "" {
				code = 1
			}
			got := runCommand[scenario.Report](t, code, "check", "-scenarios", dir,
				"-policy", "../../policy/google-cloud-emulator.yaml", "-min-per-rpc", "0")
			if got.Scenarios != 1 || got.PerRPC["CreateQueue"] != 1 {
				t.Fatalf("check = %+v", got)
			}
			if tc.rule != "" && !slices.ContainsFunc(got.Violations, func(v scenario.Violation) bool {
				return v.Rule == tc.rule && v.Step == tc.step
			}) {
				t.Fatalf("missing %s violation on %s: %+v", tc.rule, tc.step, got)
			}
		})
	}
}

func TestCheckGroupsSharedMethodNamesByService(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ service, rpc, name string }{
		{"secretmanager", "google.cloud.secretmanager.v1.SecretManagerService/GetIamPolicy", "projects/${PROJECT}/secrets/${RUN}-iam-case-a"},
		{"cloudtasks", "google.cloud.tasks.v2.CloudTasks/GetIamPolicy", "projects/${PROJECT}/locations/example-region/queues/${RUN}-iam-case-a"},
	} {
		body := `name: ` + tc.service + `/iam-case
rpc_under_test: GetIamPolicy
cost: free
steps:
  - id: get
    rpc: ` + tc.rpc + `
    request: {resource: '` + tc.name + `'}
cleanup: []
`
		putFile(t, filepath.Join(dir, tc.service, "iam-case.yaml"), []byte(body))
	}
	got := runCommand[scenario.Report](t, 0, "check", "-scenarios", dir,
		"-policy", "../../policy/google-cloud-emulator.yaml", "-min-per-rpc", "0")
	if len(got.PerRPC) != 2 || got.PerRPC["google.cloud.tasks.v2.CloudTasks/GetIamPolicy"] != 1 ||
		got.PerRPC["google.cloud.secretmanager.v1.SecretManagerService/GetIamPolicy"] != 1 {
		t.Fatalf("check = %+v", got)
	}
}
