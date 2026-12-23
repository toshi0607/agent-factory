package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/mutate"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const (
	mutateBases  = "testdata/mutate/scenarios"
	mutatePolicy = "testdata/mutate/policy.yaml"
)

func runMutate(t *testing.T, code int, out, keys string, extra ...string) (mutate.Report, string) {
	t.Helper()
	args := append([]string{"mutate", "-scenarios", mutateBases, "-policy", mutatePolicy, "-out", out,
		"-max", "1000", "-job-write", "1000", "-job-read", "1000", "-keys-out", keys}, extra...)
	var stdout, stderr bytes.Buffer
	if got := run(args, &stdout, &stderr); got != code {
		t.Fatalf("exit = %d want %d, stderr = %s", got, code, &stderr)
	}
	var report mutate.Report
	if code == 0 {
		golden := runCommandOutput(t, stdout.Bytes(), &report)
		return report, golden
	}
	return report, stderr.String()
}

func runCommandOutput(t *testing.T, data []byte, report *mutate.Report) string {
	t.Helper()
	if err := json.Unmarshal(data, report); err != nil {
		t.Fatalf("report %s: %v", data, err)
	}
	return strings.TrimSpace(string(data))
}

func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(dir, path)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestMutateGoldenAndDeterminism(t *testing.T) {
	dir := t.TempDir()
	outA, outB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	keysA, keysB := filepath.Join(dir, "a.keys"), filepath.Join(dir, "b.keys")
	report, stdoutA := runMutate(t, 0, outA, keysA)
	_, stdoutB := runMutate(t, 0, outB, keysB)
	golden, err := os.ReadFile("testdata/mutate/report.json")
	if err != nil {
		t.Fatal(err)
	}
	if stdoutA != strings.TrimSpace(string(golden)) || stdoutA != stdoutB {
		t.Fatalf("report = %s\nwant %s", stdoutA, golden)
	}
	treeA, treeB := readTree(t, outA), readTree(t, outB)
	keyA, _ := os.ReadFile(keysA)
	keyB, _ := os.ReadFile(keysB)
	if len(treeA) != report.Chosen || !mapsEqual(treeA, treeB) || !bytes.Equal(keyA, keyB) ||
		strings.Count(string(keyA), "\n") != report.Chosen {
		t.Fatalf("runs differ: %d/%d files", len(treeA), len(treeB))
	}
	for name, body := range treeA {
		if !strings.HasPrefix(name, "secretmanager/m-") || strings.Contains(stdoutA, strings.TrimSuffix(filepath.Base(name), ".yaml")) {
			t.Fatalf("unexpected file %s", name)
		}
		if len(body) > scenario.MaxFileSize {
			t.Fatalf("%s is too large", name)
		}
	}
	// Every generated scenario passes corpus check with the same policy.
	checked := runCommand[scenario.Report](t, 0, "check", "-scenarios", outA, "-policy", mutatePolicy, "-min-per-rpc", "0")
	if checked.Scenarios != report.Chosen || len(checked.Violations) != 0 {
		t.Fatalf("check: %+v", checked)
	}
	// A placeholder added by etag-current counts as a change.
	if report.ChosenPerOperator["etag-current"] == 0 || report.ChosenPerOperator["create-id-length"] != 0 {
		t.Fatalf("operators: %v", report.ChosenPerOperator)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestMutatePreviousAndBudget(t *testing.T) {
	dir := t.TempDir()
	bases := filepath.Join(dir, "bases")
	for name, body := range readTree(t, mutateBases) {
		// A handwritten m- slug still participates in mutation.
		name = strings.ReplaceAll(name, "list-page", "m-list-page")
		body = strings.ReplaceAll(body, "list-page", "m-list-page")
		putFile(t, filepath.Join(bases, name), []byte(body))
	}
	first, firstKeys := filepath.Join(dir, "first"), filepath.Join(dir, "first.keys")
	firstReport, _ := runMutate(t, 0, first, firstKeys, "-max", "3", "-scenarios", bases)
	if firstReport.Chosen != 3 || firstReport.Bases != 5 || firstReport.GeneratedBasesSkipped != 0 {
		t.Fatalf("first round: %+v", firstReport)
	}
	second, secondKeys := filepath.Join(dir, "second"), filepath.Join(dir, "second.keys")
	report, _ := runMutate(t, 0, second, secondKeys, "-max", "3", "-previous", firstKeys, "-scenarios", bases)
	before, _ := os.ReadFile(firstKeys)
	after, _ := os.ReadFile(secondKeys)
	if report.Dropped.PreviousRound != 3 || report.Chosen != 3 || !bytes.HasPrefix(after, before) ||
		strings.Count(string(after), "\n") != 6 {
		t.Fatalf("previous: %+v\n%s", report, after)
	}
	firstTree, secondTree := readTree(t, first), readTree(t, second)
	for name, body := range firstTree {
		if _, ok := secondTree[name]; ok {
			t.Fatalf("%s chosen twice", name)
		}
		putFile(t, filepath.Join(bases, name), []byte(body))
	}
	merged, mergedKeys := filepath.Join(dir, "merged"), filepath.Join(dir, "merged.keys")
	mergedReport, _ := runMutate(t, 0, merged, mergedKeys, "-max", "3", "-previous", firstKeys, "-scenarios", bases)
	mergedKeyData, err := os.ReadFile(mergedKeys)
	if err != nil || !bytes.Equal(mergedKeyData, after) || !mapsEqual(readTree(t, merged), secondTree) ||
		mergedReport.Bases != firstReport.Bases || mergedReport.Candidates != report.Candidates ||
		mergedReport.GeneratedBasesSkipped != firstReport.Chosen {
		t.Fatalf("second round with generated inputs: %+v, keys %q, error %v", mergedReport, mergedKeyData, err)
	}
	if mergedReport.EstimatedCalls["sm-read"] != firstReport.EstimatedCalls["sm-read"]+report.EstimatedCalls["sm-read"]-18 ||
		mergedReport.EstimatedCalls["sm-write"] != firstReport.EstimatedCalls["sm-write"]+report.EstimatedCalls["sm-write"]-15 {
		t.Fatalf("second round did not account for first round costs: %+v", mergedReport)
	}

	// The five bases cost 18 reads and 15 writes. A budget of 40 leaves 22
	// reads and 25 writes, less the margin: 19 reads and 22 writes.
	tight, tightKeys := filepath.Join(dir, "tight"), filepath.Join(dir, "tight.keys")
	budget, _ := runMutate(t, 0, tight, tightKeys, "-job-read", "40", "-job-write", "40")
	if budget.Dropped.OverBudget == 0 || budget.Chosen == 0 ||
		budget.EstimatedCalls["sm-read"] > 18+19 || budget.EstimatedCalls["sm-write"] > 15+22 {
		t.Fatalf("budget: %+v", budget)
	}
	none, noneKeys := filepath.Join(dir, "none"), filepath.Join(dir, "none.keys")
	empty, _ := runMutate(t, 0, none, noneKeys, "-job-read", "10", "-job-write", "10")
	if empty.Chosen != 0 || len(readTree(t, none)) != 0 {
		t.Fatalf("budget below the bases: %+v", empty)
	}
}

func TestMutateErrors(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	full := filepath.Join(dir, "full")
	putFile(t, filepath.Join(full, "x"), []byte("x"))
	if _, stderr := runMutate(t, 1, full, keys); stderr != "corpus mutate: -out must name a new or empty directory\n" {
		t.Fatalf("stderr = %q", stderr)
	}
	if _, stderr := runMutate(t, 1, filepath.Join(dir, "out"), keys, "-max", "0"); stderr != "corpus mutate: invalid mutate flags\n" {
		t.Fatalf("stderr = %q", stderr)
	}

	// A base whose slug starts with the hash prefix of a chosen candidate stops generation.
	bases := filepath.Join(dir, "bases")
	for name, body := range readTree(t, mutateBases) {
		putFile(t, filepath.Join(bases, name), []byte(body))
	}
	sum := sha256.Sum256([]byte("secretmanager/list-page|list|page_token|page-token-bogus|0"))
	slug := "m-" + hex.EncodeToString(sum[:])[:12] + "-other"
	putFile(t, filepath.Join(bases, "secretmanager", slug+".yaml"), []byte(`name: secretmanager/`+slug+`
rpc_under_test: GetSecret
cost: free
steps:
  - id: get
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-`+slug+`-a'}
cleanup: []
`))
	var stdout, stderr bytes.Buffer
	out := filepath.Join(dir, "collision")
	code := run([]string{"mutate", "-scenarios", bases, "-policy", mutatePolicy, "-out", out, "-max", "1000",
		"-job-write", "1000", "-job-read", "1000", "-keys-out", keys}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "collides") || stdout.Len() != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, &stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("collision left output: %v", err)
	}
}

func TestMutateUnwritableKeyList(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	keys := filepath.Join(dir, "missing", "keys")
	if _, stderr := runMutate(t, 1, out, keys); stderr != "corpus mutate: could not write the key list\n" {
		t.Fatalf("stderr = %q", stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("key list failure left output: %v", err)
	}
}

func TestMutateWithTwoServices(t *testing.T) {
	bases := t.TempDir()
	putFile(t, filepath.Join(bases, "cloudtasks/queue-case.yaml"), []byte(queueScenario))
	// The Secret Manager base exhausts its read budget by itself.
	putFile(t, filepath.Join(bases, "secretmanager/list-queues.yaml"), []byte(`name: secretmanager/list-queues
rpc_under_test: ListSecrets
cost: free
steps:
  - id: list-a
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}', page_size: 5, filter: 'name:${RUN}-'}
  - id: list-b
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}', page_size: 5, filter: 'name:${RUN}-'}
  - id: list-c
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}', page_size: 5, filter: 'name:${RUN}-'}
  - id: list-d
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}', page_size: 5, filter: 'name:${RUN}-'}
cleanup: []
`))
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	const policy = "../../policy/google-cloud-emulator.yaml"
	report := runCommand[mutate.Report](t, 0, "mutate", "-scenarios", bases, "-policy", policy, "-out", out,
		"-job-read", "7", "-job-write", "20", "-max", "100", "-keys-out", filepath.Join(dir, "keys"))
	if report.Chosen != 1 || report.ChosenPerRPC["google.cloud.tasks.v2.CloudTasks/CreateQueue"] != 1 ||
		report.EstimatedCalls["sm-read"] != 7 || report.EstimatedCalls["tasks-read"] != 6 || report.EstimatedCalls["tasks-write"] != 12 {
		t.Fatalf("mutation report = %+v", report)
	}
	runCommand[scenario.Report](t, 0, "check", "-scenarios", out, "-policy", policy, "-min-per-rpc", "0")
}
