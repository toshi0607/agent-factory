package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/factorystate"
)

const rerecordName = "secretmanager/private-case"

const rerecordScenario = `name: secretmanager/private-case
rpc_under_test: GetSecret
cost: free
steps:
  - id: get-private
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-private-case-a'}
cleanup: []
`

func rerecordFixture(t *testing.T, mode string) (rerecordOptions, []string, string) {
	t.Helper()
	dir := t.TempDir()
	opts := rerecordOptions{
		old: t.TempDir(), a: t.TempDir(), b: t.TempDir(), scenarios: t.TempDir(),
		policy: fixturePolicy, mode: mode, out: filepath.Join(dir, "recordings"), report: filepath.Join(dir, "report.json"),
	}
	putFile(t, filepath.Join(opts.scenarios, rerecordName+".yaml"), []byte(rerecordScenario))
	putCounts(t, opts.a, 1, 0)
	putCounts(t, opts.b, 1, 0)
	return opts, []string{"rerecord", "-old", opts.old, "-a", opts.a, "-b", opts.b,
		"-scenarios", opts.scenarios, "-policy", opts.policy, "-mode", mode,
		"-out-recordings", opts.out, "-report", opts.report}, fmt.Sprintf("%x", sha256.Sum256([]byte(rerecordScenario)))
}

func TestRerecord(t *testing.T) {
	const old = `{"labels":{"tier":"old"},"etag":"old-etag"}`
	const fresh = `{"labels":{"tier":"new"},"etag":"new-etag"}`
	const equivalent = `{"labels":{"tier":"new"},"etag":"other-etag"}`
	for _, tc := range []struct {
		name, old, first, second      string
		excluded, steps, changed, new int
	}{
		{"unchanged under compare rules", equivalent, fresh, equivalent, 0, 1, 0, 0},
		{"changed under compare rules", old, fresh, equivalent, 0, 1, 1, 0},
		{"unstable", old, fresh, old, 1, 1, 0, 1},
		{"new", "", fresh, equivalent, 0, 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, args, hash := rerecordFixture(t, "training")
			if tc.old != "" {
				putRecording(t, opts.old, rerecordName, 2, hash, get("get-private", tc.old))
			}
			putRecording(t, opts.a, rerecordName, 1, hash, get("get-private", tc.first))
			putRecording(t, opts.b, rerecordName, 2, hash, get("get-private", tc.second))
			if tc.excluded != 0 {
				addStableRerecordScenario(t, opts)
			}
			runCommand[any](t, 0, args...)
			var report trainingRerecordReport
			if err := json.Unmarshal(readBytes(t, opts.report), &report); err != nil {
				t.Fatal(err)
			}
			if report.Mode != "training" || report.Scenarios != 1+tc.excluded || report.ExcludedCount != tc.excluded ||
				report.Steps != tc.steps || report.ChangedSteps != tc.changed || report.NewSteps != tc.new {
				t.Fatalf("unexpected report: %+v", report)
			}
			expectedExcluded, expectedChanges := []string{}, []changedStep{}
			file := filepath.Join(opts.out, rerecordName+".jsonl")
			if tc.excluded != 0 {
				expectedExcluded = append(expectedExcluded, rerecordName)
				if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("excluded recording exists: %v", err)
				}
			} else if !bytes.Equal(readBytes(t, file), readBytes(t, filepath.Join(opts.a, rerecordName+".jsonl"))) {
				t.Fatal("output differs from pass 1")
			}
			if tc.changed != 0 {
				expectedChanges = append(expectedChanges, changedStep{rerecordName, "get-private", get("", "").RPC})
			}
			if !reflect.DeepEqual(report.Excluded, expectedExcluded) || !reflect.DeepEqual(report.Changed, expectedChanges) {
				t.Fatalf("unexpected detail: %+v", report)
			}
		})
	}
}

func addStableRerecordScenario(t *testing.T, opts rerecordOptions) {
	t.Helper()
	name := "secretmanager/other-case"
	scenario := []byte(strings.ReplaceAll(rerecordScenario, "private-case", "other-case"))
	putFile(t, filepath.Join(opts.scenarios, name+".yaml"), scenario)
	hash := fmt.Sprintf("%x", sha256.Sum256(scenario))
	putRecording(t, opts.a, name, 1, hash, get("get-private", "{}"))
	putRecording(t, opts.b, name, 2, hash, get("get-private", "{}"))
	putCounts(t, opts.a, 2, 0)
	putCounts(t, opts.b, 2, 0)
}

func putCounts(t *testing.T, dir string, scenarios, abandoned int) {
	t.Helper()
	putFile(t, filepath.Join(dir, factorystate.PassCountsFile), fmt.Appendf(nil, `{"scenarios":%d,"abandoned":%d}`, scenarios, abandoned))
}

func TestRerecordCarriesOverAbandonedScenarios(t *testing.T) {
	changed := strings.Repeat("0", 64)
	for _, mode := range []string{"training", "holdout"} {
		for _, tc := range []struct {
			name          string
			first, second bool
			old           string // Scenario hash of the previous recording, if any.
			carried       float64
		}{
			{"pass 1", false, true, "current", 1},
			{"pass 2", true, false, "current", 1},
			{"both passes", false, false, "current", 1},
			{"both passes without a previous recording", false, false, "", 0},
			{"both passes and the scenario changed", false, false, changed, 0},
		} {
			t.Run(mode+"/missing in "+tc.name, func(t *testing.T) {
				opts, args, hash := rerecordFixture(t, mode)
				addStableRerecordScenario(t, opts)
				previous := filepath.Join(opts.old, rerecordName+".jsonl")
				if tc.old != "" {
					oldHash := tc.old
					if oldHash == "current" {
						oldHash = hash
					}
					putRecording(t, opts.old, rerecordName, 1, oldHash, get("get-private", `{"etag":"previous"}`))
				}
				for i, pass := range []struct {
					dir      string
					recorded bool
				}{{opts.a, tc.first}, {opts.b, tc.second}} {
					if pass.recorded {
						putRecording(t, pass.dir, rerecordName, i+1, hash, get("get-private", "{}"))
					} else {
						putCounts(t, pass.dir, 2, 1)
					}
				}
				var stdout, stderr bytes.Buffer
				if code := run(args, &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
					t.Fatalf("exit %d, outputs %q, %q", code, &stdout, &stderr)
				}
				var report map[string]any
				if err := json.Unmarshal(readBytes(t, opts.report), &report); err != nil {
					t.Fatal(err)
				}
				want := map[string]any{"mode": mode, "scenarios": 2.0, "excluded_count": 1 - tc.carried, "carried_over_count": tc.carried,
					"steps": 1 + tc.carried, "changed_steps": 0.0, "new_steps": 1.0}
				if mode == "training" {
					want["excluded"], want["changed"] = []any{rerecordName}, []any{}
					if tc.carried != 0 {
						want["excluded"] = []any{}
					}
				}
				if !reflect.DeepEqual(report, want) {
					t.Fatalf("report = %v, want %v", report, want)
				}
				out := filepath.Join(opts.out, rerecordName+".jsonl")
				if tc.carried == 0 {
					if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("excluded recording is in the baseline: %v", err)
					}
				} else if !bytes.Equal(readBytes(t, out), readBytes(t, previous)) {
					t.Fatal("the baseline does not keep the previous recording")
				}
				readBytes(t, filepath.Join(opts.out, "secretmanager/other-case.jsonl"))
			})
		}
	}
}

func TestRerecordRejectsUnaccountedRecordings(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		scenarios, abandoned int
		recorded             bool
		want                 string
	}{
		{"refused or invalid", 2, 0, false, "missing pass 2 recording: " + rerecordName},
		{"added after the pass", 1, 1, false, "missing pass 2 recording: " + rerecordName},
		{"removed after the pass", 3, 1, true, "pass 2 ran 3 scenarios, but the current set has 2"},
		{"no counts", -1, 0, true, "could not read the recorder counts of a pass"},
	} {
		for _, mode := range []string{"training", "holdout"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				opts, args, hash := rerecordFixture(t, mode)
				addStableRerecordScenario(t, opts)
				putRecording(t, opts.old, rerecordName, 1, hash, get("get-private", "{}"))
				putRecording(t, opts.a, rerecordName, 1, hash, get("get-private", "{}"))
				if tc.recorded {
					putRecording(t, opts.b, rerecordName, 2, hash, get("get-private", "{}"))
				}
				putCounts(t, opts.b, tc.scenarios, tc.abandoned)
				if tc.scenarios < 0 {
					if err := os.Remove(filepath.Join(opts.b, factorystate.PassCountsFile)); err != nil {
						t.Fatal(err)
					}
				}
				want := tc.want
				if mode == "holdout" {
					want = "holdout re-recording failed"
				}
				var stdout, stderr bytes.Buffer
				if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.String() != "corpus rerecord: "+want+"\n" {
					t.Fatalf("exit %d, outputs %q, %q", code, &stdout, &stderr)
				}
				for _, file := range []string{opts.out, opts.report} {
					if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected output at %s: %v", file, err)
					}
				}
			})
		}
	}
}

func TestRerecordRequiresCompletePassesAndRetainedScenarios(t *testing.T) {
	for _, mode := range []string{"training", "holdout"} {
		for _, tc := range []struct {
			name, first, second, errorText string
		}{
			{"missing first", "", "{}", "missing pass 1 recording: " + rerecordName},
			{"missing second", "{}", "", "missing pass 2 recording: " + rerecordName},
			{"missing both", "", "", "missing pass 1 recording: " + rerecordName},
			{"all unstable", "{}", `{"labels":{"private-label":"diff"}}`, "no scenarios retained"},
			{"no scenarios", "", "", "no scenarios retained"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				opts, args, hash := rerecordFixture(t, mode)
				if tc.name == "no scenarios" {
					if err := os.Remove(filepath.Join(opts.scenarios, rerecordName+".yaml")); err != nil {
						t.Fatal(err)
					}
					putCounts(t, opts.a, 0, 0)
					putCounts(t, opts.b, 0, 0)
				}
				if tc.first != "" {
					putRecording(t, opts.a, rerecordName, 1, hash, get("get-private", tc.first))
				}
				if tc.second != "" {
					putRecording(t, opts.b, rerecordName, 2, hash, get("get-private", tc.second))
				}
				want := tc.errorText
				if mode == "holdout" {
					want = "holdout re-recording failed"
				}
				var stdout, stderr bytes.Buffer
				if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.String() != "corpus rerecord: "+want+"\n" {
					t.Fatalf("exit %d, outputs %q, %q", code, &stdout, &stderr)
				}
				for _, file := range []string{opts.out, opts.report} {
					if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected output at %s: %v", file, err)
					}
				}
			})
		}
	}
}

func TestRerecordHoldoutReport(t *testing.T) {
	for _, excluded := range []bool{false, true} {
		opts, args, hash := rerecordFixture(t, "holdout")
		putRecording(t, opts.a, rerecordName, 1, hash, get("get-private", `{"labels":{"private-label":"new"}}`))
		if !excluded {
			putRecording(t, opts.b, rerecordName, 2, hash, get("get-private", `{"labels":{"private-label":"new"}}`))
			putRecording(t, opts.old, rerecordName, 1, hash, get("get-private", `{"labels":{"private-label":"old"}}`))
		} else {
			putRecording(t, opts.b, rerecordName, 2, hash, get("get-private", `{"labels":{"private-label":"diff"}}`))
			addStableRerecordScenario(t, opts)
		}
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("exit %d, outputs %q, %q", code, &stdout, &stderr)
		}
		var report map[string]any
		if err := json.Unmarshal(readBytes(t, opts.report), &report); err != nil {
			t.Fatal(err)
		}
		count := 0.0
		if excluded {
			count = 1
		}
		want := map[string]any{"mode": "holdout", "scenarios": 1 + count, "excluded_count": count, "carried_over_count": 0.0,
			"steps": 1.0, "changed_steps": 1 - count, "new_steps": count}
		if !reflect.DeepEqual(report, want) {
			t.Fatalf("holdout report = %v, want %v", report, want)
		}
	}
}

func TestRerecordHoldoutErrors(t *testing.T) {
	for _, test := range []string{"invalid flag", "invalid scenario", "invalid recording", "invalid matched step", "output exists"} {
		t.Run(test, func(t *testing.T) {
			opts, args, hash := rerecordFixture(t, "holdout")
			want := "corpus rerecord: holdout re-recording failed\n"
			switch test {
			case "invalid flag":
				args = slices.Insert(args, 1, "-private-argument")
				want = "corpus rerecord: invalid re-recording flags\n"
			case "invalid scenario":
				putFile(t, filepath.Join(opts.scenarios, rerecordName+".yaml"), []byte("private-key: private-value"))
			case "invalid recording":
				putFile(t, filepath.Join(opts.a, rerecordName+".jsonl"), []byte("private-rpc"))
			case "invalid matched step":
				putRecording(t, opts.a, rerecordName, 1, hash, get("unexpected-private-step", "{}"))
				putRecording(t, opts.b, rerecordName, 2, hash, get("unexpected-private-step", "{}"))
			case "output exists":
				putFile(t, opts.out, []byte("private-output"))
			}
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.String() != want ||
				strings.Contains(stderr.String(), "private") {
				t.Fatalf("exit %d, outputs %q, %q", code, &stdout, &stderr)
			}
			if _, err := os.Stat(opts.report); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected holdout report: %v", err)
			}
		})
	}
}

func readBytes(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
