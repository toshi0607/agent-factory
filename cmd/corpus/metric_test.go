package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/factorystate"
)

const holdoutCommit = "0123456789abcdef0123456789abcdef01234567"
const holdoutSummary = `{"mode":"holdout","scenarios":3,"steps":4,"matching_steps":3,"match_rate":0.75,"pending_steps":0}`
const holdoutLine = `{"time":"2026-12-07T03:17:00Z","product_commit":"` + holdoutCommit +
	`","baseline":"2026-12-01","scenarios":3,"steps":4,"matching_steps":3,"match_rate":0.75,"pending_steps":0}` + "\n"

const pendingFrom, pendingTo = `"matching_steps":3,"match_rate":0.75,"pending_steps":0`, `"matching_steps":1,"match_rate":0.25,"pending_steps":2`

func TestHoldoutMetricCommand(t *testing.T) {
	for _, tc := range []struct {
		name, summary, commit, baseline, stamp, want string
	}{
		{"valid", holdoutSummary, strings.ToUpper(holdoutCommit), "2026-12-01", "2026-12-07T03:17:00Z", holdoutLine},
		{"empty", `{"mode":"holdout","scenarios":0,"steps":0,"matching_steps":0,"match_rate":0,"pending_steps":0}`,
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z",
			strings.Replace(holdoutLine, `"scenarios":3,"steps":4,"matching_steps":3,"match_rate":0.75`,
				`"scenarios":0,"steps":0,"matching_steps":0,"match_rate":0`, 1)},
		{"training", strings.Replace(holdoutSummary, "holdout", "training", 1),
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"summary has details", strings.TrimSuffix(holdoutSummary, "}") + `,"per_rpc":{"private":1}}`,
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"summary has a missing count", strings.Replace(holdoutSummary, `"scenarios":3,`, "", 1),
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"pending steps", strings.Replace(holdoutSummary, pendingFrom, pendingTo, 1),
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", strings.Replace(holdoutLine, pendingFrom, pendingTo, 1)},
		{"summary without pending steps", strings.Replace(holdoutSummary, `,"pending_steps":0`, "", 1),
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"summary has pending steps without a mismatch", strings.Replace(holdoutSummary, `"pending_steps":0`, `"pending_steps":1`, 1),
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"summary has inconsistent rate", strings.Replace(holdoutSummary, "0.75", "0.25", 1),
			holdoutCommit, "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"bad commit", holdoutSummary, "private", "2026-12-01", "2026-12-07T03:17:00Z", ""},
		{"bad date", holdoutSummary, holdoutCommit, "2026-02-29", "2026-12-07T03:17:00Z", ""},
		{"bad time zone", holdoutSummary, holdoutCommit, "2026-12-01", "2026-12-07T03:17:00-01:00", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			summary, out := filepath.Join(dir, "summary.json"), filepath.Join(dir, "metric.json")
			putFile(t, summary, []byte(tc.summary+"\n"))
			var stdout, stderr bytes.Buffer
			code := run([]string{"holdout-metric", "-summary", summary, "-product-commit", tc.commit,
				"-baseline", tc.baseline, "-time", tc.stamp, "-out", out}, &stdout, &stderr)
			if stdout.Len() != 0 || strings.Contains(stderr.String(), "private") {
				t.Fatalf("unexpected outputs: %q, %q", &stdout, &stderr)
			}
			body, err := os.ReadFile(out)
			if tc.want == "" {
				if code != 1 || !os.IsNotExist(err) {
					t.Fatalf("exit = %d, file error = %v, stderr = %q", code, err, &stderr)
				}
				return
			}
			if code != 0 || err != nil || string(body) != tc.want || stderr.Len() != 0 {
				t.Fatalf("exit = %d, metric = %q, file error = %v, stderr = %q", code, body, err, &stderr)
			}
			runCommand[any](t, 0, "check-holdout-metric", "-file", out)
		})
	}
}

func TestCheckHoldoutMetricCommand(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		valid      bool
	}{
		{"valid", holdoutLine, true},
		{"no newline", strings.TrimSuffix(holdoutLine, "\n"), true},
		{"without pending steps", strings.Replace(holdoutLine, `,"pending_steps":0`, "", 1), true},
		{"pending steps", strings.Replace(holdoutLine, pendingFrom, pendingTo, 1), true},
		{"pending steps without a mismatch", strings.Replace(holdoutLine, pendingFrom,
			`"matching_steps":1,"match_rate":0.25,"pending_steps":3`, 1), false},
		{"negative pending steps", strings.Replace(holdoutLine, `"pending_steps":0`, `"pending_steps":-1`, 1), false},
		{"null pending steps", strings.Replace(holdoutLine, `"pending_steps":0`, `"pending_steps":null`, 1), false},
		{"exactly 512 bytes", strings.Repeat(" ", 512-len(holdoutLine)) + holdoutLine, true},
		{"oversized", strings.Repeat(" ", 513-len(holdoutLine)) + holdoutLine, false},
		{"extra line", holdoutLine + "\n", false},
		{"trailing data", strings.TrimSpace(holdoutLine) + " {}", false},
		{"extra key", strings.Replace(holdoutLine, "}", `,"private":"content"}`, 1), false},
		{"duplicate key", strings.Replace(holdoutLine, "}", `,"scenarios":3}`, 1), false},
		{"incorrect key case", strings.Replace(holdoutLine, "scenarios", "Scenarios", 1), false},
		{"missing key", strings.Replace(holdoutLine, `"scenarios":3,`, "", 1), false},
		{"null count", strings.Replace(holdoutLine, `"scenarios":3`, `"scenarios":null`, 1), false},
		{"noninteger", strings.Replace(holdoutLine, `"scenarios":3`, `"scenarios":3.0`, 1), false},
		{"negative", strings.Replace(holdoutLine, `"scenarios":3`, `"scenarios":-1`, 1), false},
		{"count too large", strings.Replace(holdoutLine, `"scenarios":3`, `"scenarios":1000001`, 1), false},
		{"matching exceeds steps", strings.Replace(holdoutLine, `"matching_steps":3`, `"matching_steps":5`, 1), false},
		{"rate not a number", strings.Replace(holdoutLine, "0.75", `"0.75"`, 1), false},
		{"rate outside range", strings.Replace(holdoutLine, "0.75", "-0.75", 1), false},
		{"rate within tolerance", strings.Replace(holdoutLine, "0.75", "0.7500000009", 1), true},
		{"rate outside tolerance", strings.Replace(holdoutLine, "0.75", "0.7500000011", 1), false},
		{"nonzero rate without steps", strings.Replace(holdoutLine, `"steps":4,"matching_steps":3,"match_rate":0.75`,
			`"steps":0,"matching_steps":0,"match_rate":0.0000000001`, 1), false},
		{"uppercase commit", strings.Replace(holdoutLine, holdoutCommit, strings.ToUpper(holdoutCommit), 1), false},
		{"impossible date", strings.Replace(holdoutLine, "2026-12-01", "2026-02-30", 1), false},
		{"noncanonical date", strings.Replace(holdoutLine, "2026-12-01", "2026-12-1", 1), false},
		{"time without Z", strings.Replace(holdoutLine, "00Z", "00+00:00", 1), false},
		{"invalid time", strings.Replace(holdoutLine, "T03:17", "T24:17", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "metric.json")
			putFile(t, file, []byte(tc.data))
			var stdout, stderr bytes.Buffer
			code := run([]string{"check-holdout-metric", "-file", file}, &stdout, &stderr)
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q", &stdout)
			}
			if tc.valid {
				if code != 0 || stderr.Len() != 0 {
					t.Fatalf("exit = %d, stderr = %q", code, &stderr)
				}
			} else if code != 1 || stderr.String() != "corpus check-holdout-metric: invalid holdout metric\n" {
				t.Fatalf("exit = %d, stderr = %q", code, &stderr)
			}
		})
	}
}

func TestIndexBaselineCommand(t *testing.T) {
	dir := t.TempDir()
	const recording = "secretmanager/private-case.jsonl"
	putFile(t, filepath.Join(dir, recording), []byte("{}\n"))
	result := runCommand[struct{ Files int }](t, 0, "index", "-dir", dir)
	if result.Files != 1 {
		t.Fatalf("index = %+v", result)
	}
	var index factorystate.HoldoutIndex
	body, err := os.ReadFile(filepath.Join(dir, "INDEX.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatal(err)
	}
	if len(index.Files) != 1 || index.Files[0].Path != recording {
		t.Fatalf("index = %+v", index)
	}
}
