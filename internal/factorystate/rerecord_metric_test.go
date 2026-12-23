package factorystate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rerecordMetricFixture = `{"time":"2026-12-09T13:00:10Z","product_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","baseline":"2026-12-09","training":{"scenarios":3,"excluded_count":1,"carried_over_count":0,"steps":7,"changed_steps":2,"new_steps":1,"matching_before":5,"matching_after":4,"tickets_opened":3,"tickets_closed":1},"holdout":{"scenarios":4,"excluded_count":1,"carried_over_count":1,"steps":10,"changed_steps":3,"new_steps":2}}`

func TestCheckRerecordMetric(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		ok         bool
	}{
		{"valid", rerecordMetricFixture + "\n", true},
		{"exactly 2 KiB", rerecordMetricFixture + strings.Repeat(" ", maxRerecordMetricSize-len(rerecordMetricFixture)-1) + "\n", true},
		{"too big", rerecordMetricFixture + strings.Repeat(" ", maxRerecordMetricSize-len(rerecordMetricFixture)) + "\n", false},
		{"two lines", rerecordMetricFixture + "\n" + rerecordMetricFixture, false},
		{"extra blank line", rerecordMetricFixture + "\n\n", false},
		{"unknown field", strings.Replace(rerecordMetricFixture, `"training":{`, `"extra":1,"training":{`, 1), false},
		{"private field", strings.Replace(rerecordMetricFixture, `"holdout":{`, `"holdout":{"private-key":"private-value",`, 1), false},
		{"duplicate field", strings.Replace(rerecordMetricFixture, `"holdout":{`, `"holdout":{"scenarios":4,`, 1), false},
		{"missing field", strings.Replace(rerecordMetricFixture, `,"tickets_closed":1`, "", 1), false},
		{"null count", strings.Replace(rerecordMetricFixture, `"matching_before":5`, `"matching_before":null`, 1), false},
		{"fractional count", strings.Replace(rerecordMetricFixture, `"new_steps":2`, `"new_steps":1.5`, 1), false},
		{"invalid count", strings.Replace(rerecordMetricFixture, `"changed_steps":3`, `"changed_steps":9`, 1), false},
		{"too many carried over", strings.Replace(rerecordMetricFixture, `"carried_over_count":1`, `"carried_over_count":4`, 1), false},
		{"invalid date", strings.Replace(rerecordMetricFixture, `"baseline":"2026-12-09"`, `"baseline":"2026-02-30"`, 1), false},
		{"invalid time", strings.Replace(rerecordMetricFixture, "T13:00:10Z", "T99:00:10Z", 1), false},
		{"invalid commit", strings.Replace(rerecordMetricFixture, strings.Repeat("a", 40), "abc", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "metric")
			if err := os.WriteFile(file, []byte(tc.line), 0o600); err != nil {
				t.Fatal(err)
			}
			err := CheckRerecordMetric(file)
			if (err == nil) != tc.ok || err != nil && err != errRerecordMetric {
				t.Fatalf("validation = %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestWriteRerecordMetric(t *testing.T) {
	const training = `{"mode":"training","scenarios":3,"excluded_count":1,"carried_over_count":0,"excluded":["training-case"],"steps":7,"changed_steps":2,"new_steps":1,"changed":[{},{}]}`
	const holdout = `{"mode":"holdout","scenarios":4,"excluded_count":1,"carried_over_count":1,"steps":10,"changed_steps":3,"new_steps":2}`
	const before = `{"mode":"training","steps":8,"matching_steps":5}`
	const after = `{"steps":6,"matching_steps":4,"pending_steps":1,"tickets_open":4,"opened":3,"closed":1}`
	for _, tc := range []struct {
		name, input string
		ok          bool
	}{
		{"valid", holdout, true},
		{"reject filename in holdout", strings.Replace(holdout, "{", `{"scenario":"private-case",`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := []string{"training", "holdout", "before", "after"}
			data := []string{training, tc.input, before, after}
			for i := range paths {
				paths[i] = filepath.Join(dir, paths[i])
				if err := os.WriteFile(paths[i], []byte(data[i]), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out := filepath.Join(dir, "metric")
			err := WriteRerecordMetric(paths[0], paths[1], paths[2], paths[3], strings.Repeat("a", 40), "2026-12-09", "2026-12-09T13:00:10Z", out)
			if (err == nil) != tc.ok || err != nil && err != errRerecordMetric {
				t.Fatalf("write = %v, want success %v", err, tc.ok)
			}
			if !tc.ok {
				return
			}
			line, err := os.ReadFile(out)
			if err != nil || string(line) != rerecordMetricFixture+"\n" || !json.Valid(line) {
				t.Fatalf("metric = %s, %v", line, err)
			}
			if err := CheckRerecordMetric(out); err != nil {
				t.Fatal(err)
			}
		})
	}
}
