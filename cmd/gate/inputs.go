package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/toshi0607/agent-factory/internal/coverreport"
)

type stepID struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
}

type stepResults map[stepID]string

func compareStepIDs(a, b stepID) int {
	return cmp.Or(cmp.Compare(a.Scenario, b.Scenario), cmp.Compare(a.Step, b.Step))
}

func (s stepResults) sameSet(other stepResults) bool {
	if len(s) != len(other) {
		return false
	}
	for id := range s {
		if _, ok := other[id]; !ok {
			return false
		}
	}
	return true
}

// readSteps returns each step's result and, for scored steps, whether the
// emulator returned the recorded result code ("same" or "different").
func readSteps(path string) (stepResults, map[stepID]string, error) {
	var entries []struct {
		stepID
		RPC     string `json:"rpc"`
		Result  string `json:"result"`
		Outcome string `json:"outcome"`
	}
	if err := readJSON(path, &entries); err != nil {
		return nil, nil, err
	}
	if entries == nil {
		return nil, nil, errors.New("expected a step result array")
	}
	results := make(stepResults, len(entries))
	outcomes := make(map[stepID]string)
	for _, entry := range entries {
		service, slug, _ := strings.Cut(entry.Scenario, "/")
		if service == "" || slug == "" || strings.Contains(slug, "/") ||
			entry.Step == "" || entry.RPC == "" || strings.Contains(entry.RPC, "/") {
			return nil, nil, errors.New("invalid step identity or RPC")
		}
		valid := false
		switch entry.Result {
		case "match":
			valid = entry.Outcome == "" || entry.Outcome == "same"
		case "mismatch":
			valid = entry.Outcome == "" || entry.Outcome == "same" || entry.Outcome == "different"
		case "pending":
			valid = entry.Outcome == ""
		}
		if !valid {
			return nil, nil, errors.New("invalid step result")
		}
		if _, ok := results[entry.stepID]; ok {
			return nil, nil, errors.New("duplicate step")
		}
		results[entry.stepID] = entry.Result
		if entry.Outcome != "" {
			outcomes[entry.stepID] = entry.Outcome
		}
	}
	return results, outcomes, nil
}

type afterMetrics struct {
	Mode    string `json:"mode"`
	Tickets struct {
		Open   *int     `json:"open"`
		Stale  []string `json:"stale"`
		Opened []string `json:"opened"`
	} `json:"tickets"`
	ToolErrors []string `json:"tool_errors"`
}

func readMetrics(path string) (afterMetrics, error) {
	var report afterMetrics
	if err := readJSON(path, &report); err != nil {
		return report, err
	}
	t := &report.Tickets
	if report.Mode != "training" || report.ToolErrors == nil || t.Open == nil ||
		t.Stale == nil || *t.Open < len(t.Opened) {
		return report, errors.New("invalid training metrics")
	}
	slices.Sort(t.Stale)
	slices.Sort(t.Opened)
	seen := make(map[string]bool)
	for _, keys := range [][]string{t.Stale, t.Opened} {
		for _, key := range keys {
			if strings.TrimSpace(key) == "" || seen[key] {
				return report, errors.New("invalid stale or opened key")
			}
			seen[key] = true
		}
	}
	return report, nil
}

func (m afterMetrics) matchesOpen(open []string) bool {
	if len(open)-len(m.Tickets.Stale) != *m.Tickets.Open {
		return false
	}
	for _, keys := range [][]string{m.Tickets.Stale, m.Tickets.Opened} {
		for _, key := range keys {
			if _, ok := slices.BinarySearch(open, key); !ok {
				return false
			}
		}
	}
	return true
}

func readJSON(path string, dest any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected a regular JSON file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dest)
}

type unrecordedReport struct {
	Complete   *bool                   `json:"complete"`
	Violations []coverreport.Violation `json:"violations"`
}

func readUnrecorded(path string) (unrecordedReport, error) {
	var report unrecordedReport
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return report, errors.New("expected a regular coverage result")
	}
	f, err := os.Open(path)
	if err != nil {
		return report, err
	}
	defer f.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, &report) != nil ||
		report.Complete == nil || report.Violations == nil || len(report.Violations) > coverreport.MaxViolations {
		return report, errors.New("invalid coverage result")
	}
	for _, v := range report.Violations {
		if v.File == "" || v.StartLine < 1 || v.EndLine < v.StartLine {
			return report, errors.New("invalid coverage violation")
		}
	}
	return report, nil
}
