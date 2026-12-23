package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
)

type doubleReport struct {
	Scenarios     int           `json:"scenarios"`
	Stable        int           `json:"stable"`
	Unstable      []instability `json:"unstable"`
	Steps         int           `json:"steps"`
	MatchingSteps int           `json:"matching_steps"`
	MatchRate     float64       `json:"match_rate"`
}

type instability struct {
	Scenario string         `json:"scenario"`
	Step     string         `json:"step"`
	Diffs    []compare.Diff `json:"diffs"`
	Reason   string         `json:"reason,omitempty"`
}

type recordingFile struct {
	header recording.Header
	steps  []recording.Step
}

func double(aDir, bDir, file string) (doubleReport, error) {
	p, err := policy.Load(file)
	if err != nil {
		return doubleReport{}, err
	}
	a, err := readPass(aDir, 1)
	if err != nil {
		return doubleReport{}, err
	}
	b, err := readPass(bDir, 2)
	if err != nil {
		return doubleReport{}, err
	}
	all := maps.Clone(a)
	maps.Copy(all, b)
	names := slices.Sorted(maps.Keys(all))
	report := doubleReport{Scenarios: len(names), Unstable: []instability{}}
	for _, name := range names {
		x, hasFirst := a[name]
		y, hasSecond := b[name]
		report.Steps += max(len(x.steps), len(y.steps))
		if !hasFirst || !hasSecond {
			reason := "recording missing in pass 1"
			if hasFirst {
				reason = "recording missing in pass 2"
			}
			report.Unstable = append(report.Unstable, instability{Scenario: name, Diffs: []compare.Diff{}, Reason: reason})
			continue
		}
		matching, difference := compareScenario(x, y, p.Compare)
		report.MatchingSteps += matching
		if difference == nil {
			report.Stable++
		} else {
			report.Unstable = append(report.Unstable, *difference)
		}
	}
	if report.Steps != 0 {
		report.MatchRate = float64(report.MatchingSteps) / float64(report.Steps)
	}
	return report, nil
}

func compareScenario(a, b recordingFile, rules *policy.Compare) (int, *instability) {
	difference := instability{Scenario: a.header.Scenario, Diffs: []compare.Diff{}}
	if !strings.EqualFold(a.header.ScenarioSHA256, b.header.ScenarioSHA256) {
		difference.Reason = "scenario_sha256 mismatch"
		return 0, &difference
	}
	session := compare.NewSession(rules)
	for i := range min(len(a.steps), len(b.steps)) {
		x, y := a.steps[i], b.steps[i]
		difference.Step = x.ID
		reason, diffs := compareRecordedStep(session, x, y)
		if reason == "" && len(diffs) == 0 {
			continue
		}
		difference.Reason = reason
		if len(diffs) != 0 {
			difference.Diffs = diffs[:min(5, len(diffs))]
		}
		return i, &difference
	}
	if len(a.steps) != len(b.steps) {
		i := min(len(a.steps), len(b.steps))
		if i < len(a.steps) {
			difference.Step, difference.Reason = a.steps[i].ID, "step missing in pass 2"
		} else {
			difference.Step, difference.Reason = b.steps[i].ID, "step missing in pass 1"
		}
		return i, &difference
	}
	return len(a.steps), nil
}

func compareRecordedStep(session *compare.Session, a, b recording.Step) (string, []compare.Diff) {
	switch {
	case a.ID != b.ID:
		return fmt.Sprintf("step id mismatch: %q and %q", a.ID, b.ID), nil
	case a.RPC != b.RPC:
		return fmt.Sprintf("step RPC mismatch: %q and %q", a.RPC, b.RPC), nil
	case a.Cleanup != b.Cleanup:
		return "step cleanup flag mismatch", nil
	default:
		return "", session.Step(a, b)
	}
}

func readPass(dir string, pass int) (map[string]recordingFile, error) {
	recordings := make(map[string]recordingFile)
	root := os.DirFS(dir)
	err := fs.WalkDir(root, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || path.Ext(name) != ".jsonl" {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular recording file", name)
		}
		record, err := readRecording(root, name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		expected := strings.TrimSuffix(name, ".jsonl")
		if record.header.Scenario != expected || strings.Count(expected, "/") != 1 {
			return fmt.Errorf("%s: scenario must match <service>/<slug>.jsonl", name)
		}
		if pass != 0 && record.header.Pass != pass {
			return fmt.Errorf("%s: expected pass %d, got %d", name, pass, record.header.Pass)
		}
		recordings[expected] = record
		return nil
	})
	return recordings, err
}

func readRecording(root fs.FS, name string) (recordingFile, error) {
	f, err := root.Open(name)
	if err != nil {
		return recordingFile{}, err
	}
	defer f.Close()
	reader, err := recording.NewReader(f)
	if err != nil {
		return recordingFile{}, err
	}
	record := recordingFile{header: reader.Header}
	for {
		step, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return record, nil
		}
		if err != nil {
			return recordingFile{}, err
		}
		record.steps = append(record.steps, step)
	}
}
