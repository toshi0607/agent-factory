package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

type rerecordOptions struct {
	old, a, b, scenarios, policy, mode, out, report string
}

type rerecordReport struct {
	Mode string `json:"mode"`
	factorystate.RerecordCounts
}

type trainingRerecordReport struct {
	rerecordReport
	Excluded []string      `json:"excluded"`
	Changed  []changedStep `json:"changed"`
}

type changedStep struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
	RPC      string `json:"rpc"`
}

func rerecordCommand(flags *flag.FlagSet, args []string) error {
	flags.SetOutput(io.Discard)
	var opts rerecordOptions
	flags.StringVar(&opts.old, "old", "", "previous recordings directory")
	flags.StringVar(&opts.a, "a", "", "pass 1 recordings directory")
	flags.StringVar(&opts.b, "b", "", "pass 2 recordings directory")
	flags.StringVar(&opts.scenarios, "scenarios", "", "scenario directory")
	flags.StringVar(&opts.policy, "policy", "", "compare policy file")
	flags.StringVar(&opts.mode, "mode", "", "training or holdout")
	flags.StringVar(&opts.out, "out-recordings", "", "new recordings directory")
	flags.StringVar(&opts.report, "report", "", "report JSON path")
	if parse(flags, args, &opts.old, &opts.a, &opts.b, &opts.scenarios, &opts.policy, &opts.out, &opts.report) != nil ||
		(opts.mode != "training" && opts.mode != "holdout") {
		return errors.New("invalid re-recording flags")
	}
	if err := rerecord(opts); err != nil {
		if opts.mode == "holdout" {
			return errors.New("holdout re-recording failed")
		}
		return err
	}
	return nil
}

func rerecord(opts rerecordOptions) error {
	rules, err := policy.Load(opts.policy)
	if err != nil {
		return err
	}
	scenarios, violations, err := scenario.Load(opts.scenarios)
	if err != nil {
		return err
	}
	if len(violations) != 0 {
		return fmt.Errorf("invalid scenario: %+v", violations[0])
	}
	old, err := readPass(opts.old, 0)
	if err != nil {
		return err
	}
	a, err := readPass(opts.a, 1)
	if err != nil {
		return err
	}
	b, err := readPass(opts.b, 2)
	if err != nil {
		return err
	}
	names := make(map[string]bool, len(scenarios))
	for _, s := range scenarios {
		names[s.Name] = true
	}
	for _, pass := range []map[string]recordingFile{a, b} {
		for name := range pass {
			if !names[name] {
				return fmt.Errorf("recording has no current scenario: %s", name)
			}
		}
	}
	if err := checkMissing(scenarios, a, opts.a, 1); err != nil {
		return err
	}
	if err := checkMissing(scenarios, b, opts.b, 2); err != nil {
		return err
	}

	if err := os.Mkdir(opts.out, 0o700); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(opts.out)
		}
	}()
	source, err := os.OpenRoot(opts.a)
	if err != nil {
		return err
	}
	defer source.Close()
	previousSource, err := os.OpenRoot(opts.old)
	if err != nil {
		return err
	}
	defer previousSource.Close()
	dest, err := os.OpenRoot(opts.out)
	if err != nil {
		return err
	}
	defer dest.Close()
	report := trainingRerecordReport{
		rerecordReport: rerecordReport{Mode: opts.mode, RerecordCounts: factorystate.RerecordCounts{Scenarios: len(scenarios)}},
		Excluded:       []string{}, Changed: []changedStep{},
	}
	for _, s := range scenarios {
		first, hasFirst := a[s.Name]
		second, hasSecond := b[s.Name]
		previous, hasPrevious := old[s.Name]
		// The recorder abandoned the scenario, which says nothing about the
		// service. Keep the previous recording, and with it the open ticket,
		// unless the scenario has changed since.
		if !hasFirst || !hasSecond {
			if !hasPrevious || validateNewRecording(s, previous) != nil {
				report.exclude(s.Name)
				continue
			}
			report.CarriedOverCount++
			report.Steps += len(previous.steps)
			if err := copyRecording(previousSource, dest, s.Name); err != nil {
				return err
			}
			continue
		}
		if _, diff := compareScenario(first, second, rules.Compare); diff != nil {
			report.exclude(s.Name)
			continue
		}
		if err := validateNewRecording(s, first); err != nil {
			return err
		}
		report.Steps += len(first.steps)
		if hasPrevious {
			if err := report.comparePrevious(previous, first, rules.Compare); err != nil {
				return err
			}
		} else {
			report.NewSteps += len(first.steps)
		}
		if err := copyRecording(source, dest, s.Name); err != nil {
			return err
		}
	}
	if report.ExcludedCount+report.CarriedOverCount == report.Scenarios {
		return errors.New("no scenarios retained")
	}
	var output any = report.rerecordReport
	if opts.mode == "training" {
		output = report
	}
	if err := delivery.WriteAtomic(opts.report, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(output)
	}); err != nil {
		return err
	}
	complete = true
	return nil
}

// checkMissing accepts missing recordings only if the pass ran the current
// scenario set and the recorder abandoned at least that many. A refused or
// invalid scenario, or one added after the pass, still fails.
func checkMissing(scenarios []scenario.Scenario, recorded map[string]recordingFile, dir string, pass int) error {
	counts, err := factorystate.ReadPassCounts(dir)
	if err != nil {
		return err
	}
	if counts.Scenarios == len(scenarios) && len(scenarios)-len(recorded) <= counts.Abandoned {
		return nil
	}
	for _, s := range scenarios {
		if _, ok := recorded[s.Name]; !ok {
			return fmt.Errorf("missing pass %d recording: %s", pass, s.Name)
		}
	}
	return fmt.Errorf("pass %d ran %d scenarios, but the current set has %d", pass, counts.Scenarios, len(scenarios))
}

func copyRecording(source, dest *os.Root, name string) error {
	relative := name + ".jsonl"
	data, err := source.ReadFile(relative)
	if err != nil {
		return err
	}
	if err := dest.MkdirAll(path.Dir(relative), 0o700); err != nil {
		return err
	}
	return dest.WriteFile(relative, data, 0o600)
}

func validateNewRecording(s scenario.Scenario, recorded recordingFile) error {
	if !strings.EqualFold(recorded.header.ScenarioSHA256, s.SHA256) ||
		len(recorded.steps) != len(s.Steps)+len(s.Cleanup) {
		return fmt.Errorf("recording does not match current scenario: %s", s.Name)
	}
	i := 0
	for group, steps := range [][]scenario.Step{s.Steps, s.Cleanup} {
		for _, step := range steps {
			got := recorded.steps[i]
			if got.ID != step.ID || got.RPC != step.RPC || got.Cleanup != (group == 1) {
				return fmt.Errorf("recording does not match current scenario step: %s/%s", s.Name, step.ID)
			}
			i++
		}
	}
	return nil
}

func (r *trainingRerecordReport) exclude(name string) {
	r.ExcludedCount++
	if r.Mode == "training" {
		r.Excluded = append(r.Excluded, name)
	}
}

func (r *trainingRerecordReport) comparePrevious(old, fresh recordingFile, rules *policy.Compare) error {
	byID := make(map[string]recording.Step, len(old.steps))
	for _, step := range old.steps {
		if _, exists := byID[step.ID]; exists {
			return fmt.Errorf("duplicate previous recording step: %s/%s", old.header.Scenario, step.ID)
		}
		byID[step.ID] = step
	}
	session := compare.NewSession(rules)
	for _, step := range fresh.steps {
		previous, exists := byID[step.ID]
		if exists {
			reason, diffs := compareRecordedStep(session, previous, step)
			if reason == "" && len(diffs) == 0 {
				continue
			}
		}
		r.ChangedSteps++
		if r.Mode == "training" {
			r.Changed = append(r.Changed, changedStep{fresh.header.Scenario, step.ID, step.RPC})
		}
	}
	return nil
}
