package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: corpus <check|split|index|double|mutate|fetch-holdout|fetch-holdout-baseline|holdout-metric|check-holdout-metric|publish-holdout-metric|publish-recordings|publish-evidence|fetch-recordings|publish-baseline|rerecord|rerecord-metric|check-rerecord-metric|pack-rerecord|apply-rerecord> [flags]")
		return 1
	}
	flags := flag.NewFlagSet("corpus "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	var result any
	var err error
	failed := false
	switch args[0] {
	case "check":
		dir := flags.String("scenarios", "", "scenario directory")
		file := flags.String("policy", "", "policy file")
		minimum := flags.Int("min-per-rpc", 8, "minimum scenarios per represented RPC; a positive value also checks the split")
		if err := parse(flags, args[1:], dir, file); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if *minimum < 0 {
			fmt.Fprintln(stderr, "-min-per-rpc must be nonnegative")
			return 1
		}
		var report scenario.Report
		report, err = check(*dir, *file, *minimum)
		result, failed = report, len(report.Violations) > 0
	case "split":
		dir := flags.String("scenarios", "", "scenario directory")
		training := flags.String("training-out", "", "training output directory")
		holdout := flags.String("holdout-out", "", "holdout output directory")
		if err := parse(flags, args[1:], dir, training, holdout); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		result, err = split(*dir, *training, *holdout)
	case "index":
		dir := flags.String("dir", "", "holdout scenario or baseline recording directory")
		if err := parse(flags, args[1:], dir); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var files int
		files, err = factorystate.WriteHoldoutIndex(*dir)
		result = struct {
			Files int `json:"files"`
		}{files}
	case "double":
		a := flags.String("a", "", "pass 1 recordings directory")
		b := flags.String("b", "", "pass 2 recordings directory")
		file := flags.String("policy", "", "policy file")
		if err := parse(flags, args[1:], a, b, file); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		result, err = double(*a, *b, *file)
	case "mutate":
		result, err = mutateCommand(flags, args[1:])
	case "rerecord":
		if err := rerecordCommand(flags, args[1:]); err != nil {
			fmt.Fprintf(stderr, "corpus rerecord: %v\n", err)
			return 2
		}
		return 0
	case "rerecord-metric", "check-rerecord-metric", "pack-rerecord", "apply-rerecord":
		if err := rerecordArtifactCommand(args[0], flags, args[1:]); err != nil {
			fmt.Fprintf(stderr, "corpus %s: %v\n", args[0], err)
			return 1
		}
		return 0
	case "holdout-metric", "check-holdout-metric":
		if err := metricCommand(args[0], flags, args[1:]); err != nil {
			fmt.Fprintf(stderr, "corpus %s: %v\n", args[0], err)
			return 1
		}
		return 0
	case "fetch-holdout", "fetch-holdout-baseline", "publish-holdout-metric", "publish-recordings", "publish-evidence", "fetch-recordings", "publish-baseline":
		if err := stateCommand(args[0], flags, args[1:], stdout); err != nil {
			fmt.Fprintf(stderr, "corpus %s: %v\n", args[0], err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "corpus: unknown command %q\n", args[0])
		return 1
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "corpus %s: %v\n", args[0], err)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

func parse(flags *flag.FlagSet, args []string, paths ...*string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	for _, p := range paths {
		if *p == "" {
			return errors.New("all path flags are required")
		}
	}
	return nil
}

func check(dir, file string, minimum int) (scenario.Report, error) {
	p, err := policy.Load(file)
	if err != nil {
		return scenario.Report{}, err
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		return scenario.Report{}, err
	}
	runtime := extpolicy.Runtime{
		Project: recording.ExampleProject, Run: "runtest", TestMember: recording.ExampleTestMember,
	}
	return scenario.Check(dir, engine, runtime, minimum)
}

type splitReport struct {
	Training int `json:"training"`
	Holdout  int `json:"holdout"`
}

func split(dir, trainingDir, holdoutDir string) (splitReport, error) {
	roots := []string{dir, trainingDir, holdoutDir}
	for i, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			return splitReport{}, err
		}
		roots[i] = abs
	}
	if roots[0] == roots[1] || roots[0] == roots[2] || roots[1] == roots[2] {
		return splitReport{}, errors.New("scenario and output directories must be distinct")
	}
	scenarios, violations, err := scenario.Load(dir)
	if err != nil {
		return splitReport{}, err
	}
	if len(violations) != 0 {
		v := violations[0]
		return splitReport{}, fmt.Errorf("%d violations; first in %s: %s: %s", len(violations), v.Scenario, v.Rule, v.Detail)
	}
	training, holdout := scenario.Split(scenarios)
	if err := copyScenarios(dir, trainingDir, training); err != nil {
		return splitReport{}, err
	}
	if err := copyScenarios(dir, holdoutDir, holdout); err != nil {
		return splitReport{}, err
	}
	return splitReport{len(training), len(holdout)}, nil
}

func copyScenarios(source, dest string, scenarios []scenario.Scenario) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	for _, s := range scenarios {
		relative := filepath.FromSlash(s.Path)
		data, err := os.ReadFile(filepath.Join(source, relative))
		if err != nil {
			return err
		}
		target := filepath.Join(dest, relative)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
