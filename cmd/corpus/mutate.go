package main

import (
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/mutate"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const (
	maxPreviousSize  = 4 << 20
	maxPreviousLines = 100_000
)

// mutateRuntimes cover the sample runtime of corpus check and the shortest
// and longest project and run IDs the gateway accepts, so a generated name
// that only fits one length is dropped.
var mutateRuntimes = []extpolicy.Runtime{
	{Project: recording.ExampleProject, Run: "runtest", TestMember: recording.ExampleTestMember},
	{Project: "p0000a", Run: "r00000", TestMember: recording.ExampleTestMember},
	{Project: "p" + strings.Repeat("0", 28) + "a", Run: "r" + strings.Repeat("0", 20), TestMember: recording.ExampleTestMember},
}

func mutateCommand(flags *flag.FlagSet, args []string) (mutate.Report, error) {
	flags.SetOutput(io.Discard)
	dir := flags.String("scenarios", "", "base (training) scenario directory")
	file := flags.String("policy", "", "policy file")
	out := flags.String("out", "", "new or empty output directory")
	maximum := flags.Int("max", 0, "number of scenarios to generate")
	jobWrite := flags.Int("job-write", 0, "write calls per record job")
	jobRead := flags.Int("job-read", 0, "read calls per record job")
	previousPath := flags.String("previous", "", "keys chosen in earlier rounds")
	keysOut := flags.String("keys-out", "", "key list output file")
	if parse(flags, args, dir, file, out, keysOut) != nil || *maximum < 1 || *maximum > scenario.MaxFiles ||
		*jobWrite < 1 || *jobRead < 1 {
		return mutate.Report{}, errors.New("invalid mutate flags")
	}
	p, err := policy.Load(*file)
	if err != nil {
		return mutate.Report{}, errors.New("could not load the policy")
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		return mutate.Report{}, errors.New("could not load the policy")
	}
	bases, violations, err := scenario.CheckFS(os.DirFS(*dir), engine, mutateRuntimes[0])
	if err != nil {
		return mutate.Report{}, errors.New("could not read base scenarios")
	}
	if len(violations) != 0 {
		return mutate.Report{}, errors.New("base scenarios have violations")
	}
	var previous []string
	if *previousPath != "" {
		if previous, err = readPrevious(*previousPath); err != nil {
			return mutate.Report{}, err
		}
	}
	if err := checkNewDir(*out); err != nil {
		return mutate.Report{}, err
	}
	result, err := mutate.Generate(mutate.Config{
		Bases: bases, Engine: engine, Runtimes: mutateRuntimes, Max: *maximum,
		JobRead: *jobRead, JobWrite: *jobWrite, Previous: previous,
	})
	if errors.Is(err, mutate.ErrSlugCollision) {
		return mutate.Report{}, err
	}
	if err != nil {
		return mutate.Report{}, errors.New("could not generate scenarios")
	}
	if err := publish(*out, result.Files, engine); err != nil {
		return mutate.Report{}, err
	}
	err = delivery.WriteAtomic(*keysOut, func(w io.Writer) error {
		for _, line := range append(previous, result.Keys...) {
			if _, err := io.WriteString(w, line+"\n"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if err := os.RemoveAll(*out); err != nil {
			return mutate.Report{}, errors.New("could not write the key list or remove generated scenarios")
		}
		return mutate.Report{}, errors.New("could not write the key list")
	}
	return result.Report, nil
}

func readPrevious(file string) ([]string, error) {
	invalid := errors.New("could not read a previous key list of at most 4 MiB")
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPreviousSize {
		return nil, invalid
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPreviousSize+1))
	if err != nil || len(data) > maxPreviousSize {
		return nil, invalid
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	if len(lines) > maxPreviousLines {
		return nil, invalid
	}
	return lines, nil
}

func checkNewDir(dir string) error {
	invalid := errors.New("-out must name a new or empty directory")
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return invalid
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return invalid
	}
	return nil
}

// publish writes the files into a sibling directory, checks the whole set
// with every runtime, and then moves it to dir.
func publish(dir string, files []mutate.File, engine *extpolicy.Engine) error {
	failed := errors.New("could not write generated scenarios")
	parent := filepath.Dir(filepath.Clean(dir))
	staging, err := os.MkdirTemp(parent, ".mutate-")
	if err != nil {
		return failed
	}
	defer os.RemoveAll(staging)
	for _, f := range files {
		target := filepath.Join(staging, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return failed
		}
		if err := delivery.WriteNew(target, func(w io.Writer) error {
			_, err := w.Write(f.Data)
			return err
		}); err != nil {
			return failed
		}
	}
	for _, rt := range mutateRuntimes {
		report, err := scenario.Check(staging, engine, rt, 0)
		if err != nil || len(report.Violations) != 0 || report.Scenarios != len(files) {
			return errors.New("generated scenarios failed the final check")
		}
	}
	if err := checkNewDir(dir); err != nil {
		return err
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failed
	}
	if err := os.Chmod(staging, 0o755); err != nil {
		return failed
	}
	if err := os.Rename(staging, dir); err != nil {
		return failed
	}
	return nil
}
