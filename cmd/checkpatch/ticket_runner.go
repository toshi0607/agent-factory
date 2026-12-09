package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/toshi0607/agent-factory/poc/record"
)

func ticketRegression(ctx context.Context, opt options, tree string, out *record.CheckResult) (int, error) {
	dir := filepath.Join(opt.work, "regress-out")
	if err := os.Mkdir(dir, 0o755); err != nil {
		return 2, err
	}
	name := "ticket-regress-" + strings.ToLower(rand.Text())
	ctx, cancel := context.WithTimeout(ctx, dockerRegressionTimeout)
	defer cancel()
	bin, args := "bash", []string{opt.regressScript, tree, dir}
	if opt.runner == "docker" {
		if err := os.Mkdir(filepath.Join(opt.work, "gocache"), 0o755); err != nil {
			return 2, err
		}
		bin, args = "docker", regressionDockerArgs(opt, tree, dir, name, os.Getuid(), os.Getgid())
	}
	log := filepath.Join(opt.work, "regress-script.log")
	code, err := runToLogs(ctx, log, log, maxProductLogSize, bin, args...)
	if err != nil {
		if opt.runner == "docker" && ctx.Err() != nil {
			cleanupDocker(io.Discard, "rm", "-f", name)
		}
		return 2, err
	}
	switch code {
	case 0:
		out.Regression.Status = "passed"
		return 0, nil
	case regressionFailureExit:
		out.Regression.Status = "failed"
		out.Failures = append(out.Failures, record.Failure{Name: "regression", Message: "regression script failed"})
		return 1, nil
	default:
		return 2, fmt.Errorf("regression script exited %d; see %s", code, log)
	}
}

func buildTicketEmulator(ctx context.Context, opt options, tree, stage string) (int, error) {
	dir := filepath.Join(opt.work, stage+"-build")
	output := filepath.Join(dir, "out")
	if err := os.MkdirAll(output, 0o755); err != nil {
		return 0, err
	}
	name := "ticket-build-" + strings.ToLower(rand.Text())
	ctx, cancel := context.WithTimeout(ctx, dockerBuildTimeout)
	defer cancel()
	bin, args := "bash", []string{opt.buildScript, tree, output}
	if opt.runner == "docker" {
		// Keep both build caches outside the regression container's mounts.
		opt.work = dir
		if err := os.Mkdir(filepath.Join(dir, "gocache"), 0o755); err != nil {
			return 0, err
		}
		bin, args = "docker", buildDockerArgs(opt, tree, output, name, os.Getuid(), os.Getgid())
	}
	log := filepath.Join(dir, "script.log")
	code, err := runToLogs(ctx, log, log, maxProductLogSize, bin, args...)
	if opt.runner == "docker" && ctx.Err() != nil {
		cleanupDocker(io.Discard, "rm", "-f", name)
	}
	if err != nil {
		return 0, err
	}
	switch code {
	case 0, 11:
		return code, nil
	default:
		return 0, fmt.Errorf("%s build script exited %d; see %s", stage, code, log)
	}
}

func runTicketReplay(ctx context.Context, opt options, input ticketInput, dir string) error {
	corpus := filepath.Join(input.baseTree, "corpus")
	build := filepath.Join(opt.work, filepath.Base(dir)+"-build", "out")
	emulator := filepath.Join(build, "emulator")
	args := []string{"-mode", "training", "-scenarios", filepath.Join(corpus, "scenarios"),
		"-recordings", filepath.Join(corpus, "recordings"), "-policy", opt.policy,
		"-corpus-commit", input.manifest.CorpusCommit, "-issues", filepath.Join(dir, "issues"),
		"-steps-out", dir + "-steps.json", "-out", dir + "-metrics.json"}
	if opt.runner == "docker" {
		emulator = opt.emubox
		for _, arg := range []string{"-image", opt.image, "-binary-dir", build, "--"} {
			args = append(args, "-emulator-arg", arg)
		}
	}
	args = append(args, "-emulator", emulator,
		"-emulator-arg", "-project-number", "-emulator-arg", "example-project=123456789012")

	cmd := exec.CommandContext(ctx, opt.replay, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.Dir = opt.work
	// Replay stops the emulator process group before exiting.
	code, err := runLoggedCommand(ctx, cmd, io.Discard, io.Discard, 8*time.Second)
	if err != nil || code != 0 {
		return fmt.Errorf("%s replay failed; see %s", filepath.Base(dir), dir+"-metrics.json")
	}
	return nil
}

func runTicketGate(ctx context.Context, opt options, tree string, input ticketInput, before, after, metrics string, out *record.CheckResult) (int, error) {
	path := filepath.Join(opt.work, "gate-verdict.json")
	code, err := runCommand(ctx, io.Discard, io.Discard, opt.gate,
		"-ticket-key", input.key, "-before-steps", before+"-steps.json", "-after-steps", after+"-steps.json",
		"-after-metrics", after+"-metrics.json", "-issues", filepath.Join(after, "issues"),
		"-scenarios", filepath.Join(input.baseTree, "corpus", "scenarios"), "-handlers", filepath.Join(tree, "services"),
		"-metrics-file", metrics, "-work-id", opt.workID, "-base-commit", input.manifest.BaseCommit,
		"-now", opt.now, "-out", path)
	if err != nil || (code != 0 && code != 3) {
		return 2, fmt.Errorf("ticket gate failed to run")
	}
	data, err := os.ReadFile(path)
	var verdict struct {
		Pass           *bool    `json:"pass"`
		Reasons        []string `json:"reasons"`
		MatchingBefore *int     `json:"matching_before"`
		MatchingAfter  *int     `json:"matching_after"`
	}
	if err != nil || json.Unmarshal(data, &verdict) != nil || verdict.Pass == nil ||
		*verdict.Pass != (code == 0) || verdict.MatchingBefore == nil || verdict.MatchingAfter == nil {
		return 2, fmt.Errorf("invalid ticket gate verdict")
	}
	out.GateVerdict = data
	out.MatchingBefore, out.MatchingAfter = verdict.MatchingBefore, verdict.MatchingAfter
	for _, reason := range verdict.Reasons {
		out.Failures = append(out.Failures, record.Failure{Name: reason, Message: "ticket gate rejected the patch"})
	}
	if code == 3 {
		return 1, nil
	}
	return 0, nil
}
