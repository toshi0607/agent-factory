package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/toshi0607/agent-factory/internal/gatemsg"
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
	bin, args := "bash", []string{opt.buildScript, tree, output, "--cover"}
	if opt.runner == "docker" {
		// Keep both build caches outside the regression container's mounts.
		opt.work = dir
		if err := os.Mkdir(filepath.Join(dir, "gocache"), 0o755); err != nil {
			return 0, err
		}
		bin, args = "docker", buildDockerArgs(opt, tree, output, name, os.Getuid(), os.Getgid(), "--cover")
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

// replayTimeout bounds one replay run, including every emulator start.
var replayTimeout = 20 * time.Minute

// replayKillDelay exceeds replay's 5 s emulator shutdown window.
const replayKillDelay = 6 * time.Second

// emulatorLabelKey labels emubox containers; it matches cmd/emubox.
const emulatorLabelKey = "agent-factory.ticket-emu"

// runTicketReplay reports whether the replay failed: it exited non-zero or
// exceeded replayTimeout. Errors are infrastructure failures.
func runTicketReplay(ctx context.Context, opt options, input ticketInput, dir string) (bool, error) {
	corpus := filepath.Join(input.baseTree, "corpus")
	build := filepath.Join(opt.work, filepath.Base(dir)+"-build", "out")
	emulator := filepath.Join(build, "emulator")
	args := []string{"-mode", "training", "-scenarios", filepath.Join(corpus, "scenarios"),
		"-recordings", filepath.Join(corpus, "recordings"), "-policy", opt.policy,
		"-corpus-commit", input.manifest.CorpusCommit, "-issues", filepath.Join(dir, "issues"),
		"-steps-out", dir + "-steps.json", "-out", dir + "-metrics.json"}
	if opt.runner == "docker" {
		emulator = opt.emubox
		args = append(args, "-emulator-socket-dir", opt.socketRoot)
		for _, arg := range []string{"-image", opt.image, "-binary-dir", build,
			"-label", opt.emulatorLabel, "-socket-root", opt.socketRoot, "-cover-dir", dir + "-cover", "--"} {
			args = append(args, "-emulator-arg", arg)
		}
	} else {
		args = append(args, "-emulator-cover-dir", dir+"-cover")
	}
	args = append(args, "-emulator", emulator,
		"-emulator-arg", "-project-number", "-emulator-arg", "example-project=123456789012")

	runCtx, cancel := context.WithTimeout(ctx, replayTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, opt.replay, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// SIGTERM lets replay stop its emulators. On expiry, the replay process
	// group is killed if replay outlives its own emulator shutdown window.
	var kill *time.Timer
	cmd.Cancel = func() error {
		if ctx.Err() == nil {
			group := -cmd.Process.Pid
			kill = time.AfterFunc(replayKillDelay, func() { syscall.Kill(group, syscall.SIGKILL) })
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.Dir = opt.work
	code, err := runLoggedCommand(runCtx, cmd, io.Discard, io.Discard, 8*time.Second)
	if kill != nil {
		kill.Stop()
	}
	switch {
	case ctx.Err() != nil:
		return false, fmt.Errorf("%s replay interrupted", filepath.Base(dir))
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("%s replay could not run", filepath.Base(dir))
	}
	return code != 0, nil
}

// sweepEmulators removes containers left with this run's label.
func sweepEmulators(label string, stderr io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), dockerControlTimeout)
	defer cancel()
	ids, err := exec.CommandContext(ctx, "docker", "ps", "-aq", "--filter", "label="+emulatorLabelKey+"="+label).Output()
	if err != nil {
		fmt.Fprintln(stderr, "checkpatch: cannot list emulator containers")
		return
	}
	if fields := strings.Fields(string(ids)); len(fields) != 0 {
		if exec.CommandContext(ctx, "docker", append([]string{"rm", "-f"}, fields...)...).Run() != nil {
			fmt.Fprintln(stderr, "checkpatch: cannot remove emulator containers")
		}
	}
}

func runTicketCovercheck(ctx context.Context, opt options, tree string, input ticketInput, before, after string, stderr io.Writer) error {
	// Replay starts one emulator per validated scenario. The successful base
	// replay supplies the expected count for both runs of the same corpus.
	data, err := os.ReadFile(before + "-metrics.json")
	var report struct {
		Mode      string `json:"mode"`
		Scenarios *int   `json:"scenarios"`
	}
	if err != nil || json.Unmarshal(data, &report) != nil || report.Mode != "training" ||
		report.Scenarios == nil || *report.Scenarios < 0 {
		return errors.New("invalid before replay metrics")
	}
	diagnostics := &boundedBuffer{limit: 1 << 10}
	code, err := runCommand(ctx, io.Discard, diagnostics, opt.covercheck,
		"-base", input.baseTree, "-after", tree, "-before-coverdir", before+"-cover",
		"-after-coverdir", after+"-cover", "-starts", strconv.Itoa(*report.Scenarios),
		"-out", filepath.Join(opt.work, "unrecorded.json"))
	// Forward only covercheck's own fixed lines, never a runtime trace.
	for line := range strings.Lines(diagnostics.buf.String()) {
		if strings.HasPrefix(line, "covercheck: ") && strings.HasSuffix(line, "\n") {
			_, _ = io.WriteString(stderr, line)
		}
	}
	if err != nil || (code != 0 && code != 3) {
		return errors.New("ticket covercheck failed to run")
	}
	return nil
}

// maxGateStderr bounds the gate stderr kept for matching its fixed messages.
const maxGateStderr = 4 << 10

// boundedBuffer keeps the first limit bytes and discards the rest without
// failing the write, so the child process never sees a closed pipe.
type boundedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room > 0 {
		b.buf.Write(data[:min(len(data), room)])
	}
	return len(data), nil
}

// runTicketGate reports only gate's fixed stderr lines (gatemsg.Known) in the
// returned error; any other output stays out of the result.
func runTicketGate(ctx context.Context, opt options, tree string, input ticketInput, before, after, metrics string, out *record.CheckResult) (int, error) {
	path := filepath.Join(opt.work, "gate-verdict.json")
	stderr := &boundedBuffer{limit: maxGateStderr}
	code, err := runCommand(ctx, io.Discard, stderr, opt.gate,
		"-ticket-key", input.key, "-before-steps", before+"-steps.json", "-after-steps", after+"-steps.json",
		"-after-metrics", after+"-metrics.json", "-issues", filepath.Join(after, "issues"),
		"-before-issues", filepath.Join(before, "issues"), "-base-issues", filepath.Join(input.baseTree, "issues"),
		"-scenarios", filepath.Join(input.baseTree, "corpus", "scenarios"), "-handlers", filepath.Join(tree, "services"),
		"-base-handlers", filepath.Join(input.baseTree, "services"), "-unrecorded", filepath.Join(opt.work, "unrecorded.json"),
		"-metrics-file", metrics, "-work-id", opt.workID, "-base-commit", input.manifest.BaseCommit,
		"-now", opt.now, "-out", path)
	if err != nil || (code != 0 && code != 3) {
		if line := strings.TrimSuffix(stderr.buf.String(), "\n"); err == nil && gatemsg.Known(line) {
			return 2, fmt.Errorf("ticket gate failed: %s", line)
		}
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
