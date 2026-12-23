package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/gatemsg"
	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/poc/record"
)

func TestTicketPatchProtectedPaths(t *testing.T) {
	repo := t.TempDir()
	testGit(t, repo, "init", "--template=")
	base := strings.TrimSpace(string(testGit(t, repo, "write-tree")))
	for _, name := range []string{"corpus/new.yaml", "issues/open/new.md", "metrics/loop.jsonl", "AGENTS.md", "Corpus/new.yaml"} {
		patch := fmt.Appendf(nil, "diff --git a/%[1]s b/%[1]s\nnew file mode 100644\n--- /dev/null\n+++ b/%[1]s\n@@ -0,0 +1 @@\n+private fixture text\n", name)
		code, err := inspectTicketPatch(repo, base, patch)
		if code != 1 || err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "private fixture text") {
			t.Errorf("protected path %s: exit %d, error %v", name, code, err)
		}
	}
}

func TestInspectSources(t *testing.T) {
	repo := t.TempDir()
	testGit(t, repo, "init", "--template=")
	base := strings.TrimSpace(string(testGit(t, repo, "write-tree")))
	const name = "services/cloudtasks/create_task.go"
	writeFixtureFile(t, filepath.Join(repo, name), "package cloudtasks\n\nimport \"time\"\n\nvar private = time.Now()\n", 0o644)
	testGit(t, repo, "add", "-A")
	testGit(t, repo, "-c", gitName, "-c", gitEmail, "commit", "--no-gpg-sign", "-m", "fixture")
	for _, ticket := range []bool{true, false} {
		code, err := inspectSources(repo, base, ticket)
		if code != 1 || err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "private") {
			t.Errorf("ticket %t: exit %d, error %v", ticket, code, err)
		}
	}
	if code, err := inspectSources(repo, "HEAD", true); code != 0 || err != nil {
		t.Errorf("unchanged tree: exit %d, error %v", code, err)
	}
}

const (
	testTicketKey  = "secretmanager|GetSecret|OK->UNIMPLEMENTED|"
	testTicketName = "secretmanager-get-secret-010525d35f.md"
	testScenario   = "secretmanager/fixture-read"
	testRPC        = "google.cloud.secretmanager.v1.SecretManagerService/GetSecret"
)

func TestTicketCovercheckStderr(t *testing.T) {
	dir := t.TempDir()
	before := filepath.Join(dir, "before")
	writeTestFile(t, before+"-metrics.json", `{"mode":"training","scenarios":1}`, 0o644)
	opt := options{work: dir}
	opt.covercheck = filepath.Join(dir, "covercheck")
	const diagnostic = "covercheck: after coverage incomplete (meta=0 counters=0 starts=1)\n"
	output := "panic: private fixture text\n" + diagnostic + strings.Repeat("x", 2<<10)
	writeTestFile(t, opt.covercheck, "#!/bin/sh\nprintf '%s' '"+output+"' >&2\nexit 3\n", 0o755)
	var stderr bytes.Buffer
	if err := runTicketCovercheck(t.Context(), opt, dir, ticketInput{}, before, dir, &stderr); err != nil || stderr.String() != diagnostic {
		t.Fatalf("error = %v, stderr length = %d", err, stderr.Len())
	}
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	if err := runTicketCovercheck(t.Context(), opt, dir, ticketInput{}, before, dir, writer); err != nil {
		t.Fatalf("stderr write changed the result: %v", err)
	}
}

func TestTicketCheckDirect(t *testing.T) {
	root, product := t.TempDir(), t.TempDir()
	bins := filepath.Join(root, "bin")
	if err := os.Mkdir(bins, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bins, "./cmd/replay", "./cmd/gate", "./cmd/covercheck")
	cmd.Dir = "../.."
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build test tools: %v\n%s", err, output)
	}

	testGit(t, product, "init", "--template=")
	module := string(readTestFile(t, "../../go.mod"))
	module = "module example.invalid/fixture" + module[strings.IndexByte(module, '\n'):]
	writeTestFile(t, filepath.Join(product, "go.mod"), module, 0o644)
	writeTestFile(t, filepath.Join(product, "go.sum"), string(readTestFile(t, "../../go.sum")), 0o644)
	writeFixtureFile(t, filepath.Join(product, "cmd/google-cloud-emulator/main.go"), fixtureEmulator, 0o644)
	const handler = "services/fixture/fixture.go"
	writeFixtureFile(t, filepath.Join(product, handler), "package services\n\nconst Fixed = false\n", 0o644)
	const scenario = "name: " + testScenario + "\nrpc_under_test: GetSecret\ncost: free\nsteps:\n  - id: fetch\n    rpc: " + testRPC + "\n    request: {}\ncleanup: []\n"
	writeFixtureFile(t, filepath.Join(product, "corpus/scenarios", testScenario+".yaml"), scenario, 0o644)
	var tape bytes.Buffer
	writer, err := recording.NewWriter(&tape, recording.Header{
		Scenario: testScenario, ScenarioSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(scenario))),
		RecordedAt: time.Unix(1, 0), Pass: 1, Modules: map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteStep(recording.Step{ID: "fetch", RPC: testRPC, Request: json.RawMessage("{}"), Response: json.RawMessage("{}")}); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(product, "corpus/recordings", testScenario+".jsonl"), tape.String(), 0o644)
	const ticketBody = "---\nkey: " + testTicketKey + "\norigin: recording-diff\nscenarios:\n  - {name: " + testScenario + ", step: fetch}\n---\nfixture issue\n"
	writeFixtureFile(t, filepath.Join(product, "issues/open", testTicketName), ticketBody, 0o644)
	writeFixtureFile(t, filepath.Join(product, "metrics/loop.jsonl"), "{}\n", 0o644)
	testGit(t, product, "add", "-A")
	testGit(t, product, "-c", gitName, "-c", gitEmail, "commit", "--no-gpg-sign", "-m", "fixture")
	base := strings.TrimSpace(string(testGit(t, product, "rev-parse", "HEAD")))
	archive := filepath.Join(root, "product.tar.gz")
	testGit(t, product, "archive", "--format=tar.gz", "-o", archive, base)
	file, err := delivery.Inspect(archive)
	if err != nil {
		t.Fatal(err)
	}
	manifest := delivery.Manifest{Task: "ticket:" + testTicketName, BaseCommit: base, CorpusCommit: base, Files: []delivery.File{file}}
	manifestPath := filepath.Join(root, "manifest.json")
	if err := delivery.WriteAtomic(manifestPath, manifest.Write); err != nil {
		t.Fatal(err)
	}

	replay := filepath.Join(bins, "replay")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, os.ErrPermission) {
		t.Logf("TCP bind restricted (%v); using fixture replay with real builds and gate", err)
		replay = filepath.Join(root, "fixture-replay")
		writeTestFile(t, replay, fixtureReplay, 0o755)
	} else if err != nil {
		t.Fatal(err)
	} else {
		listener.Close()
	}

	policy := filepath.Join(root, "compare.yaml")
	writeTestFile(t, policy, "compare: {opaque: []}\n", 0o644)
	buildScript, err := filepath.Abs("../../scripts/p0-build-tree.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, candidate, generation, regression, reason string
		exit, matched                                   int
	}{
		{"still-open", "false // comment", "exit 0", "exit 0", "ticket-still-open", 1, 0},
		{"pass", "true", "exit 0", "exit 0", "", 0, 1},
		{"generation-changed", "true", "if test -d \"$1/issues/closed\"; then touch \"$1/changed\"; fi", "exit 0", "", 2, 1},
		{"unrecorded", "true; func Cold() int { return 7 }", "exit 0", "exit 0", "unrecorded-branch", 1, 1},
		{"covercheck-error", "true", "exit 0", "exit 0", "", 2, 1},
		{"regression", "true", "exit 0", "exit 15", "regression", 1, 0},
		{"after-start-failure", "true; func init() { panic(\"fixture\") }", "exit 0", "exit 0", "after-replay-failed", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scratch := t.TempDir()
			patch := filepath.Join(scratch, "patch.diff")
			const source = "package services\n\nconst Fixed = "
			writeTestFile(t, filepath.Join(product, handler), source+tc.candidate+"\n", 0o644)
			writeTestFile(t, patch, string(testGit(t, product, "diff", "--", handler)), 0o644)
			gen, reg := filepath.Join(scratch, "gen.sh"), filepath.Join(scratch, "reg.sh")
			writeTestFile(t, gen, tc.generation+"\n", 0o644)
			writeTestFile(t, reg, tc.regression+"\n", 0o644)
			work := filepath.Join(scratch, "work")
			covercheck := filepath.Join(bins, "covercheck")
			const diagnostic = "covercheck: tool error: before profile unreadable"
			if tc.name == "covercheck-error" {
				covercheck = filepath.Join(scratch, "broken-covercheck")
				writeTestFile(t, covercheck, "#!/bin/bash\necho '"+diagnostic+"' >&2\nexit 2\n", 0o755)
			}
			var stderr bytes.Buffer
			out, code := run(t.Context(), []string{
				"-runner", "direct", "-product-archive", archive, "-manifest", manifestPath, "-task", manifest.Task,
				"-work", work, "-patch", patch, "-replay", replay, "-gate", filepath.Join(bins, "gate"), "-covercheck", covercheck,
				"-policy", policy, "-work-id", "p0-20000101T000000Z-0123abcd", "-now", "2000-01-01T00:00:00Z",
				"-gen-script", gen, "-regress-script", reg, "-build-script", buildScript,
			}, &stderr)
			if code != tc.exit || out.CheckPassed != (code == 0) {
				t.Fatalf("exit %d, result %+v", code, out)
			}
			if tc.reason != "" && (len(out.Failures) == 0 || out.Failures[0].Name != tc.reason) {
				t.Fatalf("failures = %+v", out.Failures)
			}
			if tc.name == "still-open" && (len(out.Failures) != 2 || out.Failures[1].Name != "ticket-step-outcome") {
				t.Fatalf("failures = %+v", out.Failures)
			}
			if tc.name == "covercheck-error" {
				if stderr.String() != diagnostic+"\n" {
					t.Fatalf("stderr = %q", &stderr)
				}
				if out.Error != "ticket covercheck failed to run" || len(out.GateVerdict) != 0 || len(out.Failures) != 0 {
					t.Fatalf("covercheck infrastructure failure reached gate: %+v", out)
				}
				return
			}
			if tc.name == "after-start-failure" {
				if len(out.GateVerdict) != 0 || len(out.Failures) != 1 {
					t.Fatalf("expected the after replay failure to stop ticket judging, got %+v", out)
				}
				return
			}
			if tc.name == "regression" {
				if len(out.GateVerdict) != 0 || out.Regression.Status != "failed" {
					t.Fatalf("expected regression to stop ticket judging, got %+v", out)
				}
			} else if len(out.GateVerdict) == 0 || out.MatchingBefore == nil || *out.MatchingBefore != 0 ||
				out.MatchingAfter == nil || *out.MatchingAfter != tc.matched {
				t.Fatalf("missing gate result or counts: %+v", out)
			}
			if tc.name == "generation-changed" && out.Error != "generation changed files after applying the gate patch" {
				t.Fatalf("post-gate generation error = %q", out.Error)
			}
			gatePatch := filepath.Join(work, "gate-patch.diff")
			if code != 0 {
				if _, err := os.Stat(gatePatch); !errors.Is(err, os.ErrNotExist) || out.GatePatchSHA256 != "" {
					t.Fatalf("nonpassing check has gate patch or hash: %v, %+v", err, out)
				}
				return
			}
			published := readTestFile(t, gatePatch)
			if out.GatePatchSHA256 != fmt.Sprintf("%x", sha256.Sum256(published)) {
				t.Fatal("gate patch hash mismatch")
			}
			numstat, err := git(product, published, "apply", "--numstat", "-z")
			if err != nil {
				t.Fatal(err)
			}
			paths, err := patchcheck.ParseNumstat(numstat)
			if err != nil {
				t.Fatal(err)
			}
			want := []patchcheck.Path{{Name: "issues/closed/" + testTicketName}, {Name: "issues/open/" + testTicketName}, {Name: "metrics/loop.jsonl"}}
			if !slices.Equal(paths, want) {
				t.Fatalf("gate patch paths = %v, want %v", paths, want)
			}
			metrics := string(readTestFile(t, filepath.Join(work, "tree/metrics/loop.jsonl")))
			if !strings.HasPrefix(metrics, "{}\n") || strings.Count(metrics, "\n") != 2 ||
				!strings.Contains(metrics, `"base_commit":"`+base+`"`) {
				t.Fatalf("expected one appended metrics record with the product base")
			}
		})
	}
}

func writeFixtureFile(t *testing.T, filename, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filename, contents, mode)
}

func readTestFile(t *testing.T, filename string) []byte {
	t.Helper()
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const fixtureEmulator = `package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	sm "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	services "example.invalid/fixture/services/fixture"
	"google.golang.org/grpc"
)

type server struct { sm.UnimplementedSecretManagerServiceServer }

func (s server) GetSecret(ctx context.Context, req *sm.GetSecretRequest) (*sm.Secret, error) {
	if services.Fixed {
		return &sm.Secret{}, nil
	}
	return s.UnimplementedSecretManagerServiceServer.GetSecret(ctx, req)
}

func main() {
	addr := flag.String("addr", "", "")
	project := flag.String("project-number", "", "")
	mode := flag.Bool("fixture-status", false, "")
	flag.Parse()
	if *project != "example-project=123456789012" { os.Exit(1) }
	if *mode {
		fmt.Println(services.Fixed)
		return
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil { os.Exit(1) }
	rpc := grpc.NewServer()
	sm.RegisterSecretManagerServiceServer(rpc, server{})
	fmt.Fprintf(os.Stderr, "fixture private stderr\n")
	fmt.Println("fixture private stdout")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		rpc.GracefulStop()
	}()
	fmt.Printf("google-cloud-emulator listening on %s\n", lis.Addr())
	rpc.Serve(lis)
}
`

const fixtureReplay = `#!/bin/bash
set -eu
while [[ $# -gt 0 ]]; do
	case "$1" in
		-emulator) emulator=$2 ;;
		-emulator-cover-dir) export GOCOVERDIR=$2 ;;
		-mode) [[ $2 == training ]] ;;
		-corpus-commit) [[ $2 =~ ^[0-9a-f]{40}$ ]] ;;
		-scenarios) [[ $2 == */base-tree/corpus/scenarios ]] ;;
		-recordings) [[ $2 == */base-tree/corpus/recordings ]] ;;
		-issues) issues=$2; [[ $2 == */before/issues || $2 == */after/issues ]] ;;
		-steps-out) steps=$2 ;;
		-out) metrics=$2 ;;
		-emulator-arg) emu_args+=("$2") ;;
	esac
	shift 2
done
status=$("$emulator" "${emu_args[@]}" -fixture-status)
if [[ $status == true ]]; then
	result=match
	report='{"mode":"training","scenarios":1,"tickets":{"open":0,"stale":["` + testTicketKey + `"]},"tool_errors":[]}'
else
	result=mismatch
	report='{"mode":"training","scenarios":1,"tickets":{"open":1,"stale":[]},"tool_errors":[]}'
	mkdir -p "$issues/open"
	printf -- '---\nkey: "%s"\norigin: recording-diff\nscenarios:\n  - {name: %s, step: fetch}\n---\nfixture issue\n' \
		'` + testTicketKey + `' '` + testScenario + `' > "$issues/open/` + testTicketName + `"
fi
outcome=$([[ $result == match ]] && echo same || echo different)
printf '[{"scenario":"` + testScenario + `","step":"fetch","rpc":"GetSecret","result":"%s","outcome":"%s"}]\n' "$result" "$outcome" > "$steps"
printf '%s\n' "$report" > "$metrics"
`

func TestRunTicketReplayOutcome(t *testing.T) {
	saved := replayTimeout
	replayTimeout = 300 * time.Millisecond
	t.Cleanup(func() { replayTimeout = saved })
	work := t.TempDir()
	input := ticketInput{baseTree: t.TempDir()}
	for _, tc := range []struct {
		name, script string
		failed, err  bool
	}{
		{"success", "exit 0", false, false},
		{"tool errors", "exit 2", true, false},
		{"timeout", "trap '' TERM\nsleep 30", true, false},
		{"missing binary", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := options{work: work, runner: "direct"}
			opt.replay = filepath.Join(t.TempDir(), "replay")
			if tc.script != "" {
				writeTestFile(t, opt.replay, "#!/bin/bash\n"+tc.script+"\n", 0o755)
			}
			start := time.Now()
			failed, err := runTicketReplay(t.Context(), opt, input, filepath.Join(work, "after"))
			if failed != tc.failed || (err != nil) != tc.err || time.Since(start) > 10*time.Second {
				t.Fatalf("failed %t, error %v after %v", failed, err, time.Since(start))
			}
		})
	}
}

func TestRunTicketGateDiagnostics(t *testing.T) {
	const generic = "ticket gate failed to run"
	for _, tc := range []struct {
		name, script, want string
	}{
		{"not reproduced", "echo '" + gatemsg.NotReproduced + "' >&2\nexit 2", "ticket gate failed: " + gatemsg.NotReproduced},
		{"base disagrees", "echo '" + gatemsg.BaseDisagrees + "' >&2\nexit 2", "ticket gate failed: " + gatemsg.BaseDisagrees},
		{"tool error", "echo '" + gatemsg.ToolError + "' >&2\nexit 2", "ticket gate failed: " + gatemsg.ToolError},
		{"usage", "echo '" + gatemsg.Usage + "' >&2\nexit 1", "ticket gate failed: " + gatemsg.Usage},
		{"not open", "echo '" + gatemsg.NotOpen + "' >&2\nexit 1", "ticket gate failed: " + gatemsg.NotOpen},
		{"unknown line", "echo 'private fixture text' >&2\nexit 2", generic},
		{"known line with suffix", "echo '" + gatemsg.ToolError + ": private fixture text' >&2\nexit 2", generic},
		{"known line twice", "echo '" + gatemsg.ToolError + "' >&2\necho '" + gatemsg.ToolError + "' >&2\nexit 2", generic},
		{"oversized output", "head -c 100000 /dev/zero | tr '\\0' x >&2\nexit 2", generic},
		{"no output", "exit 2", generic},
		{"missing binary", "", generic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := options{work: t.TempDir()}
			opt.gate = filepath.Join(t.TempDir(), "gate")
			if tc.script != "" {
				writeTestFile(t, opt.gate, "#!/bin/bash\n"+tc.script+"\n", 0o755)
			}
			var out record.CheckResult
			code, err := runTicketGate(t.Context(), opt, t.TempDir(), ticketInput{baseTree: t.TempDir()}, "before", "after", "metrics", &out)
			if code != 2 || err == nil || err.Error() != tc.want || strings.Contains(err.Error(), "private fixture text") {
				t.Fatalf("exit %d, error %v, want %q", code, err, tc.want)
			}
		})
	}
}

func TestTicketWorkIDFormat(t *testing.T) {
	o := ticketOptions{manifest: "m", replay: "r", gate: "g", covercheck: "c", policy: "p", now: "2000-01-01T00:00:00Z"}
	for id, want := range map[string]bool{"p0-20000101T000000Z-0123abcd": true, "test-run": false, "p0-20000101T000000Z-0123ABCD": false} {
		o.workID = id
		if got := o.valid("direct"); got != want {
			t.Errorf("valid(%q) = %t", id, got)
		}
	}
}

func TestRunTicketReplayDockerCoverageArgs(t *testing.T) {
	work := t.TempDir()
	opt := options{work: work, runner: "docker", image: "fixture-image"}
	opt.replay, opt.emubox = filepath.Join(work, "replay"), "/tools/emubox"
	opt.socketRoot, opt.emulatorLabel = "/tmp/socket-root", "test-label"
	writeTestFile(t, opt.replay, "#!/bin/bash\nprintf '%s\\n' \"$@\" > args\n", 0o755)
	after := filepath.Join(work, "after")
	failed, err := runTicketReplay(t.Context(), opt, ticketInput{baseTree: work}, after)
	if failed || err != nil {
		t.Fatalf("failed %t, error %v", failed, err)
	}
	args := strings.Split(strings.TrimSpace(string(readTestFile(t, filepath.Join(work, "args")))), "\n")
	i := slices.Index(args, "-socket-root")
	want := []string{"-socket-root", "-emulator-arg", opt.socketRoot, "-emulator-arg", "-cover-dir",
		"-emulator-arg", after + "-cover", "-emulator-arg", "--", "-emulator", opt.emubox}
	if i < 0 || len(args)-i < len(want) || !slices.Equal(args[i:i+len(want)], want) || slices.Contains(args, "-emulator-cover-dir") {
		t.Fatalf("replay args = %q", args)
	}
}
