package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sm "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/toshi0607/agent-factory/internal/recording"
)

const methodPrefix = "google.cloud.secretmanager.v1.SecretManagerService/"

type secretServer struct {
	sm.UnimplementedSecretManagerServiceServer
	get    func(*sm.GetSecretRequest) (*sm.Secret, error)
	update func(*sm.UpdateSecretRequest) (*sm.Secret, error)
	delete func(*sm.DeleteSecretRequest) (*emptypb.Empty, error)
	list   func(*sm.ListSecretsRequest) (*sm.ListSecretsResponse, error)
}

func (s secretServer) GetSecret(ctx context.Context, req *sm.GetSecretRequest) (*sm.Secret, error) {
	if s.get == nil {
		return s.UnimplementedSecretManagerServiceServer.GetSecret(ctx, req)
	}
	return s.get(req)
}

func (s secretServer) UpdateSecret(ctx context.Context, req *sm.UpdateSecretRequest) (*sm.Secret, error) {
	if s.update == nil {
		return s.UnimplementedSecretManagerServiceServer.UpdateSecret(ctx, req)
	}
	return s.update(req)
}

func (s secretServer) DeleteSecret(ctx context.Context, req *sm.DeleteSecretRequest) (*emptypb.Empty, error) {
	if s.delete == nil {
		return s.UnimplementedSecretManagerServiceServer.DeleteSecret(ctx, req)
	}
	return s.delete(req)
}

func (s secretServer) ListSecrets(ctx context.Context, req *sm.ListSecretsRequest) (*sm.ListSecretsResponse, error) {
	if s.list == nil {
		return s.UnimplementedSecretManagerServiceServer.ListSecrets(ctx, req)
	}
	return s.list(req)
}

func serve(t *testing.T, server sm.SecretManagerServiceServer) (*grpc.ClientConn, func() error, error) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	sm.RegisterSecretManagerServiceServer(g, server)
	go g.Serve(lis)
	conn, err := newEmulatorClient("bufconn", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}))
	if err != nil {
		g.Stop()
		return nil, nil, err
	}
	return conn, func() error {
		g.Stop()
		return conn.Close()
	}, nil
}

type fixture struct {
	scenarios, recordings, issues string
}

func newFixture(t *testing.T) fixture {
	return fixture{t.TempDir(), t.TempDir(), t.TempDir()}
}

func (f fixture) args(mode string, extra ...string) []string {
	args := []string{
		"-scenarios", f.scenarios, "-recordings", f.recordings, "-policy", "../corpus/testdata/policy.yaml",
		"-emulator", "fake-emulator", "-mode", mode,
	}
	return append(args, extra...)
}

func (f fixture) add(t *testing.T, slug, rpc, steps string, badHash bool, baseline ...recording.Step) {
	t.Helper()
	name := "secretmanager/" + slug
	scenario := fmt.Sprintf("name: %s\nrpc_under_test: %s\ncost: free\n%s", name, rpc, steps)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(scenario)))
	if badHash {
		hash = strings.Repeat("0", 64)
	}
	writeFile(t, filepath.Join(f.scenarios, name+".yaml"), scenario)
	var out bytes.Buffer
	writer, err := recording.NewWriter(&out, recording.Header{
		Scenario: name, ScenarioSHA256: hash, RecordedAt: time.Unix(1, 0), Pass: 1, Modules: map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range baseline {
		if err := writer.WriteStep(step); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(f.recordings, name+".jsonl"), out.String())
}

func writeFile(t *testing.T, file, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func result(id, method, response string) recording.Step {
	return recording.Step{
		ID: id, RPC: methodPrefix + method,
		Request: json.RawMessage("{}"), Response: json.RawMessage(response),
	}
}

func failure(id, method, code, message string) recording.Step {
	return recording.Step{
		ID: id, RPC: methodPrefix + method, Request: json.RawMessage("{}"),
		Error: &recording.RPCError{Code: code, Message: message},
	}
}

const getScenario = `steps:
  - id: fetch
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-%[1]s-a'}
cleanup: []
`

const chainScenario = `steps:
  - id: fetch
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-%[1]s-a'}
  - id: update
    rpc: google.cloud.secretmanager.v1.SecretManagerService/UpdateSecret
    request:
      secret:
        name: 'projects/${PROJECT}/secrets/${RUN}-%[1]s-a'
        etag: '${steps.fetch.response.etag}'
        labels: {member: '${TEST_MEMBER}'}
cleanup:
  - id: delete
    rpc: google.cloud.secretmanager.v1.SecretManagerService/DeleteSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-%[1]s-a'}
`

func TestReplayMatchAndHoldout(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		toFile     bool
	}{
		{name: "training", mode: "training"},
		{name: "holdout stdout", mode: "holdout"},
		{name: "holdout file", mode: "holdout", toFile: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			f := newFixture(t)
			const slug = "fully-matching"
			cleanup := failure("delete", "DeleteSecret", "NOT_FOUND", "recorded cleanup differs")
			cleanup.Cleanup = true
			f.add(t, slug, "UpdateSecret", fmt.Sprintf(chainScenario, slug), false,
				cleanup, result("update", "UpdateSecret", `{"etag":"recorded-etag"}`),
				result("fetch", "GetSecret", `{"etag":"recorded-etag"}`))
			name := "projects/" + recording.ExampleProject + "/secrets/" + recording.ExampleRun + "-" + slug + "-a"
			// A malformed extra scenario must not affect replay of the selected recordings.
			writeFile(t, filepath.Join(f.scenarios, "secretmanager/unselected.yaml"), "not a scenario")
			calls := make(chan string, 3)
			start := func(binary string, args ...string) (*grpc.ClientConn, func() error, error) {
				if binary != "fake-emulator" {
					t.Fatalf("emulator binary = %q", binary)
				}
				if !slices.Equal(args, []string{"-fixture", "one value"}) {
					t.Fatalf("emulator args = %q", args)
				}
				return serve(t, secretServer{
					get: func(req *sm.GetSecretRequest) (*sm.Secret, error) {
						calls <- "fetch"
						if req.Name != name {
							return nil, status.Error(codes.InvalidArgument, "wrong name")
						}
						return &sm.Secret{Etag: "new-etag"}, nil
					},
					update: func(req *sm.UpdateSecretRequest) (*sm.Secret, error) {
						calls <- "update"
						secret := req.GetSecret()
						if secret.GetEtag() != "new-etag" || secret.GetName() != name ||
							secret.GetLabels()["member"] != recording.ExampleTestMember {
							return nil, status.Error(codes.InvalidArgument, "wrong template substitutions")
						}
						return &sm.Secret{Etag: secret.Etag}, nil
					},
					delete: func(req *sm.DeleteSecretRequest) (*emptypb.Empty, error) {
						calls <- "delete:" + req.Name
						return &emptypb.Empty{}, nil
					},
				})
			}
			args := f.args(tc.mode, "-emulator-arg=-fixture", "-emulator-arg=one value")
			out := filepath.Join(t.TempDir(), "metrics.json")
			if tc.toFile {
				args = append(args, "-out", out)
			}
			if code := runWithStarter(args, &stdout, &stderr, start); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
			}
			close(calls)
			var gotCalls []string
			for call := range calls {
				gotCalls = append(gotCalls, call)
			}
			if !slices.Equal(gotCalls, []string{"fetch", "update", "delete:" + name}) {
				t.Fatalf("calls = %v", gotCalls)
			}
			switch {
			case tc.mode == "training":
				want := `{"mode":"training","scenarios":1,"steps":2,"matching_steps":2,"match_rate":1,"pending_steps":0,"per_rpc":{"UpdateSecret":{"steps":2,"matching_steps":2}},"tickets":{"open":0,"by_kind":{},"stale":[]},"tool_errors":[]}` + "\n"
				if got := stdout.String(); got != want {
					t.Fatalf("training output = %s", got)
				}
			default:
				want := `{"mode":"holdout","scenarios":1,"steps":2,"matching_steps":2,"match_rate":1,"pending_steps":0}` + "\n"
				got := stdout.String()
				if tc.toFile {
					if got != "" {
						t.Fatalf("stdout = %q", got)
					}
					got = readFile(t, out)
				}
				if got != want {
					t.Fatalf("holdout output = %q", got)
				}
			}
		})
	}
}

func TestReplayTickets(t *testing.T) {
	f := newFixture(t)
	const listScenario = `steps:
  - id: list
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}'}
cleanup: []
`
	// Names with a common prefix sort differently if the .jsonl extension is included.
	for _, tc := range []struct{ slug, label string }{{"alpha-more", "second"}, {"alpha", "first"}} {
		f.add(t, tc.slug, "ListSecrets", listScenario, false, result("list", "ListSecrets",
			fmt.Sprintf(`{"secrets":[{"labels":{"a.b]\"":"%s","other":"same"}}]}`, tc.label)))
	}
	const unimplemented = `steps:
  - id: fetch
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-zulu-a'}
  - id: later
    rpc: google.cloud.secretmanager.v1.SecretManagerService/DeleteSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-zulu-b'}
cleanup:
  - id: delete
    rpc: google.cloud.secretmanager.v1.SecretManagerService/DeleteSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-zulu-a'}
`
	cleanup := result("delete", "DeleteSecret", "{}")
	cleanup.Cleanup = true
	f.add(t, "zulu", "GetSecret", unimplemented, false,
		result("fetch", "GetSecret", "{}"), result("later", "DeleteSecret", "{}"), cleanup)
	staleKey := "secretmanager|UpdateSecret|OK->UNIMPLEMENTED|"
	writeFile(t, filepath.Join(f.issues, "open", "older.md"), "---\r\nkey: \""+staleKey+"\"\r\n---\r\n")
	closed := filepath.Join(f.issues, "closed", "untouched.md")
	writeFile(t, closed, "closed content")
	keyUnimplemented := "secretmanager|GetSecret|OK->UNIMPLEMENTED|"
	keyMismatch := "secretmanager|ListSecrets|OK->OK|secrets[].labels[]"
	keyExtra := "secretmanager|ListSecrets|OK->OK|secrets[]"
	var previous map[string]string
	for run := range 2 {
		var stdout, stderr bytes.Buffer
		calls := make(chan string, 4)
		started, stopped := 0, 0
		start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
			started++
			conn, stop, err := serve(t, secretServer{
				list: func(req *sm.ListSecretsRequest) (*sm.ListSecretsResponse, error) {
					calls <- req.Parent
					return &sm.ListSecretsResponse{Secrets: []*sm.Secret{
						{Labels: map[string]string{`a.b]"`: "changed", "other": "also changed"}},
						{Name: "extra", Etag: fmt.Sprintf("volatile-%d", run)},
					}}, nil
				},
				delete: func(req *sm.DeleteSecretRequest) (*emptypb.Empty, error) {
					calls <- req.Name[len(req.Name)-1:]
					return nil, status.Error(codes.NotFound, "diff ignored")
				},
			})
			if err != nil {
				return nil, nil, err
			}
			return conn, func() error { stopped++; return stop() }, nil
		}
		args := f.args("training", "-issues", f.issues, "-corpus-commit", "abc123",
			"-steps-out", filepath.Join(t.TempDir(), "steps.json"))
		if code := runWithStarter(args, &stdout, &stderr, start); code != 0 || stderr.Len() != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
		}

		var metrics trainingMetrics
		if err := json.Unmarshal(stdout.Bytes(), &metrics); err != nil {
			t.Fatal(err)
		}
		wantOpened := []string{keyUnimplemented, keyMismatch, keyExtra}
		slices.Sort(wantOpened)
		if run != 0 {
			wantOpened = nil
		}
		if !slices.Equal(metrics.Tickets.Opened, wantOpened) {
			t.Fatalf("opened keys = %q, want %q", metrics.Tickets.Opened, wantOpened)
		}
		if metrics.Scenarios != 3 || metrics.Steps != 4 || metrics.MatchingSteps != 0 || metrics.PendingSteps != 1 ||
			metrics.MatchRate != 0 || metrics.PerRPC["GetSecret"] != (rpcMetrics{Steps: 2}) ||
			metrics.PerRPC["ListSecrets"] != (rpcMetrics{Steps: 2}) || metrics.Tickets.Open != 3 ||
			!reflect.DeepEqual(metrics.Tickets.ByKind, map[string]int{"unimplemented": 1, "field-mismatch": 1, "field-extra": 1}) ||
			!slices.Equal(metrics.Tickets.Stale, []string{staleKey}) {
			t.Fatalf("unexpected metrics: %s", &stdout)
		}
		close(calls)
		var gotCalls []string
		for call := range calls {
			gotCalls = append(gotCalls, call)
		}
		parent := "projects/" + recording.ExampleProject
		if started != 3 || stopped != 3 || !slices.Equal(gotCalls, []string{parent, parent, "b", "a"}) {
			t.Fatalf("started=%d, stopped=%d, calls=%v", started, stopped, gotCalls)
		}

		unimplementedTicket := ticketFile(t, f.issues, "get-secret", keyUnimplemented)
		mismatchTicket := ticketFile(t, f.issues, "list-secrets", keyMismatch)
		extraTicket := ticketFile(t, f.issues, "list-secrets", keyExtra)
		if !strings.Contains(unimplementedTicket, "kind: unimplemented\n") ||
			!strings.Contains(unimplementedTicket, "## Baseline\nOK\n## Emulator\n{\"code\":\"UNIMPLEMENTED\"") {
			t.Fatalf("unimplemented ticket:\n%s", unimplementedTicket)
		}
		wantScenarios := "  - {name: secretmanager/alpha, step: list}\n  - {name: secretmanager/alpha-more, step: list}\n"
		if !strings.Contains(mismatchTicket, wantScenarios) ||
			!strings.Contains(mismatchTicket, "path: \"secrets[].labels[]\"\ncorpus_commit: \"abc123\"\n") ||
			!strings.Contains(mismatchTicket, "## Baseline\n\"first\"\n## Emulator\n\"changed\"\n") {
			t.Fatalf("field mismatch ticket:\n%s", mismatchTicket)
		}
		if !strings.Contains(extraTicket, "## Emulator\n{\"name\":\"extra\"}\n") {
			t.Fatalf("field-extra ticket:\n%s", extraTicket)
		}
		current := map[string]string{keyUnimplemented: unimplementedTicket, keyMismatch: mismatchTicket, keyExtra: extraTicket}
		if previous != nil && !reflect.DeepEqual(previous, current) {
			t.Fatalf("ticket bytes changed:\n%v\n%v", previous, current)
		}
		previous = current
		if run == 0 {
			file := ticketPath(f.issues, "list-secrets", keyMismatch)
			writeFile(t, file, mismatchTicket+"old content\n")
		}
	}
	if got := readFile(t, closed); got != "closed content" {
		t.Fatalf("closed file = %q", got)
	}
	readFile(t, filepath.Join(f.issues, "open", "older.md"))
}

func ticketFile(t *testing.T, dir, rpc, key string) string {
	t.Helper()
	content := readFile(t, ticketPath(dir, rpc, key))
	if !strings.HasPrefix(content, "---\nkey: "+fmt.Sprintf("%q", key)+"\norigin: recording-diff\n") {
		t.Fatalf("bad ticket front matter: %s", content)
	}
	return content
}

func ticketPath(dir, rpc, key string) string {
	hash := sha256.Sum256([]byte(key))
	return filepath.Join(dir, "open", fmt.Sprintf("secretmanager-%s-%x.md", rpc, hash[:5]))
}

func TestReplayToolErrors(t *testing.T) {
	for _, mode := range []string{"training", "holdout"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			for _, slug := range []string{"broken-hash", "good-hash"} {
				f.add(t, slug, "GetSecret", fmt.Sprintf(getScenario, slug), slug == "broken-hash",
					result("fetch", "GetSecret", "{}"))
			}
			var starts int
			start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
				starts++
				return serve(t, secretServer{get: func(*sm.GetSecretRequest) (*sm.Secret, error) {
					return &sm.Secret{}, nil
				}})
			}
			var stdout, stderr bytes.Buffer
			if code := runWithStarter(f.args(mode), &stdout, &stderr, start); code != 2 || starts != 1 {
				t.Fatalf("exit %d, starts %d, stdout %q, stderr %q", code, starts, &stdout, &stderr)
			}
			if mode == "holdout" {
				want := `{"mode":"holdout","scenarios":1,"steps":1,"matching_steps":1,"match_rate":1,"pending_steps":0}` + "\n"
				if stdout.String() != want || stderr.String() != "tool errors: 1\n" {
					t.Fatalf("stdout %q, stderr %q", &stdout, &stderr)
				}
			} else if !strings.Contains(stdout.String(), `"tool_errors":["secretmanager/broken-hash: scenario_sha256 mismatch"]`) {
				t.Fatalf("training report = %s", &stdout)
			}
		})
	}
}

func TestReplayRPCOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		want     string
		baseline recording.Step
		get      func(*sm.GetSecretRequest) (*sm.Secret, error)
	}{
		{
			name:     "transport unavailable",
			want:     "emulator transport failed",
			baseline: result("fetch", "GetSecret", "{}"),
		},
		{
			name:     "server unavailable",
			want:     "server unavailable",
			baseline: failure("fetch", "GetSecret", "UNAVAILABLE", "baseline unavailable"),
			get: func(*sm.GetSecretRequest) (*sm.Secret, error) {
				st, err := status.New(codes.Unavailable, "server unavailable").WithDetails(&errdetails.ErrorInfo{Reason: "EXAMPLE"})
				if err != nil {
					return nil, err
				}
				return nil, st.Err()
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.add(t, "outcomes", "GetSecret", fmt.Sprintf(getScenario, "outcomes"), false, tc.baseline)
			start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
				if tc.get != nil {
					return serve(t, secretServer{get: tc.get})
				}
				conn, err := newEmulatorClient("bufconn", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
					return nil, errors.New("unstable transport detail")
				}))
				if err != nil {
					return nil, nil, err
				}
				return conn, conn.Close, nil
			}
			var stdout, stderr bytes.Buffer
			if code := runWithStarter(f.args("training", "-issues", f.issues), &stdout, &stderr, start); code != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
			}
			outcome, kind := "OK", "code-mismatch"
			if tc.get != nil {
				outcome, kind = "UNAVAILABLE", "message-mismatch"
			}
			content := ticketFile(t, f.issues, "get-secret", "secretmanager|GetSecret|"+outcome+"->UNAVAILABLE|")
			if !strings.Contains(content, "kind: "+kind+"\n") ||
				!strings.Contains(content, `"message":"`+tc.want+`"`) ||
				!strings.Contains(content, "corpus_commit: \"unknown\"\n") ||
				(tc.get != nil && !strings.Contains(content, `"reason":"EXAMPLE"`)) {
				t.Fatalf("unexpected ticket: %s", content)
			}
		})
	}
}

func TestReplayUnresolvedVariables(t *testing.T) {
	for _, baselineSkipped := range []bool{true, false} {
		name := "outcome mismatch"
		if baselineSkipped {
			name = "both skipped"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			const slug = "unresolved"
			update := result("update", "UpdateSecret", "{}")
			if baselineSkipped {
				update = recording.Step{
					ID: "update", RPC: methodPrefix + "UpdateSecret", Skipped: "unresolved: steps.fetch.response.etag",
				}
			}
			cleanup := result("delete", "DeleteSecret", "{}")
			cleanup.Cleanup = true
			f.add(t, slug, "UpdateSecret", fmt.Sprintf(chainScenario, slug), false,
				result("fetch", "GetSecret", "{}"), update, cleanup)
			start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
				return serve(t, secretServer{get: func(*sm.GetSecretRequest) (*sm.Secret, error) {
					return &sm.Secret{}, nil
				}})
			}
			var stdout, stderr bytes.Buffer
			if code := runWithStarter(f.args("training", "-issues", f.issues), &stdout, &stderr, start); code != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
			}
			var metrics trainingMetrics
			if err := json.Unmarshal(stdout.Bytes(), &metrics); err != nil {
				t.Fatal(err)
			}
			if baselineSkipped {
				if metrics.MatchingSteps != 2 || metrics.Tickets.Open != 0 {
					t.Fatalf("metrics = %s", &stdout)
				}
				return
			}
			if metrics.MatchingSteps != 1 || metrics.MatchRate != 0.5 || metrics.Tickets.Open != 1 {
				t.Fatalf("metrics = %s", &stdout)
			}
			ticketFile(t, f.issues, "update-secret", "secretmanager|UpdateSecret|OK->SKIPPED|")

			stdout.Reset()
			if code := runWithStarter(f.args("holdout"), &stdout, &stderr, start); code != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
			}
			want := `{"mode":"holdout","scenarios":1,"steps":2,"matching_steps":1,"match_rate":0.5,"pending_steps":0}` + "\n"
			if stdout.String() != want || stderr.Len() != 0 {
				t.Fatalf("stdout %q, stderr %q", &stdout, &stderr)
			}
		})
	}
}

func TestReplayRejectsIssuesInHoldout(t *testing.T) {
	f := newFixture(t)
	for _, value := range []string{f.issues, ""} {
		var stdout, stderr bytes.Buffer
		if code := run(f.args("holdout", "-issues", value), &stdout, &stderr); code != 1 ||
			stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "usage: replay") {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
		}
	}
}

func TestReplayMalformedOpenTicket(t *testing.T) {
	f := newFixture(t)
	writeFile(t, filepath.Join(f.issues, "open", "bad.md"), "---\nkind: opaque\n---\n")
	var stdout, stderr bytes.Buffer
	if code := run(f.args("training", "-issues", f.issues), &stdout, &stderr); code != 2 ||
		!strings.Contains(stdout.String(), "ticket front matter has no key") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
}

func TestReplayOpaqueTicket(t *testing.T) {
	f := newFixture(t)
	const slug = "opaque"
	cleanup := result("delete", "DeleteSecret", "{}")
	cleanup.Cleanup = true
	f.add(t, slug, "UpdateSecret", fmt.Sprintf(chainScenario, slug), false,
		result("fetch", "GetSecret", `{"etag":"recorded"}`),
		result("update", "UpdateSecret", `{"etag":"recorded"}`), cleanup)
	start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
		return serve(t, secretServer{
			get: func(*sm.GetSecretRequest) (*sm.Secret, error) {
				return &sm.Secret{Etag: "initial-opaque"}, nil
			},
			update: func(*sm.UpdateSecretRequest) (*sm.Secret, error) {
				return &sm.Secret{Etag: "changed-opaque"}, nil
			},
		})
	}
	var stdout, stderr bytes.Buffer
	if code := runWithStarter(f.args("training", "-issues", f.issues), &stdout, &stderr, start); code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
	content := ticketFile(t, f.issues, "update-secret", "secretmanager|UpdateSecret|OK->OK|etag")
	if !strings.Contains(content, "kind: opaque\n") ||
		!strings.Contains(content, "The opaque field violated its equivalence rule.\n") ||
		strings.Contains(content, "changed-opaque") {
		t.Fatalf("unexpected opaque ticket: %s", content)
	}
}

func TestReplayRejectsCoverageDirectory(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct{ mode, dir string }{
		{"holdout", t.TempDir()}, {"holdout", ""}, {"training", "relative"}, {"training", ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(f.args(tc.mode, "-emulator-cover-dir", tc.dir), &stdout, &stderr); code != 1 ||
			stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "usage: replay") {
			t.Errorf("%s with %q: exit %d, stdout %q, stderr %q", tc.mode, tc.dir, code, &stdout, &stderr)
		}
	}
}
