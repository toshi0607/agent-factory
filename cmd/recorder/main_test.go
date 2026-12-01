package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/iam/apiv1/iampb"
	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/toshi0607/agent-factory/internal/clientisolation"
	"github.com/toshi0607/agent-factory/internal/recording"
)

const (
	testProject = "recording-test-project"
	testNumber  = "876543210"
	testMember  = "tester@example.invalid"
	testAccount = "recorder-test@example.invalid"
	testRun     = "rabcd1234567"
	testParent  = "projects/" + testProject
)

type fakeGateway struct {
	smpb.UnimplementedSecretManagerServiceServer
	get    func(*smpb.GetSecretRequest) (*smpb.Secret, error)
	update func(*smpb.UpdateSecretRequest) (*smpb.Secret, error)
	list   func(*smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error)
	delete func(*smpb.DeleteSecretRequest) (*emptypb.Empty, error)
}

func (g *fakeGateway) GetSecret(_ context.Context, req *smpb.GetSecretRequest) (*smpb.Secret, error) {
	if g.get != nil {
		return g.get(req)
	}
	return &smpb.Secret{Name: req.Name}, nil
}

func (g *fakeGateway) UpdateSecret(_ context.Context, req *smpb.UpdateSecretRequest) (*smpb.Secret, error) {
	return g.update(req)
}

func (g *fakeGateway) ListSecrets(_ context.Context, req *smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
	if g.list != nil {
		return g.list(req)
	}
	return new(smpb.ListSecretsResponse), nil
}

func (g *fakeGateway) DeleteSecret(_ context.Context, req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
	if g.delete != nil {
		return g.delete(req)
	}
	return new(emptypb.Empty), nil
}

func (g *fakeGateway) GetIamPolicy(context.Context, *iampb.GetIamPolicyRequest) (*iampb.Policy, error) {
	number, _ := strconv.Atoi(testNumber)
	return &iampb.Policy{Version: int32(number)}, nil
}

func recorderTest(t *testing.T, g *fakeGateway, files map[string]string, isolated bool) (report, int, string, []string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, strings.TrimPrefix(info.FullMethod, "/"+secretManagerService+"/"))
		return handler(ctx, req)
	}))
	smpb.RegisterSecretManagerServiceServer(server, g)
	go server.Serve(listener)
	t.Cleanup(server.Stop)

	scenarios, out := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(scenarios, "secretmanager"), 0o700); err != nil {
		t.Fatal(err)
	}
	for slug, body := range files {
		file := filepath.Join(scenarios, "secretmanager", slug+".yaml")
		if err := os.WriteFile(file, []byte("name: secretmanager/"+slug+"\ncost: free\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{
		"-addr", "passthrough:///fake-gateway", "-scenarios", scenarios, "-out", out,
		"-project", testProject, "-project-number", testNumber, "-run", testRun,
		"-test-member", testMember, "-recorder-account", testAccount, "-pass", "2", "-interval", "0s",
	}
	check := func(context.Context) clientisolation.Result {
		return clientisolation.Result{EnvAbsent: isolated, GatewayResolved: true, TCPBlocked: map[string]bool{
			"secretmanager.googleapis.com:443": true, "169.254.169.254:80": true, "1.1.1.1:443": true,
		}}
	}
	dial := grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) })
	var stdout bytes.Buffer
	exit := run(t.Context(), args, &stdout, io.Discard, check, "../../policy/google-cloud-emulator.yaml", dial)
	var report report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return report, exit, out, slices.Clone(calls)
}

func getScenario(slug string) string {
	return fmt.Sprintf(`rpc_under_test: GetSecret
steps:
  - id: get
    rpc: %s/GetSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-%s-a"}
cleanup:
  - id: cleanup
    rpc: %s/DeleteSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-%s-a"}
`, secretManagerService, slug, secretManagerService, slug)
}

func recordingPath(out, slug string) string {
	return filepath.Join(out, "secretmanager", slug+".jsonl")
}

func absent(t *testing.T, out, slug string) {
	t.Helper()
	if _, err := os.Stat(recordingPath(out, slug)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid recording was published: %v", err)
	}
}

func TestRecorderReferencesRedactionAndStatusDetails(t *testing.T) {
	body := fmt.Sprintf(`rpc_under_test: GetSecret
steps:
  - id: get
    rpc: %s/GetSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-example-a"}
  - id: update
    rpc: %s/UpdateSecret
    request:
      secret:
        name: "projects/${PROJECT}/secrets/${RUN}-example-a"
        labels: {source: "${steps.get.response.name}", member: "${TEST_MEMBER}"}
      updateMask: labels
  - id: unresolved
    rpc: %s/UpdateSecret
    request:
      secret:
        name: "projects/${PROJECT}/secrets/${RUN}-example-a"
        labels: {source: "${steps.update.response.name}"}
      updateMask: labels
cleanup:
  - id: cleanup
    rpc: %s/DeleteSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-example-a"}
`, secretManagerService, secretManagerService, secretManagerService, secretManagerService)
	g := &fakeGateway{update: func(req *smpb.UpdateSecretRequest) (*smpb.Secret, error) {
		labels := req.GetSecret().GetLabels()
		if labels["source"] != testParent+"/secrets/"+testRun+"-example-a" || labels["member"] != testMember {
			t.Errorf("step references not resolved: %v", labels)
		}
		s, err := status.New(codes.InvalidArgument, "number "+testNumber).WithDetails(&errdetails.ErrorInfo{
			Reason: "EXPECTED", Metadata: map[string]string{"account": testAccount},
		})
		if err != nil {
			t.Error(err)
			return nil, err
		}
		return nil, s.Err()
	}}
	result, exit, out, calls := recorderTest(t, g, map[string]string{"example": body}, true)
	if exit != 0 || result.Scenarios != 1 || result.Recorded != 1 || result.Incomplete || result.Residual != 0 ||
		result.Calls["sm-read"] != 2 || result.Calls["sm-write"] != 2 ||
		!slices.Equal(calls, []string{"GetSecret", "UpdateSecret", "DeleteSecret", "ListSecrets"}) {
		t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
	}
	data, err := os.ReadFile(recordingPath(out, "example"))
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range []string{testProject, testNumber, testMember, testAccount, testRun} {
		if bytes.Contains(data, []byte(original)) {
			t.Fatalf("original remained in recording: %s", original)
		}
	}
	reader, err := recording.NewReader(bytes.NewReader(data))
	if err != nil || reader.Header.Pass != 2 || reader.Header.Modules == nil {
		t.Fatalf("could not read recording header: %v", err)
	}
	var lines []recording.Step
	for {
		step, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, step)
	}
	if len(lines) != 4 || lines[0].Response == nil || lines[1].Error == nil || lines[1].Error.Code != "INVALID_ARGUMENT" ||
		lines[1].Error.Message != "number "+recording.ExampleProjectNumber ||
		len(lines[1].Error.Details) != 1 || !bytes.Contains(lines[1].Error.Details[0], []byte(recording.ExampleRecorder)) ||
		lines[2].Skipped != "unresolved: steps.update.response.name" || !lines[3].Cleanup {
		t.Fatalf("unexpected recorded steps: %+v", lines)
	}
}

func TestRecorderGatewayRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		code         codes.Code
		wantExit     int
	}{
		{"policy", "resource:name", codes.PermissionDenied, 0},
		{"budget", "job-budget:sm-read", codes.PermissionDenied, 1},
		{"gateway operational error", "credential", codes.Unavailable, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGateway{get: func(req *smpb.GetSecretRequest) (*smpb.Secret, error) {
				if strings.HasSuffix(req.Name, "-first-a") {
					return nil, status.Error(tc.code, "gateway refused: "+tc.reason)
				}
				return &smpb.Secret{Name: req.Name}, nil
			}}
			result, exit, out, calls := recorderTest(t, g, map[string]string{"second": getScenario("second"), "first": getScenario("first")}, true)
			if exit != tc.wantExit || result.Incomplete != (tc.wantExit != 0) || result.Recorded != 1-tc.wantExit ||
				!slices.Equal(result.Refused, []refusal{{"secretmanager/first", "get", tc.reason}}) {
				t.Fatalf("exit %d, report %+v", exit, result)
			}
			wantCalls := []string{"GetSecret", "DeleteSecret", "ListSecrets"}
			if tc.wantExit == 0 {
				wantCalls = append(wantCalls, wantCalls...)
			} else {
				absent(t, out, "second")
			}
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("gateway calls: %v, want %v", calls, wantCalls)
			}
			absent(t, out, "first")
		})
	}
}

func TestRecorderRejectsResidual(t *testing.T) {
	// Protojson represents the policy version as a number, which the string redactor leaves intact.
	body := fmt.Sprintf(`rpc_under_test: GetIamPolicy
steps:
  - id: get
    rpc: %s/GetIamPolicy
    request: {resource: "projects/${PROJECT}/secrets/${RUN}-residual-a"}
cleanup: []
`, secretManagerService)
	result, exit, out, calls := recorderTest(t, new(fakeGateway), map[string]string{"residual": body}, true)
	if exit != 1 || result.Residual != 1 || result.Recorded != 0 || !slices.Equal(calls, []string{"GetIamPolicy", "ListSecrets"}) {
		t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
	}
	absent(t, out, "residual")
}

func TestRecorderSweep(t *testing.T) {
	const leftover = "/secrets/" + testRun + "-leftover"
	for _, tc := range []struct {
		name                   string
		persistent, other      bool
		wantLists, wantDeleted int
	}{
		{name: "removed", wantLists: 3, wantDeleted: 1},
		{name: "still present", persistent: true, wantLists: 5},
		{name: "outside prefix", other: true, wantLists: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			present := true
			lists := 0
			g := &fakeGateway{
				list: func(req *smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
					lists++
					if req.Parent != testParent || req.Filter != "name:"+testRun+"-" || req.PageSize != 100 {
						t.Errorf("wrong sweep request: %v", req)
					}
					name := "projects/" + testNumber + leftover
					if tc.other {
						name = testParent + "/secrets/outside-prefix"
					}
					if present {
						return &smpb.ListSecretsResponse{Secrets: []*smpb.Secret{{Name: name}}}, nil
					}
					return new(smpb.ListSecretsResponse), nil
				},
				delete: func(req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
					if req.Name == testParent+leftover {
						if tc.persistent {
							return nil, status.Error(codes.FailedPrecondition, "still present")
						}
						present = false
					}
					if strings.HasSuffix(req.Name, "outside-prefix") {
						t.Error("sweep attempted to delete outside the run")
					}
					return new(emptypb.Empty), nil
				},
			}
			result, exit, out, calls := recorderTest(t, g, map[string]string{"first": getScenario("first"), "second": getScenario("second")}, true)
			failed := tc.persistent || tc.other
			if (exit == 1) != failed || result.Incomplete != failed || lists != tc.wantLists || result.Swept != tc.wantDeleted {
				t.Fatalf("exit %d, report %+v, lists %d, calls %v", exit, result, lists, calls)
			}
			if failed {
				if result.Recorded != 0 {
					t.Fatalf("recorder continued after a failed sweep: %+v", result)
				}
				absent(t, out, "first")
				absent(t, out, "second")
			}
		})
	}
}

func TestRecorderIsolationFailureSendsNothing(t *testing.T) {
	result, exit, out, calls := recorderTest(t, new(fakeGateway), map[string]string{"example": getScenario("example")}, false)
	if exit != 1 || !result.Incomplete || len(calls) != 0 {
		t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
	}
	absent(t, out, "example")
}
