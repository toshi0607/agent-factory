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
	"time"

	"cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"cloud.google.com/go/iam/apiv1/iampb"
	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/toshi0607/agent-factory/internal/clientisolation"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/recordservice"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const (
	secretManagerService = recordservice.SecretManager
	testProject          = "recording-test-project"
	testNumber           = "876543210"
	testMember           = "tester@example.invalid"
	testAccount          = "recorder-test@example.invalid"
	testRun              = "rabcd1234567"
	testParent           = "projects/" + testProject
)

type fakeGateway struct {
	smpb.UnimplementedSecretManagerServiceServer
	queues   fakeQueueGateway
	receiver fakeReceiver
	get      func(*smpb.GetSecretRequest) (*smpb.Secret, error)
	update   func(*smpb.UpdateSecretRequest) (*smpb.Secret, error)
	list     func(*smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error)
	delete   func(*smpb.DeleteSecretRequest) (*emptypb.Empty, error)
}

type fakeQueueGateway struct {
	cloudtaskspb.UnimplementedCloudTasksServer
	createQueue func(*cloudtaskspb.CreateQueueRequest) (*cloudtaskspb.Queue, error)
	createTask  func(*cloudtaskspb.CreateTaskRequest) (*cloudtaskspb.Task, error)
	listQueues  func(*cloudtaskspb.ListQueuesRequest) (*cloudtaskspb.ListQueuesResponse, error)
	deleteQueue func(*cloudtaskspb.DeleteQueueRequest) (*emptypb.Empty, error)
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

func (g *fakeQueueGateway) CreateQueue(_ context.Context, req *cloudtaskspb.CreateQueueRequest) (*cloudtaskspb.Queue, error) {
	return g.createQueue(req)
}

func (g *fakeQueueGateway) CreateTask(_ context.Context, req *cloudtaskspb.CreateTaskRequest) (*cloudtaskspb.Task, error) {
	return g.createTask(req)
}

func (g *fakeQueueGateway) ListQueues(_ context.Context, req *cloudtaskspb.ListQueuesRequest) (*cloudtaskspb.ListQueuesResponse, error) {
	return g.listQueues(req)
}

func (g *fakeQueueGateway) DeleteQueue(_ context.Context, req *cloudtaskspb.DeleteQueueRequest) (*emptypb.Empty, error) {
	return g.deleteQueue(req)
}

func recorderTest(t *testing.T, g *fakeGateway, files map[string]string, isolated bool) (report, int, string, []string) {
	t.Helper()
	return recorderRun(t, t.Context(), g, files, isolated, nil)
}

// recorderRun appends extra to the default flags, so later values override them.
func recorderRun(t *testing.T, ctx context.Context, g *fakeGateway, files map[string]string, isolated bool,
	options []grpc.DialOption, extra ...string,
) (report, int, string, []string) {
	t.Helper()
	return recorderRunStderr(t, ctx, io.Discard, g, files, isolated, options, extra...)
}

func recorderRunStderr(t *testing.T, ctx context.Context, stderr io.Writer, g *fakeGateway, files map[string]string, isolated bool,
	options []grpc.DialOption, extra ...string,
) (report, int, string, []string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		mu.Lock()
		calls = append(calls, filepath.Base(info.FullMethod))
		mu.Unlock()
		return handler(ctx, req)
	}))
	smpb.RegisterSecretManagerServiceServer(server, g)
	cloudtaskspb.RegisterCloudTasksServer(server, &g.queues)
	g.receiver.register(server)
	go server.Serve(listener)
	t.Cleanup(server.Stop)

	scenarios, out := t.TempDir(), t.TempDir()
	for slug, body := range files {
		name := slug
		if !strings.Contains(name, "/") {
			name = "secretmanager/" + name
		}
		file := filepath.Join(scenarios, name+".yaml")
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("name: "+name+"\ncost: free\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{
		"-addr", "passthrough:///fake-gateway", "-scenarios", scenarios, "-out", out,
		"-project", testProject, "-project-number", testNumber, "-run", testRun,
		"-test-member", testMember, "-recorder-account", testAccount, "-pass", "2", "-interval", "0s",
		"-reserved-read", "500", "-reserved-write", "500",
	}
	args = append(args, extra...)
	check := func(context.Context) clientisolation.Result {
		return clientisolation.Result{EnvAbsent: isolated, GatewayResolved: true, TCPBlocked: map[string]bool{
			"secretmanager.googleapis.com:443": true, "169.254.169.254:80": true, "1.1.1.1:443": true,
		}}
	}
	dial := grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) })
	var stdout bytes.Buffer
	exit := run(ctx, args, &stdout, stderr, check, "../../policy/google-cloud-emulator.yaml", append([]grpc.DialOption{dial}, options...)...)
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

func TestRecorderNamesFailedSweep(t *testing.T) {
	list := func(name string) func(*smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
		return func(*smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
			return &smpb.ListSecretsResponse{Secrets: []*smpb.Secret{{Name: name}}}, nil
		}
	}
	leftover := testParent + "/secrets/" + testRun + "-leftover"
	for _, tc := range []struct {
		stage string
		g     *fakeGateway
	}{
		{"sweep-list", &fakeGateway{list: func(*smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
			return nil, status.Error(codes.InvalidArgument, "bad "+testParent)
		}}},
		{"sweep-delete", &fakeGateway{list: list(leftover), delete: func(req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
			if req.Name == leftover {
				return nil, status.Error(codes.PermissionDenied, "gateway refused: resource:name")
			}
			return new(emptypb.Empty), nil
		}}},
		{"sweep-verify", &fakeGateway{list: list(leftover)}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			var stderr bytes.Buffer
			files := map[string]string{"first": getScenario("first"), "second": getScenario("second")}
			result, exit, _, _ := recorderRunStderr(t, t.Context(), &stderr, tc.g, files, true, nil)
			want := "recorder: stopping: " + tc.stage + " failed in scenario secretmanager/first\nrecorder: run incomplete\n"
			if exit != 1 || !result.Incomplete || stderr.String() != want {
				t.Fatalf("exit %d, stderr %q, want %q", exit, stderr.String(), want)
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

func TestRecorderTransientFailuresAbandonOnlyTheirScenario(t *testing.T) {
	for _, tc := range []struct {
		name, method, step, code string
		serverErr                error
		local, timeout           bool
		incomplete               bool
	}{
		{name: "unavailable", method: "GetSecret", step: "get", code: "UNAVAILABLE", serverErr: status.Error(codes.Unavailable, "backend")},
		{name: "deadline", method: "GetSecret", step: "get", code: "DEADLINE_EXCEEDED", serverErr: status.Error(codes.DeadlineExceeded, "backend")},
		{name: "quota", method: "GetSecret", step: "get", code: "RESOURCE_EXHAUSTED", serverErr: status.Error(codes.ResourceExhausted, "quota")},
		{name: "cancelled", method: "GetSecret", step: "get", code: "CANCELLED", serverErr: status.Error(codes.Canceled, "backend")},
		{name: "cleanup step", method: "DeleteSecret", step: "cleanup", code: "UNAVAILABLE", serverErr: status.Error(codes.Unavailable, "backend")},
		{name: "unauthenticated", method: "GetSecret", step: "get", code: "UNAUTHENTICATED", serverErr: status.Error(codes.Unauthenticated, "backend"), incomplete: true},
		{name: "internal", method: "GetSecret", step: "get", code: "INTERNAL", serverErr: status.Error(codes.Internal, "backend")},
		{name: "unknown", method: "GetSecret", step: "get", code: "UNKNOWN", serverErr: errors.New("backend")},
		{name: "local error without a server status", method: "GetSecret", step: "get", code: "INTERNAL", local: true, incomplete: true},
		{name: "recorder call timeout", method: "GetSecret", step: "get", code: "DEADLINE_EXCEEDED", timeout: true, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.timeout {
				previous := callLimit
				callLimit = 50 * time.Millisecond
				t.Cleanup(func() { callLimit = previous })
			}
			failFirst := func(name string) error {
				if !strings.HasSuffix(name, "-first-a") {
					return nil
				}
				if tc.timeout {
					// Outlast the client deadline.
					time.Sleep(300 * time.Millisecond)
				}
				return tc.serverErr
			}
			g := &fakeGateway{
				get: func(req *smpb.GetSecretRequest) (*smpb.Secret, error) {
					if tc.method == "GetSecret" {
						if err := failFirst(req.Name); err != nil {
							return nil, err
						}
					}
					return &smpb.Secret{Name: req.Name}, nil
				},
				delete: func(req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
					if tc.method == "DeleteSecret" {
						if err := failFirst(req.Name); err != nil {
							return nil, err
						}
					}
					return new(emptypb.Empty), nil
				},
			}
			var options []grpc.DialOption
			if tc.local {
				options = append(options, grpc.WithUnaryInterceptor(func(ctx context.Context, method string, req, reply any,
					cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption,
				) error {
					if get, ok := req.(interface{ ProtoReflect() protoreflect.Message }); ok && strings.HasSuffix(method, "/GetSecret") &&
						strings.HasSuffix(get.ProtoReflect().Get(get.ProtoReflect().Descriptor().Fields().ByName("name")).String(), "-first-a") {
						return status.Error(codes.Internal, "local failure")
					}
					return invoker(ctx, method, req, reply, cc, opts...)
				}))
			}
			files := map[string]string{"first": getScenario("first"), "second": getScenario("second")}
			result, exit, out, calls := recorderRun(t, t.Context(), g, files, true, options)
			want := []transient{{"secretmanager/first", tc.step, tc.code}}
			if (exit == 1) != tc.incomplete || result.Incomplete != tc.incomplete || result.Abandoned != 1 ||
				result.Recorded != 1 || !slices.Equal(result.Transient, want) ||
				len(result.Refused) != 0 || len(result.Invalid) != 0 {
				t.Fatalf("exit %d, report %+v", exit, result)
			}
			wantCalls := []string{"GetSecret", "DeleteSecret", "ListSecrets", "GetSecret", "DeleteSecret", "ListSecrets"}
			if tc.local {
				wantCalls = wantCalls[1:]
			}
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("gateway calls: %v, want %v", calls, wantCalls)
			}
			absent(t, out, "first")
			if _, err := os.Stat(recordingPath(out, "second")); err != nil {
				t.Fatalf("later scenario was not recorded: %v", err)
			}
		})
	}
}

func TestRecorderToleratesFewAbandonedScenarios(t *testing.T) {
	for _, tc := range []struct {
		abandoned, exit int
	}{{abandonedMinimum, 0}, {abandonedMinimum + 1, 1}} {
		t.Run(fmt.Sprint(tc.abandoned), func(t *testing.T) {
			// Both the step and its cleanup fail, which still counts as one scenario.
			quota := func(name string) error {
				if strings.Contains(name, "-quota-") {
					return status.Error(codes.ResourceExhausted, "quota")
				}
				return nil
			}
			g := &fakeGateway{
				get: func(req *smpb.GetSecretRequest) (*smpb.Secret, error) {
					return &smpb.Secret{Name: req.Name}, quota(req.Name)
				},
				delete: func(req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
					return new(emptypb.Empty), quota(req.Name)
				},
			}
			files := map[string]string{"stable": getScenario("stable")}
			for i := range tc.abandoned {
				slug := fmt.Sprintf("quota-%d", i)
				files[slug] = getScenario(slug)
			}
			result, exit, out, calls := recorderTest(t, g, files, true)
			if exit != tc.exit || result.Incomplete != (tc.exit != 0) || result.Abandoned != tc.abandoned ||
				len(result.Transient) != 2*tc.abandoned || result.Recorded != 1 || len(calls) != 3*len(files) {
				t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
			}
			for slug := range files {
				if slug != "stable" {
					absent(t, out, slug)
				}
			}
		})
	}
}

func TestRecorderCountsOnlyTheFirstFailureAsAbandoned(t *testing.T) {
	refused, quota := status.Error(codes.PermissionDenied, "gateway refused: resource:name"), status.Error(codes.ResourceExhausted, "quota")
	for _, tc := range []struct {
		name          string
		step, cleanup error
		abandoned     int
	}{
		{"refused, then transient cleanup", refused, quota, 0},
		{"transient, then refused cleanup", quota, refused, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGateway{
				get: func(req *smpb.GetSecretRequest) (*smpb.Secret, error) {
					if strings.HasSuffix(req.Name, "-first-a") {
						return nil, tc.step
					}
					return &smpb.Secret{Name: req.Name}, nil
				},
				delete: func(req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
					if strings.HasSuffix(req.Name, "-first-a") {
						return nil, tc.cleanup
					}
					return new(emptypb.Empty), nil
				},
			}
			result, exit, _, _ := recorderTest(t, g, map[string]string{"first": getScenario("first"), "second": getScenario("second")}, true)
			if exit != 0 || result.Recorded != 1 || result.Abandoned != tc.abandoned || len(result.Refused) != 1 || len(result.Transient) != 1 {
				t.Fatalf("exit %d, report %+v", exit, result)
			}
		})
	}
}

func TestRecorderWithoutRecordingsIsIncomplete(t *testing.T) {
	refuse := &fakeGateway{get: func(*smpb.GetSecretRequest) (*smpb.Secret, error) {
		return nil, status.Error(codes.PermissionDenied, "gateway refused: resource:name")
	}}
	for name, files := range map[string]map[string]string{
		"all refused": {"first": getScenario("first")}, "no scenarios": nil,
	} {
		t.Run(name, func(t *testing.T) {
			result, exit, _, _ := recorderTest(t, refuse, files, true)
			if exit != 1 || !result.Incomplete || result.Recorded != 0 || result.Abandoned != 0 {
				t.Fatalf("exit %d, report %+v", exit, result)
			}
		})
	}
}

func TestAbandonedTolerance(t *testing.T) {
	for scenarios, want := range map[int]int{0: 0, 1: 0, 3: 2, 4: 3, 199: 3, 200: 4, 293: 5} {
		if got := abandonedTolerance(scenarios); got != want {
			t.Errorf("abandonedTolerance(%d) = %d, want %d", scenarios, got, want)
		}
	}
}

func TestRecorderInvalidRequestInvalidatesOnlyItsScenario(t *testing.T) {
	// A field mask built from a resource name passes validation but cannot be decoded.
	body := fmt.Sprintf(`rpc_under_test: UpdateSecret
steps:
  - id: get
    rpc: %[1]s/GetSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-first-a"}
  - id: update
    rpc: %[1]s/UpdateSecret
    request:
      secret: {name: "projects/${PROJECT}/secrets/${RUN}-first-a"}
      updateMask: "${steps.get.response.name}"
cleanup:
  - id: cleanup
    rpc: %[1]s/DeleteSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-first-a"}
`, secretManagerService)
	g := &fakeGateway{update: func(*smpb.UpdateSecretRequest) (*smpb.Secret, error) {
		t.Error("an invalid request was sent")
		return nil, status.Error(codes.Internal, "unexpected")
	}}
	result, exit, out, calls := recorderTest(t, g, map[string]string{"first": body, "second": getScenario("second")}, true)
	if exit != 0 || result.Incomplete || result.Recorded != 1 ||
		!slices.Equal(result.Invalid, []refusal{{"secretmanager/first", "update", reasonRequest}}) {
		t.Fatalf("exit %d, report %+v", exit, result)
	}
	if want := []string{"GetSecret", "DeleteSecret", "ListSecrets", "GetSecret", "DeleteSecret", "ListSecrets"}; !slices.Equal(calls, want) {
		t.Fatalf("gateway calls: %v, want %v", calls, want)
	}
	absent(t, out, "first")
}

func TestRecorderStopsBeforeAnUnaffordableScenario(t *testing.T) {
	create := fmt.Sprintf(`rpc_under_test: CreateSecret
steps:
  - id: create
    rpc: %[1]s/CreateSecret
    request: {parent: "projects/${PROJECT}", secretId: "${RUN}-create-a", secret: {replication: {automatic: {}}}}
cleanup:
  - id: cleanup
    rpc: %[1]s/DeleteSecret
    request: {name: "projects/${PROJECT}/secrets/${RUN}-create-a"}
`, secretManagerService)
	for _, tc := range []struct {
		name, read, write string
		files             map[string]string
		recorded          int
		calls             []string
	}{
		// Each GetSecret scenario needs four reads (get and three sweep lists in reserve) and one write.
		{"reads exhausted", "5", "500", map[string]string{"first": getScenario("first"), "second": getScenario("second")},
			1, []string{"GetSecret", "DeleteSecret", "ListSecrets"}},
		{"enough reads", "6", "2", map[string]string{"first": getScenario("first"), "second": getScenario("second")},
			2, []string{"GetSecret", "DeleteSecret", "ListSecrets", "GetSecret", "DeleteSecret", "ListSecrets"}},
		// CreateSecret needs a sweep delete in reserve: create, cleanup, and sweep make three writes.
		{"sweep reserve for creates", "500", "2", map[string]string{"create": create}, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, exit, _, calls := recorderRun(t, t.Context(), new(fakeGateway), tc.files, true, nil,
				"-reserved-read", tc.read, "-reserved-write", tc.write)
			complete := tc.recorded == len(tc.files)
			if (exit == 0) != complete || result.Incomplete == complete || result.Recorded != tc.recorded || !slices.Equal(calls, tc.calls) {
				t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
			}
		})
	}
}

func TestAffordableReservesSweepLists(t *testing.T) {
	get := scenario.Scenario{Name: "secretmanager/get", Steps: []scenario.Step{{RPC: secretManagerService + "/GetSecret"}}}
	for _, tc := range []struct {
		repeatable bool
		reads      int
		want       bool
	}{
		// The get, a list before and after the sweep's deletes, and a repeat after cancellation.
		{true, 4, true}, {true, 3, false},
		{false, 3, true}, {false, 2, false},
	} {
		r := &recorder{reserved: map[string]int{"total": tc.reads}, result: report{Calls: map[string]int{}}}
		if got := r.affordable(get, tc.repeatable); got != tc.want {
			t.Errorf("affordable(repeatable=%v) with %d reads = %v, want %v", tc.repeatable, tc.reads, got, tc.want)
		}
	}
}

func TestRecorderCleansUpAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g := &fakeGateway{get: func(req *smpb.GetSecretRequest) (*smpb.Secret, error) {
		cancel()
		return &smpb.Secret{Name: req.Name}, nil
	}}
	var deleted []string
	g.delete = func(req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
		deleted = append(deleted, req.Name)
		return new(emptypb.Empty), nil
	}
	files := map[string]string{"first": getScenario("first"), "second": getScenario("second")}
	result, exit, out, calls := recorderRun(t, ctx, g, files, true, nil)
	if exit != 1 || !result.Incomplete || result.Recorded != 0 || len(result.Transient) != 0 {
		t.Fatalf("exit %d, report %+v", exit, result)
	}
	if want := []string{"GetSecret", "DeleteSecret", "ListSecrets"}; !slices.Equal(calls, want) {
		t.Fatalf("gateway calls: %v, want %v", calls, want)
	}
	if !slices.Equal(deleted, []string{testParent + "/secrets/" + testRun + "-first-a"}) {
		t.Fatalf("cleanup deleted %v", deleted)
	}
	absent(t, out, "first")
	absent(t, out, "second")
}

func TestRecorderRequiresReservations(t *testing.T) {
	for _, extra := range [][]string{{"-reserved-read", "0"}, {"-reserved-write", "0"}} {
		result, exit, _, calls := recorderRun(t, t.Context(), new(fakeGateway), map[string]string{"first": getScenario("first")}, true, nil, extra...)
		if exit != 1 || !result.Incomplete || len(calls) != 0 {
			t.Fatalf("%v: exit %d, report %+v, calls %v", extra, exit, result, calls)
		}
	}
}

func TestRecorderRepeatsSweepCancelledMidway(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lists := 0
	g := &fakeGateway{list: func(*smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
		if lists++; lists == 1 {
			cancel()
			// Let the client observe the cancellation before this response.
			time.Sleep(100 * time.Millisecond)
		}
		return new(smpb.ListSecretsResponse), nil
	}}
	result, exit, out, calls := recorderRun(t, ctx, g, map[string]string{"first": getScenario("first"), "second": getScenario("second")}, true, nil)
	// Every step and cleanup call of the first scenario finished before the cancellation.
	if exit != 1 || !result.Incomplete || result.Recorded != 1 {
		t.Fatalf("exit %d, report %+v", exit, result)
	}
	if want := []string{"GetSecret", "DeleteSecret", "ListSecrets", "ListSecrets"}; !slices.Equal(calls, want) {
		t.Fatalf("gateway calls: %v, want %v", calls, want)
	}
	absent(t, out, "second")
}

func TestRecorderCloudTasksCleanupAndSweep(t *testing.T) {
	const scenarioName = "cloudtasks/queue-case"
	const location = "/locations/example-region"
	const queuePath = location + "/queues/" + testRun + "-queue-case-a"
	const body = `rpc_under_test: CreateQueue
steps:
  - id: create
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: 'projects/${PROJECT}/locations/example-region'
      queue: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-queue-case-a'}
cleanup:
  - id: cleanup
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-queue-case-a'}
`
	for _, tc := range []struct {
		name, reserved string
		wantExit       int
	}{
		{"enough for paginated sweep", `{"reserved":{"tasks-read":3,"tasks-write":3}}`, 0},
		{"short on reads", `{"reserved":{"tasks-read":2,"tasks-write":3}}`, 1},
		{"short on writes", `{"reserved":{"tasks-read":3,"tasks-write":2,"sm-write":999}}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := testParent + queuePath
			created, deletes, lists := false, 0, 0
			g := &fakeGateway{queues: fakeQueueGateway{
				createQueue: func(req *cloudtaskspb.CreateQueueRequest) (*cloudtaskspb.Queue, error) {
					if req.GetQueue().GetName() != name || req.Parent != testParent+location {
						t.Errorf("unexpected create request %v", req)
					}
					created = true
					return req.Queue, nil
				},
				deleteQueue: func(req *cloudtaskspb.DeleteQueueRequest) (*emptypb.Empty, error) {
					if req.Name != name || !created {
						t.Errorf("unexpected delete request %v", req)
					}
					deletes++
					if deletes == 1 {
						return nil, status.Error(codes.FailedPrecondition, "cleanup failed")
					}
					created = false
					return new(emptypb.Empty), nil
				},
				listQueues: func(req *cloudtaskspb.ListQueuesRequest) (*cloudtaskspb.ListQueuesResponse, error) {
					lists++
					if req.Parent != testParent+location || req.Filter != "name:"+testRun+"-" || req.PageSize != 100 ||
						(req.PageToken == "next") != (lists == 2) {
						t.Errorf("unexpected list request %v", req)
					}
					if lists == 2 {
						return &cloudtaskspb.ListQueuesResponse{Queues: []*cloudtaskspb.Queue{{Name: "projects/" + testNumber + queuePath}}}, nil
					}
					res := &cloudtaskspb.ListQueuesResponse{Queues: []*cloudtaskspb.Queue{{Name: testParent + location + "/queues/unrelated-" + testRun + "-a"}}}
					if lists == 1 {
						res.NextPageToken = "next"
					}
					return res, nil
				},
			}}
			reservation := filepath.Join(t.TempDir(), "reservation.json")
			if err := os.WriteFile(reservation, []byte(tc.reserved), 0o600); err != nil {
				t.Fatal(err)
			}
			result, exit, out, calls := recorderRun(t, t.Context(), g, map[string]string{scenarioName: body}, true, nil, "-reservation", reservation)
			if exit != tc.wantExit || result.Incomplete != (exit != 0) {
				t.Fatalf("exit %d, report %+v", exit, result)
			}
			if exit != 0 {
				if len(calls) != 0 {
					t.Fatalf("sent %v before reserving the sweep", calls)
				}
				return
			}
			want := []string{"CreateQueue", "DeleteQueue", "ListQueues", "ListQueues", "DeleteQueue", "ListQueues"}
			if !slices.Equal(calls, want) || result.Recorded != 1 || result.Swept != 1 || result.Calls["tasks-read"] != 3 || result.Calls["tasks-write"] != 3 {
				t.Fatalf("calls %v, report %+v", calls, result)
			}
			data, err := os.ReadFile(filepath.Join(out, scenarioName+".jsonl"))
			if err != nil || !bytes.Contains(data, []byte(`"cleanup":true`)) || strings.Contains(string(data), testRun) {
				t.Fatalf("recording missing cleanup or redaction: %v", err)
			}
		})
	}
}
