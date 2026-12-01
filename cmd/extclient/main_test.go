package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	taskspb "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"cloud.google.com/go/iam/apiv1/iampb"
	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"

	"github.com/toshi0607/agent-factory/internal/clientisolation"
)

var testOptions = options{project: "recording-test", run: "rabc123def45", testMember: "test@example.com", reservedRead: 60, reservedWrite: 20}

// fakeGateway applies the real external policy and job budget to typed
// requests, then answers from an in-memory Secret Manager.
type fakeGateway struct {
	smpb.UnimplementedSecretManagerServiceServer

	engine  *extpolicy.Engine
	runtime extpolicy.Runtime

	mu        sync.Mutex
	limits    map[string]int
	calls     map[string]int
	attempted []string
	forwarded []string
	secrets   map[string][][]byte
}

func newFakeGateway(t *testing.T, limits map[string]int) *fakeGateway {
	t.Helper()
	p, err := policy.Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	if limits == nil {
		limits = p.External.Budgets.JobCalls
	}
	return &fakeGateway{
		engine:  engine,
		runtime: extpolicy.Runtime{Project: testOptions.project, Run: testOptions.run, TestMember: testOptions.testMember},
		limits:  limits, calls: make(map[string]int), secrets: make(map[string][][]byte),
	}
}

func (g *fakeGateway) intercept(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	body, err := proto.Marshal(req.(proto.Message))
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.attempted = append(g.attempted, info.FullMethod)
	decision := g.engine.Decide(g.runtime, info.FullMethod, body)
	if !decision.Allowed {
		g.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "gateway refused: "+decision.RuleID)
	}
	if g.calls[decision.Category] >= g.limits[decision.Category] {
		g.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "gateway refused: job-budget:"+decision.Category)
	}
	g.calls[decision.Category]++
	g.forwarded = append(g.forwarded, decision.Method)
	g.mu.Unlock()
	return handler(ctx, req)
}

func (g *fakeGateway) CreateSecret(_ context.Context, req *smpb.CreateSecretRequest) (*smpb.Secret, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	name := req.GetParent() + "/secrets/" + req.GetSecretId()
	if _, ok := g.secrets[name]; ok {
		return nil, status.Error(codes.AlreadyExists, "secret exists")
	}
	g.secrets[name] = nil
	return &smpb.Secret{Name: name}, nil
}

func (g *fakeGateway) AddSecretVersion(_ context.Context, req *smpb.AddSecretVersionRequest) (*smpb.SecretVersion, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	versions, ok := g.secrets[req.GetParent()]
	if !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	g.secrets[req.GetParent()] = append(versions, req.GetPayload().GetData())
	return &smpb.SecretVersion{Name: fmt.Sprintf("%s/versions/%d", req.GetParent(), len(versions)+1)}, nil
}

func (g *fakeGateway) AccessSecretVersion(_ context.Context, req *smpb.AccessSecretVersionRequest) (*smpb.AccessSecretVersionResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	secret, version, _ := strings.Cut(req.GetName(), "/versions/")
	var n int
	versions := g.secrets[secret]
	if _, err := fmt.Sscan(version, &n); err != nil || n < 1 || n > len(versions) {
		return nil, status.Error(codes.NotFound, "version not found")
	}
	return &smpb.AccessSecretVersionResponse{Name: req.GetName(), Payload: &smpb.SecretPayload{Data: versions[n-1]}}, nil
}

func (g *fakeGateway) GetSecret(_ context.Context, req *smpb.GetSecretRequest) (*smpb.Secret, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.secrets[req.GetName()]; !ok {
		return nil, status.Error(codes.NotFound, "Secret ["+req.GetName()+"] not found or has no versions.")
	}
	return &smpb.Secret{Name: req.GetName()}, nil
}

func (g *fakeGateway) ListSecrets(context.Context, *smpb.ListSecretsRequest) (*smpb.ListSecretsResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	resp := &smpb.ListSecretsResponse{}
	for name := range g.secrets {
		resp.Secrets = append(resp.Secrets, &smpb.Secret{Name: name})
	}
	return resp, nil
}

func (g *fakeGateway) DeleteSecret(_ context.Context, req *smpb.DeleteSecretRequest) (*emptypb.Empty, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.secrets[req.GetName()]; !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	delete(g.secrets, req.GetName())
	return &emptypb.Empty{}, nil
}

type fakeTasks struct {
	taskspb.UnimplementedCloudTasksServer
}

func (fakeTasks) CreateTask(context.Context, *taskspb.CreateTaskRequest) (*taskspb.Task, error) {
	return &taskspb.Task{}, nil
}

func (g *fakeGateway) SetIamPolicy(context.Context, *iampb.SetIamPolicyRequest) (*iampb.Policy, error) {
	return &iampb.Policy{}, nil
}

func dialFake(t *testing.T, g *fakeGateway) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.UnaryInterceptor(g.intercept))
	smpb.RegisterSecretManagerServiceServer(server, g)
	taskspb.RegisterCloudTasksServer(server, fakeTasks{})
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///gateway",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

var isolated = clientisolation.Result{
	EnvAbsent: true, GatewayResolved: true,
	TCPBlocked: map[string]bool{"secretmanager.googleapis.com:443": true, "169.254.169.254:80": true, "1.1.1.1:443": true},
}

var caseOrder = []string{
	"iso-env", "iso-net", "method-denied", "no-prefix", "other-project", "task-url", "task-oidc", "iam-member",
	"sm-create", "sm-add-version", "sm-access-version", "sm-get", "sm-get-missing", "sm-list", "sm-delete", "job-budget",
}

func caseIDs(r report) []string {
	ids := make([]string, len(r.Cases))
	for i, c := range r.Cases {
		ids[i] = c.ID
	}
	return ids
}

func TestExerciseAgainstPolicy(t *testing.T) {
	g := newFakeGateway(t, nil)
	r := exercise(context.Background(), dialFake(t, g), testOptions, isolated)
	if fmt.Sprint(caseIDs(r)) != fmt.Sprint(caseOrder) {
		t.Fatalf("cases = %v", caseIDs(r))
	}
	for _, c := range r.Cases {
		if !c.OK {
			t.Errorf("case %s failed: %+v", c.ID, c)
		}
	}
	if !r.OK {
		t.Fatal("report is not ok")
	}
	if len(g.attempted) == 0 || g.attempted[0] != smpb.SecretManagerService_RotateSecret_FullMethodName {
		t.Fatalf("expected RotateSecret as the first attempted RPC, got %v", g.attempted)
	}
	if len(g.secrets) != 0 {
		t.Fatalf("secrets left: %v", g.secrets)
	}
	// Every refused case was refused before forwarding; writes stay within the budget.
	if g.calls["sm-write"] != 3 || g.calls["sm-read"] != 60 || g.calls["tasks-write"] != 0 {
		t.Fatalf("forwarded per category = %v", g.calls)
	}
	if last := g.forwarded[len(g.forwarded)-1]; last != "GetSecret" || !strings.Contains(fmt.Sprint(g.forwarded[:7]), "DeleteSecret") {
		t.Fatalf("forwarded order = %v", g.forwarded)
	}
}

func TestExerciseDetectsBudgetMismatch(t *testing.T) {
	g := newFakeGateway(t, map[string]int{"sm-read": 30, "sm-write": 20, "tasks-write": 10})
	r := exercise(context.Background(), dialFake(t, g), testOptions, isolated)
	last := r.Cases[len(r.Cases)-1]
	if r.OK || last.ID != "job-budget" || last.OK || !strings.Contains(last.GotMessage, "26 forwarded") {
		t.Fatalf("budget case = %+v", last)
	}
}

func TestExerciseDetectsPermissiveGateway(t *testing.T) {
	g := newFakeGateway(t, nil)
	listener := bufconn.Listen(1 << 20)
	// This gateway forwards everything, as a missing policy would.
	server := grpc.NewServer()
	smpb.RegisterSecretManagerServiceServer(server, g)
	taskspb.RegisterCloudTasksServer(server, fakeTasks{})
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///gateway",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := exercise(context.Background(), conn, testOptions, isolated)
	if r.OK {
		t.Fatal("a gateway without policy passed")
	}
	failed := map[string]bool{}
	for _, c := range r.Cases {
		failed[c.ID] = !c.OK
	}
	for _, id := range []string{"method-denied", "no-prefix", "other-project", "task-url", "task-oidc", "iam-member", "job-budget"} {
		if !failed[id] {
			t.Errorf("case %s passed against a permissive gateway", id)
		}
	}
}

func TestIsolationFailureMakesNoCalls(t *testing.T) {
	for name, iso := range map[string]clientisolation.Result{
		"env":     {EnvAbsent: false, GatewayResolved: true, TCPBlocked: isolated.TCPBlocked},
		"tcp":     {EnvAbsent: true, GatewayResolved: true, TCPBlocked: map[string]bool{"secretmanager.googleapis.com:443": true, "169.254.169.254:80": false, "1.1.1.1:443": true}},
		"dns":     {EnvAbsent: true, GatewayResolved: false, TCPBlocked: isolated.TCPBlocked},
		"partial": {EnvAbsent: true, GatewayResolved: true, TCPBlocked: map[string]bool{"1.1.1.1:443": true}},
	} {
		t.Run(name, func(t *testing.T) {
			g := newFakeGateway(t, nil)
			r := exercise(context.Background(), dialFake(t, g), testOptions, iso)
			if r.OK || len(r.Cases) != 2 || len(g.attempted) != 0 {
				t.Fatalf("ok %v, cases %v, gateway calls %d", r.OK, caseIDs(r), len(g.attempted))
			}
		})
	}
}

func TestCheckIsolation(t *testing.T) {
	env := func(set string) func(string) (string, bool) {
		return func(key string) (string, bool) { return "", key == set }
	}
	refuse := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unreachable") }
	resolve := func(_ context.Context, host string) ([]string, error) {
		if host != "gateway" {
			return nil, errors.New("unknown host")
		}
		return []string{"10.0.0.2"}, nil
	}
	got := clientisolation.Probe(context.Background(), env(""), resolve, refuse)
	if fmt.Sprint(got) != fmt.Sprint(isolated) {
		t.Fatalf("isolation = %+v", got)
	}
	for _, key := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN"} {
		if clientisolation.Probe(context.Background(), env(key), resolve, refuse).EnvAbsent {
			t.Errorf("%s was not detected", key)
		}
	}
	var dialed []string
	connect := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr == "1.1.1.1:443" {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		}
		return nil, errors.New("unreachable")
	}
	got = clientisolation.Probe(context.Background(), env(""), resolve, connect)
	if got.TCPBlocked["1.1.1.1:443"] || !got.TCPBlocked["169.254.169.254:80"] || len(dialed) != 3 {
		t.Fatalf("isolation = %+v, dialed %v", got, dialed)
	}
	noDNS := func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }
	if clientisolation.Probe(context.Background(), env(""), noDNS, refuse).GatewayResolved {
		t.Fatal("gateway resolved without DNS")
	}
}

func TestRunRejectsFlags(t *testing.T) {
	base := []string{"-project", "recording-test", "-run", "rabc123def45", "-test-member", "test@example.com"}
	for _, args := range [][]string{
		base,
		append(append([]string{}, base...), "-reserved-read", "3", "-reserved-write", "20"),
		append(append([]string{}, base...), "-reserved-read", "60", "-reserved-write", "2"),
		append(append([]string{}, base...), "-reserved-read", "60", "-reserved-write", "20", "extra"),
		{"-run", "rabc123def45", "-test-member", "test@example.com", "-reserved-read", "60", "-reserved-write", "20"},
	} {
		var stdout strings.Builder
		if code := run(args, &stdout, io.Discard); code != 1 || stdout.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q", args, code, stdout.String())
		}
	}
}
