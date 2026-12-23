package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const (
	service     = "google.cloud.secretmanager.v1.SecretManagerService"
	getSecret   = "/" + service + "/GetSecret"
	upstream    = "secretmanager.googleapis.com:443"
	upstreamDNS = "secretmanager.googleapis.com"
	secretName  = "projects/recording-test/secrets/runtest-allowed"
	gatewayKey  = "fake-gateway-bearer"
	clientKey   = "fake-client-bearer"
)

var responseBody = []byte("opaque upstream response")

type fakeStop struct {
	writes   atomic.Int32
	writeErr atomic.Bool
	written  factorystate.StopFlag
	calls    atomic.Int32
	on       atomic.Bool
	fail     atomic.Bool
}

func (f *fakeStop) Stopped(context.Context) (*factorystate.StopFlag, error) {
	f.calls.Add(1)
	if f.fail.Load() {
		return nil, errors.New("private stop source error")
	}
	if f.on.Load() {
		return &factorystate.StopFlag{}, nil
	}
	return nil, nil
}

func (f *fakeStop) Stop(_ context.Context, reason, stage, workID string) (bool, error) {
	f.writes.Add(1)
	if f.writeErr.Load() {
		return false, errors.New("private stop write error")
	}
	f.written = factorystate.StopFlag{Reason: reason, SetBy: stage, WorkID: workID}
	return f.on.Swap(true), nil
}

type fakeTokens struct {
	calls atomic.Int32
	fail  atomic.Bool
}

func (f *fakeTokens) Token(context.Context) (string, error) {
	f.calls.Add(1)
	if f.fail.Load() {
		return "", errors.New("private credential error: " + gatewayKey)
	}
	return gatewayKey, nil
}

type observedCall struct {
	method   string
	body     []byte
	headers  metadata.MD
	deadline time.Time
}

type harness struct {
	server   *Server
	client   *grpc.ClientConn
	stop     fakeStop
	tokens   fakeTokens
	audit    string
	offset   atomic.Int64
	dials    atomic.Int32
	shutdown func() (Summary, error)

	mu      sync.Mutex
	pending []observedCall
}

func newHarness(t *testing.T, budget int, reply func(grpc.ServerStream, string) error) *harness {
	t.Helper()
	return newHarnessWithDenialLimit(t, budget, 40, reply)
}

func newHarnessWithDenialLimit(t *testing.T, budget int, limit policy.DenialLimit, reply func(grpc.ServerStream, string) error) *harness {
	t.Helper()
	runtime := extpolicy.Runtime{Project: "recording-test", Run: "runtest", TestMember: "test@example.com"}
	p := policy.Policy{External: &policy.External{
		StopAfterDenials: limit,
		ResourcePatterns: map[string]string{"secret": "projects/{project}/secrets/{run}-*"},
		Budgets: policy.ExternalBudgets{
			JobCalls: policy.CallLimits{"read": budget}, MonthlyCalls: policy.CallLimits{"read": budget},
		},
		Services: map[string]policy.ExternalService{service: {
			Upstream: upstream,
			Methods: map[string]policy.ExternalMethod{"GetSecret": {
				Category:   "read",
				Fields:     []string{"name"},
				Resources:  []policy.ExternalResource{{ID: "name", Expr: "request.name", Pattern: "secret"}},
				Conditions: []policy.ExternalCondition{{ID: "suffix", Expr: `request.name.endsWith("-allowed")`}},
			}},
		}},
	}}
	return newPolicyHarness(t, p, runtime, reply)
}

func newPolicyHarness(t *testing.T, p policy.Policy, runtime extpolicy.Runtime, reply func(grpc.ServerStream, string) error) *harness {
	t.Helper()
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}

	h := &harness{audit: filepath.Join(t.TempDir(), "audit.jsonl")}
	serverTLS, clientTLS := upstreamTLS(t)
	backend := grpc.NewServer(grpc.Creds(serverTLS), grpc.ForceServerCodecV2(rawCodec{}),
		grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
			var body, extra []byte
			if err := s.RecvMsg(&body); err != nil {
				return err
			}
			if err := s.RecvMsg(&extra); !errors.Is(err, io.EOF) {
				return status.Error(codes.Internal, "expected a unary upstream call")
			}
			method, _ := grpc.MethodFromServerStream(s)
			headers, _ := metadata.FromIncomingContext(s.Context())
			deadline, _ := s.Context().Deadline()
			h.mu.Lock()
			h.pending = append(h.pending, observedCall{method, body, headers, deadline})
			h.mu.Unlock()
			if err := s.SetHeader(metadata.Pairs("upstream-header", "private")); err != nil {
				return err
			}
			s.SetTrailer(metadata.Pairs("upstream-trailer", "private"))
			if reply != nil {
				return reply(s, h.audit)
			}
			return s.SendMsg(responseBody)
		}))
	backendListener := serveBuf(t, backend.Serve, backend.Stop)
	dns := manual.NewBuilderWithScheme("dns")
	dns.InitialState(resolver.State{Addresses: []resolver.Address{{Addr: upstream}}})
	start := time.Now()
	h.server, err = newServer(Config{
		Engine: engine, Runtime: runtime, JobCalls: p.External.Budgets.JobCalls, Stop: &h.stop,
		Tokens: &h.tokens, AuditPath: h.audit, StopAfterDenials: uint64(p.External.StopAfterDenials), WorkID: "work-1",
	}, func() time.Time { return start.Add(time.Duration(h.offset.Load())) }, []grpc.DialOption{
		grpc.WithTransportCredentials(clientTLS),
		grpc.WithResolvers(dns),
		grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			if target != upstream {
				return nil, errors.New("unexpected upstream target")
			}
			h.dials.Add(1)
			return backendListener.DialContext(ctx)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.shutdown = sync.OnceValues(func() (Summary, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		return h.server.Shutdown(ctx)
	})
	listener := serveBuf(t, h.server.Serve, func() { h.shutdown() })
	h.client, err = grpc.NewClient("passthrough:///gateway", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithAuthority("untrusted-client.invalid"), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}), grpc.WithDefaultCallOptions(grpc.ForceCodecV2(rawCodec{})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.client.Close() })
	return h
}

func serveBuf(t *testing.T, serve func(net.Listener) error, stop func()) *bufconn.Listener {
	t.Helper()
	l := bufconn.Listen(1 << 20)
	done := make(chan error, 1)
	go func() { done <- serve(l) }()
	t.Cleanup(func() {
		stop()
		l.Close()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})
	return l
}

func upstreamTLS(t *testing.T) (credentials.TransportCredentials, credentials.TransportCredentials) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{upstreamDNS, "cloudtasks.googleapis.com"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}),
		credentials.NewTLS(&tls.Config{RootCAs: roots})
}

func (h *harness) requests() []observedCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.pending)
}

func (h *harness) call(ctx context.Context, method string, request []byte, opts ...grpc.CallOption) ([]byte, error) {
	var got []byte
	err := h.client.Invoke(ctx, method, request, &got, opts...)
	return got, err
}

func wireName(name string) []byte {
	return protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), name)
}

func readRecords(path string) ([]auditRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	var records []auditRecord
	for {
		var rec auditRecord
		err := dec.Decode(&rec)
		if errors.Is(err, io.EOF) {
			return records, nil
		}
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
}

func records(t *testing.T, h *harness) []auditRecord {
	t.Helper()
	recs, err := readRecords(h.audit)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func assertRefusal(t *testing.T, err error, code codes.Code, rule string) {
	t.Helper()
	if st := status.Convert(err); st.Code() != code || st.Message() != "gateway refused: "+rule {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

func TestForwardUsesPolicyBytesCredentialAndIntent(t *testing.T) {
	h := newHarness(t, 2, func(s grpc.ServerStream, path string) error {
		recs, err := readRecords(path)
		if err != nil || len(recs) == 0 || recs[len(recs)-1].Decision != intent {
			t.Errorf("upstream was called without an intent: %v, %v", recs, err)
		}
		return s.SendMsg(responseBody)
	})
	canonical := wireName(secretName)
	request := append(wireName("replaced-name"), canonical...)
	decision := h.server.engine.Decide(h.server.runtime, getSecret, request)
	if !decision.Allowed || bytes.Equal(decision.Forward, request) {
		t.Fatal("test must exercise the policy's re-encoding")
	}
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
		"authorization", clientKey, "x-goog-user-project", "untrusted-billing",
		"x-goog-request-params", "untrusted-routing", "custom-header", "untrusted-metadata",
	))
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var headers, trailers metadata.MD
	body, err := h.call(ctx, getSecret, request, grpc.Header(&headers), grpc.Trailer(&trailers))
	if err != nil || !bytes.Equal(body, responseBody) {
		t.Fatalf("reply = %q, %v", body, err)
	}
	if len(headers.Get("upstream-header")) != 0 || len(trailers.Get("upstream-trailer")) != 0 {
		t.Fatal("upstream metadata was forwarded")
	}
	reqs := h.requests()
	if len(reqs) != 1 || reqs[0].method != getSecret || !bytes.Equal(reqs[0].body, decision.Forward) {
		t.Fatalf("expected one canonical upstream request, got %v", reqs)
	}
	md := reqs[0].headers
	if !slices.Equal(md.Get("authorization"), []string{"Bearer " + gatewayKey}) ||
		!slices.Equal(md.Get(":authority"), []string{upstream}) {
		t.Fatalf("unexpected upstream authorization or authority: %v", md)
	}
	if got, want := md.Get("x-goog-request-params"), []string{"name=projects%2Frecording-test%2Fsecrets%2Fruntest-allowed"}; !slices.Equal(got, want) {
		t.Errorf("routing header = %q, want %q", got, want)
	}
	for _, key := range []string{"x-goog-user-project", "custom-header", "grpc-timeout"} {
		if len(md.Get(key)) != 0 {
			t.Errorf("%s reached the upstream", key)
		}
	}
	deadline, _ := ctx.Deadline()
	if reqs[0].deadline.IsZero() || reqs[0].deadline.After(deadline.Add(100*time.Millisecond)) {
		t.Errorf("upstream deadline %s exceeded the client deadline %s", reqs[0].deadline, deadline)
	}

	recs := records(t, h)
	if len(recs) != 2 || recs[0].Decision != intent || recs[1].Decision != forwarded ||
		recs[0].Seq != 1 || recs[1].Seq != 1 {
		t.Fatalf("audit = %+v", recs)
	}
	for _, rec := range recs {
		if rec.Time.IsZero() || rec.Time.Location() != time.UTC || rec.Service != service || rec.Method != "GetSecret" ||
			rec.Category != "read" || !slices.Equal(rec.Resources, []string{secretName}) ||
			!slices.Equal(rec.ResourceSHA256, []string{extpolicy.ResourceDigest(secretName)}) ||
			rec.RequestSHA256 != digest(canonical) || rec.RequestBytes != len(canonical) || rec.RuleID != "" {
			t.Errorf("audit metadata = %+v", rec)
		}
	}
	if recs[0].UpstreamCode != "" || recs[0].ResponseSHA256 != "" || recs[1].UpstreamCode != "OK" ||
		recs[1].ResponseSHA256 != digest(responseBody) || recs[1].ResponseBytes != len(responseBody) {
		t.Errorf("audit result = %+v", recs)
	}
	data, err := os.ReadFile(h.audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{gatewayKey, clientKey, "replaced-name", string(responseBody), "untrusted-routing"} {
		if bytes.Contains(data, []byte(forbidden)) {
			t.Errorf("audit contains %q", forbidden)
		}
	}
	info, err := os.Stat(h.audit)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("audit file mode = %o", info.Mode().Perm())
	}
}

func TestRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, method, resource, rule string
		code                         codes.Code
		configure                    func(*harness)
	}{
		{"method", "/" + service + "/ListSecrets", secretName, "method", codes.PermissionDenied, nil},
		{"resource", getSecret, "projects/recording-test/secrets/raw-client-content", "resource:name", codes.PermissionDenied, nil},
		{"condition", getSecret, "projects/recording-test/secrets/runtest-other", "condition:suffix", codes.PermissionDenied, nil},
		{"stopped", "/" + service + "/ListSecrets", secretName, "stopped", codes.Unavailable, func(h *harness) { h.stop.on.Store(true) }},
		{"stop source failure", getSecret, secretName, "stop-check", codes.Unavailable, func(h *harness) { h.stop.fail.Store(true) }},
		{"credential", getSecret, secretName, "credential", codes.Unavailable, func(h *harness) { h.tokens.fail.Store(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 1, nil)
			if tc.configure != nil {
				tc.configure(h)
			}
			request := wireName(tc.resource)
			_, err := h.call(t.Context(), tc.method, request)
			assertRefusal(t, err, tc.code, tc.rule)
			if len(h.requests()) != 0 || h.dials.Load() != 0 {
				t.Fatal("refused call connected to the upstream")
			}
			recs := records(t, h)
			if len(recs) != 1 || recs[0].Seq != 1 || recs[0].Decision != refused || recs[0].RuleID != tc.rule ||
				recs[0].RequestSHA256 != digest(request) || recs[0].RequestBytes != len(request) ||
				recs[0].UpstreamCode != "" || recs[0].ResponseSHA256 != "" {
				t.Fatalf("audit = %+v", recs)
			}
			if tc.name == "resource" && !slices.Equal(recs[0].Resources, []string{tc.resource}) {
				t.Errorf("audit resources = %q, want %q", recs[0].Resources, tc.resource)
			}
			if tc.name != "credential" && h.tokens.calls.Load() != 0 {
				t.Error("credential was fetched before the earlier check refused")
			}
			if tc.name == "credential" {
				h.tokens.fail.Store(false)
				_, err = h.call(t.Context(), getSecret, request)
				assertRefusal(t, err, codes.PermissionDenied, "job-budget:read")
			}
		})
	}
}

func TestUpstreamErrorConsumesBudgetAndSummary(t *testing.T) {
	upstreamStatus, err := status.New(codes.FailedPrecondition, "upstream failure").WithDetails(wrapperspb.String("detail"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, 2, func(grpc.ServerStream, string) error { return upstreamStatus.Err() })
	request := wireName(secretName)
	before := time.Now()
	for range 2 {
		_, err := h.call(t.Context(), getSecret, request)
		if !proto.Equal(status.Convert(err).Proto(), upstreamStatus.Proto()) {
			t.Fatalf("upstream status lost: %v", err)
		}
	}
	_, err = h.call(t.Context(), getSecret, request)
	assertRefusal(t, err, codes.PermissionDenied, "job-budget:read")
	_, err = h.call(t.Context(), "/"+service+"/ListSecrets", request)
	assertRefusal(t, err, codes.PermissionDenied, "method")
	reqs := h.requests()
	if len(reqs) != 2 || h.dials.Load() != 1 || h.tokens.calls.Load() != 2 {
		t.Fatalf("upstream requests = %d, connections = %d, credential requests = %d", len(reqs), h.dials.Load(), h.tokens.calls.Load())
	}
	if dl := reqs[0].deadline; dl.Before(before.Add(29*time.Second)) || dl.After(time.Now().Add(callTimeout+100*time.Millisecond)) {
		t.Errorf("upstream deadline = %s, want the gateway's 30s cap", dl)
	}
	summary, err := h.shutdown()
	if err != nil || !summary.CleanShutdown || summary.FirstSeq != 1 || summary.LastSeq != 4 ||
		summary.Categories["read"] != (CategoryCounts{Forwarded: 2, Refused: 1}) ||
		summary.Categories[""] != (CategoryCounts{Refused: 1}) || len(summary.Rules) != 2 ||
		summary.Rules["job-budget:read"] != 1 || summary.Rules["method"] != 1 {
		t.Fatalf("shutdown = %+v, %v", summary, err)
	}
	recs := records(t, h)
	if len(recs) != 6 || recs[1].UpstreamCode != "FAILED_PRECONDITION" || recs[3].UpstreamCode != "FAILED_PRECONDITION" ||
		recs[4].RuleID != "job-budget:read" {
		t.Errorf("audit = %+v", recs)
	}
}

func TestStopCache(t *testing.T) {
	h := newHarness(t, 10, nil)
	request := wireName(secretName)
	h.stop.fail.Store(true)
	_, err := h.call(t.Context(), getSecret, request)
	assertRefusal(t, err, codes.Unavailable, "stop-check")
	h.stop.fail.Store(false)
	if _, err := h.call(t.Context(), getSecret, request); err != nil {
		t.Fatal(err)
	}
	h.stop.on.Store(true)
	h.offset.Store(int64(stopCacheTTL - time.Nanosecond))
	if _, err := h.call(t.Context(), getSecret, request); err != nil {
		t.Fatal("an unexpired negative result should be reused", err)
	}
	if h.stop.calls.Load() != 2 {
		t.Fatalf("stop source called %d times before cache expiry", h.stop.calls.Load())
	}
	h.offset.Store(int64(stopCacheTTL))
	_, err = h.call(t.Context(), getSecret, request)
	assertRefusal(t, err, codes.Unavailable, "stopped")
	h.stop.on.Store(false)
	h.offset.Store(int64(time.Hour))
	_, err = h.call(t.Context(), getSecret, request)
	assertRefusal(t, err, codes.Unavailable, "stopped")
	if h.stop.calls.Load() != 3 || len(h.requests()) != 2 {
		t.Fatalf("stopped result was not sticky: %d stop reads, %d upstream calls", h.stop.calls.Load(), len(h.requests()))
	}
}

func TestRequiresOneRequestMessage(t *testing.T) {
	h := newHarness(t, 1, nil)
	for _, count := range []int{2, 0} {
		stream, err := h.client.NewStream(t.Context(), &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, getSecret)
		if err != nil {
			t.Fatal(err)
		}
		for range count {
			if err := stream.SendMsg(wireName(secretName)); err != nil {
				t.Fatal(err)
			}
		}
		if err := stream.CloseSend(); err != nil {
			t.Fatal(err)
		}
		var response []byte
		assertRefusal(t, stream.RecvMsg(&response), codes.PermissionDenied, "unary")
	}
	if h.dials.Load() != 0 || h.tokens.calls.Load() != 0 {
		t.Fatal("invalid stream was forwarded")
	}
	recs := records(t, h)
	if len(recs) != 2 || recs[0].RequestSHA256 != digest(wireName(secretName)) ||
		recs[1].RequestBytes != 0 || recs[0].RuleID != "unary" || recs[1].RuleID != "unary" {
		t.Errorf("audit = %+v", recs)
	}
}

func TestResponseSizeLimit(t *testing.T) {
	h := newHarness(t, 1, func(s grpc.ServerStream, _ string) error {
		return s.SendMsg(make([]byte, maxResponseBytes+1))
	})
	_, err := h.call(t.Context(), getSecret, wireName(secretName))
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized response = %v", err)
	}
	recs := records(t, h)
	if len(recs) != 2 || recs[1].Decision != forwarded || recs[1].UpstreamCode != "RESOURCE_EXHAUSTED" ||
		recs[1].ResponseBytes != 0 || recs[1].ResponseSHA256 != "" {
		t.Errorf("audit = %+v", recs)
	}
}

func TestRequestSizeLimit(t *testing.T) {
	h := newHarness(t, 1, nil)
	_, err := h.call(t.Context(), getSecret, make([]byte, maxRequestBytes+1))
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized request = %v", err)
	}
	if _, err := h.shutdown(); err != nil {
		t.Fatal(err)
	}
	recs := records(t, h)
	if h.dials.Load() != 0 || len(recs) != 1 || recs[0].Decision != refused || recs[0].RuleID != "unary" {
		t.Fatalf("oversized request dialed upstream or was not audited: %v", recs)
	}
}

func TestOverlongMethodRefusedBeforeReadingRequest(t *testing.T) {
	h := newHarness(t, 1, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, method := range []string{getSecret + strings.Repeat("x", 256), "/" + strings.Repeat("x", 256) + "/Call"} {
		stream, err := h.client.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, method)
		if err != nil {
			t.Fatal(err)
		}
		var response []byte
		assertRefusal(t, stream.RecvMsg(&response), codes.PermissionDenied, "method")
	}
	if h.stop.calls.Load() != 0 || h.tokens.calls.Load() != 0 || h.dials.Load() != 0 {
		t.Fatal("overlong method started request processing")
	}
	recs := records(t, h)
	if len(recs) != 2 || recs[0].RuleID != "method" || recs[0].RequestBytes != 0 ||
		"/"+recs[0].Service+"/"+recs[0].Method != (getSecret + strings.Repeat("x", 256))[:256] ||
		recs[1].RuleID != "method" || recs[1].RequestBytes != 0 || recs[1].Method != "/"+strings.Repeat("x", 255) {
		t.Fatalf("audit = %+v", recs)
	}
}

func TestHeaderListSizeLimit(t *testing.T) {
	h := newHarness(t, 2, nil)
	data := wireName(secretName)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := h.call(metadata.AppendToOutgoingContext(ctx, "test-header", strings.Repeat("x", 15<<10)), getSecret, data); err != nil {
		t.Fatalf("header below limit: %v", err)
	}
	if _, err := h.call(metadata.AppendToOutgoingContext(ctx, "test-header", strings.Repeat("x", 16<<10)), getSecret, data); err == nil {
		t.Fatal("oversized header was accepted")
	}
	if len(h.requests()) != 1 || len(records(t, h)) != 2 {
		t.Fatal("oversized header reached the gateway handler")
	}
}

func TestConnectionLimit(t *testing.T) {
	l := &limitedListener{Listener: bufconn.Listen(1 << 10), slots: make(chan struct{}, maxConnections)}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	next := func() <-chan result {
		accepted := make(chan result, 1)
		go func() {
			conn, err := l.Accept()
			accepted <- result{conn, err}
		}()
		return accepted
	}
	dial := func() net.Conn {
		conn, err := l.Listener.(*bufconn.Listener).DialContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	await := func(accepted <-chan result) net.Conn {
		select {
		case r := <-accepted:
			if r.err != nil {
				t.Fatal(r.err)
			}
			t.Cleanup(func() { r.conn.Close() })
			return r.conn
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil
		}
	}
	var active []net.Conn
	for range 8 {
		accepted := next()
		dial()
		active = append(active, await(accepted))
	}
	accepted := next()
	excess := dial()
	excess.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := excess.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("ninth connection read = %v, want EOF", err)
	}
	active[0].Close()
	active[0].Close()
	dial()
	await(accepted)
	if got := len(l.slots); got != 8 {
		t.Fatalf("active slots after reusing a connection = %d, want 8", got)
	}
}

func TestAuditWriteFailurePreventsForwarding(t *testing.T) {
	h := newHarness(t, 1, nil)
	readOnly, err := os.Open(h.audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.server.audit.file.Close(); err != nil {
		t.Fatal(err)
	}
	h.server.audit.file = readOnly
	_, err = h.call(t.Context(), getSecret, wireName(secretName))
	assertRefusal(t, err, codes.PermissionDenied, "audit")
	if len(h.requests()) != 0 || h.dials.Load() != 0 {
		t.Fatal("forwarded without a durable intent")
	}
	_, err = h.call(t.Context(), "/"+service+"/Disabled", nil)
	assertRefusal(t, err, codes.PermissionDenied, "audit")
	summary, err := h.shutdown()
	if err == nil || !errors.Is(err, h.server.audit.err) || summary.CleanShutdown || !summary.AuditError ||
		summary.Categories["read"] != (CategoryCounts{Refused: 1}) || summary.Rules["audit"] != 2 || summary.Denials != 0 {
		t.Errorf("shutdown = %+v, %v", summary, err)
	}
}

func TestFinalAuditFailureLeavesIntent(t *testing.T) {
	var h *harness
	// Switch the log to a read-only file after the intent has been synced.
	// This simulates a final write failure after the upstream received the call.
	h = newHarness(t, 2, func(s grpc.ServerStream, path string) error {
		readOnly, err := os.Open(path)
		if err != nil {
			t.Error(err)
			return err
		}
		h.server.audit.mu.Lock()
		err = h.server.audit.file.Close()
		h.server.audit.file = readOnly
		h.server.audit.mu.Unlock()
		if err != nil {
			t.Error(err)
			return err
		}
		return s.SendMsg(responseBody)
	})
	for range 2 {
		_, err := h.call(t.Context(), getSecret, wireName(secretName))
		assertRefusal(t, err, codes.PermissionDenied, "audit")
	}
	recs := records(t, h)
	if len(h.requests()) != 1 || len(recs) != 1 || recs[0].Decision != intent || recs[0].Seq != 1 {
		t.Fatalf("want one upstream request and its intent, got %d requests and %+v", len(h.requests()), recs)
	}
	summary, err := h.shutdown()
	if err == nil || !errors.Is(err, h.server.audit.err) || summary.CleanShutdown || !summary.AuditError ||
		summary.Categories["read"] != (CategoryCounts{Forwarded: 1, Refused: 1}) ||
		summary.Rules["audit"] != 2 || summary.Denials != 0 {
		t.Errorf("shutdown = %+v, %v", summary, err)
	}
}

func TestConcurrentCallsShareBudget(t *testing.T) {
	const budget = 4
	h := newHarness(t, budget, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := h.call(ctx, getSecret, wireName(secretName)); err != nil {
				if st := status.Convert(err); st.Code() != codes.PermissionDenied || st.Message() != "gateway refused: job-budget:read" {
					t.Errorf("concurrent request = %v", err)
				}
			}
		})
	}
	wg.Wait()
	if len(h.requests()) != budget || h.dials.Load() != 1 || h.stop.calls.Load() != 1 {
		t.Fatalf("got %d upstream calls, %d connections and %d stop checks", len(h.requests()), h.dials.Load(), h.stop.calls.Load())
	}
	var seq uint64
	first := make(map[uint64]string)
	for _, rec := range records(t, h) {
		if earlier, ok := first[rec.Seq]; ok {
			if earlier != intent || rec.Decision != forwarded {
				t.Errorf("seq %d paired %s with %s", rec.Seq, earlier, rec.Decision)
			}
			first[rec.Seq] = rec.Decision
			continue
		}
		seq++
		if rec.Seq != seq || rec.Decision == forwarded {
			t.Errorf("unexpected first record: %+v", rec)
		}
		first[seq] = rec.Decision
	}
	for seq, decision := range first {
		if decision == intent {
			t.Errorf("seq %d has no final audit record", seq)
		}
	}
	if seq != 16 {
		t.Errorf("audited %d of the 16 calls", seq)
	}
}

func TestExistingAuditFileIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("previous call\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openAudit(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("opening an existing audit = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != "previous call" {
		t.Fatalf("existing audit was modified: %q, %v", data, err)
	}
}

func TestPolicyDenialRules(t *testing.T) {
	for _, tc := range []struct {
		rule  string
		code  codes.Code
		count bool
	}{
		{"method", codes.PermissionDenied, true},
		{"unary", codes.PermissionDenied, true},
		{"unary", codes.ResourceExhausted, true},
		{"unary", codes.DeadlineExceeded, false},
		{"unary", codes.Canceled, false},
		{"unary", codes.Unavailable, false},
		{"decode", codes.PermissionDenied, true},
		{"unknown-field", codes.PermissionDenied, true},
		{"field", codes.PermissionDenied, true},
		{"field:name", codes.PermissionDenied, true},
		{"resource:secret", codes.PermissionDenied, true},
		{"condition:run-prefix", codes.PermissionDenied, true},
		{"stopped", codes.Unavailable, false},
		{"stop-check", codes.Unavailable, false},
		{"credential", codes.Unavailable, false},
		{"upstream", codes.PermissionDenied, false},
		{"audit", codes.PermissionDenied, false},
		{"job-budget:read", codes.PermissionDenied, false},
		{"monthly-budget:read", codes.PermissionDenied, false},
		{"unknown-rule", codes.PermissionDenied, false},
	} {
		t.Run(tc.rule+"/"+tc.code.String(), func(t *testing.T) {
			if got := policyDenial(tc.code, tc.rule); got != tc.count {
				t.Errorf("policyDenial = %t, want %t", got, tc.count)
			}
		})
	}
}

func TestExternalDenialThreshold(t *testing.T) {
	for _, writeFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("writeFails=%t", writeFails), func(t *testing.T) {
			h := newHarnessWithDenialLimit(t, 1, 2, nil)
			h.stop.writeErr.Store(writeFails)
			request := wireName(secretName)
			if _, err := h.call(t.Context(), getSecret, request); err != nil {
				t.Fatal(err)
			}
			for range 4 {
				_, err := h.call(t.Context(), getSecret, request)
				assertRefusal(t, err, codes.PermissionDenied, "job-budget:read")
			}
			badMethod := "/" + service + "/Disabled"
			for range 2 {
				_, err := h.call(t.Context(), badMethod, request)
				assertRefusal(t, err, codes.PermissionDenied, "method")
			}
			if h.stop.writes.Load() != 0 {
				t.Fatal("gateway wrote stop flag at or below the denial limit")
			}
			_, err := h.call(t.Context(), badMethod, request)
			assertRefusal(t, err, codes.PermissionDenied, "method")
			for _, method := range []string{getSecret, badMethod, "/" + service + "/" + strings.Repeat("a", maxMethodBytes)} {
				_, err := h.call(t.Context(), method, request)
				assertRefusal(t, err, codes.Unavailable, "stopped")
			}
			summary, err := h.shutdown()
			if summary.Denials != 3 || summary.StopSet == writeFails ||
				(err != nil) != writeFails || h.stop.writes.Load() != 1 || h.tokens.calls.Load() != 1 {
				t.Fatalf("shutdown = %+v, %v; %d stop writes, %d token requests", summary, err, h.stop.writes.Load(), h.tokens.calls.Load())
			}
			if !writeFails && h.stop.written != (factorystate.StopFlag{
				Reason: "external denials over threshold", SetBy: "external", WorkID: "work-1",
			}) {
				t.Fatalf("wrong stop flag: %+v", h.stop.written)
			}
			if err != nil && strings.Contains(err.Error(), "private") {
				t.Fatalf("shutdown leaked stop error: %v", err)
			}
		})
	}
}

func TestConcurrentDenialsWriteStopOnce(t *testing.T) {
	h := newHarnessWithDenialLimit(t, 1, 1, nil)
	badMethod := "/" + service + "/Disabled"
	var policyRefusals atomic.Uint64
	var callers sync.WaitGroup
	for range 12 {
		callers.Go(func() {
			_, err := h.call(t.Context(), badMethod, nil)
			switch status.Code(err) {
			case codes.PermissionDenied:
				assertRefusal(t, err, codes.PermissionDenied, "method")
				policyRefusals.Add(1)
			case codes.Unavailable:
				assertRefusal(t, err, codes.Unavailable, "stopped")
			default:
				t.Errorf("call = %v", err)
			}
		})
	}
	callers.Wait()
	summary, err := h.shutdown()
	if err != nil || summary.Denials < 2 || summary.Denials != policyRefusals.Load() ||
		!summary.StopSet || h.stop.writes.Load() != 1 {
		t.Fatalf("shutdown = %+v, %v; %d stop writes", summary, err, h.stop.writes.Load())
	}
}
