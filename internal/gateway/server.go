// Package gateway proxies policy-approved unary gRPC calls for one job. Its
// plaintext HTTP/2 listener has no client authentication and must be reachable
// only from the job's internal Docker network.
package gateway

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	deliverylog "github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const (
	maxRequestBytes  = 1 << 20
	maxResponseBytes = 4 << 20
	maxMethodBytes   = 256
	maxRuleIDBytes   = 256
	maxConnections   = 8
	callTimeout      = 30 * time.Second
	stopCacheTTL     = 10 * time.Second
)

type StopSource interface {
	Stopped(context.Context) (*factorystate.StopFlag, error)
}

type StopStore interface {
	StopSource
	Stop(ctx context.Context, reason, stage, workID string) (already bool, err error)
}

type TokenSource interface {
	Token(context.Context) (string, error)
}

type Config struct {
	Engine           *extpolicy.Engine
	Runtime          extpolicy.Runtime
	JobCalls         policy.CallLimits
	Stop             StopStore
	StopAfterDenials uint64
	WorkID           string
	Tokens           TokenSource
	AuditPath        string
}

// Server owns the job's call counters, audit log, and upstream connections.
type Server struct {
	grpc     *grpc.Server
	engine   *extpolicy.Engine
	runtime  extpolicy.Runtime
	tokens   TokenSource
	audit    *auditLog
	now      func() time.Time
	upstream upstreamPool
	receiver *http.Client
	slots    chan struct{}

	stop      StopStore
	stopGate  chan struct{}
	stopped   bool
	stopUntil time.Time

	workID      string
	denialLimit uint64
	denials     atomic.Uint64
	stopSet     atomic.Bool
	stopFailed  atomic.Bool

	receiverCalls atomic.Uint64

	countMu sync.Mutex
	limits  policy.CallLimits
	calls   map[string]int
}

// New creates a job gateway and opens a new audit file.
func New(cfg Config) (*Server, error) {
	return newServer(cfg, time.Now, nil)
}

func newServer(cfg Config, now func() time.Time, dialOptions []grpc.DialOption) (*Server, error) {
	if cfg.Engine == nil || cfg.Stop == nil || cfg.Tokens == nil {
		return nil, errors.New("gateway requires a policy, stop source, and token source")
	}
	if cfg.StopAfterDenials != 0 && !factorystate.ValidWorkID(cfg.WorkID) {
		return nil, errors.New("gateway requires a valid work ID to set the stop flag")
	}
	audit, err := openAudit(cfg.AuditPath)
	if err != nil {
		return nil, err
	}
	s := &Server{
		engine: cfg.Engine, runtime: cfg.Runtime, tokens: cfg.Tokens, audit: audit, now: now,
		upstream: upstreamPool{connections: make(map[string]*grpc.ClientConn), dialOptions: dialOptions},
		receiver: newReceiverClient(),
		slots:    make(chan struct{}, maxConnections),
		stop:     cfg.Stop, stopGate: make(chan struct{}, 1),
		workID: cfg.WorkID, denialLimit: cfg.StopAfterDenials,
		limits: maps.Clone(cfg.JobCalls), calls: make(map[string]int),
	}
	s.grpc = grpc.NewServer(
		grpc.UnknownServiceHandler(s.handle),
		grpc.WaitForHandlers(true),
		grpc.InTapHandle(limitCall),
		grpc.ForceServerCodecV2(rawCodec{}),
		grpc.MaxRecvMsgSize(maxRequestBytes),
		grpc.MaxSendMsgSize(maxResponseBytes),
		grpc.MaxHeaderListSize(16<<10),
		grpc.MaxConcurrentStreams(16),
	)
	return s, nil
}

func (s *Server) Serve(l net.Listener) error {
	return s.grpc.Serve(&limitedListener{Listener: l, slots: s.slots})
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: conn, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			conn.Close()
		}
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// Shutdown is called once. When ctx expires it cancels any remaining calls,
// then waits for their audit records before closing the log.
func (s *Server) Shutdown(ctx context.Context) (Summary, error) {
	done := make(chan struct{})
	go func() {
		s.grpc.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		s.grpc.Stop()
		<-done
	}
	s.receiver.CloseIdleConnections()
	summary, auditErr := s.audit.close()
	summary.Denials, summary.StopSet = s.denials.Load(), s.stopSet.Load()
	if s.stopFailed.Load() {
		auditErr = errors.Join(auditErr, errors.New("could not set the factory stop flag"))
	}
	return summary, errors.Join(auditErr, s.upstream.close())
}

func (s *Server) handle(_ any, stream grpc.ServerStream) error {
	start := s.now()
	ctx := stream.Context()
	defer ctx.Value(callCancelKey{}).(context.CancelFunc)()

	fullMethod, _ := grpc.MethodFromServerStream(stream)
	if s.overDenialLimit() {
		return s.refuse(ctx, newRecord(fullMethod[:min(len(fullMethod), maxMethodBytes)]), start, nil, codes.Unavailable, "stopped")
	}
	if len(fullMethod) > maxMethodBytes {
		prefix := fullMethod[:maxMethodBytes]
		rec := newRecord(prefix)
		if rec.Method == "" {
			// The cut may fall before the separator or inside the service name.
			rec.Method = prefix
		}
		return s.refuse(ctx, rec, start, nil, codes.PermissionDenied, "method")
	}
	rec := newRecord(fullMethod)
	var body []byte
	if err := stream.RecvMsg(&body); err != nil {
		return s.refuse(ctx, rec, start, nil, framingCode(err), "unary")
	}
	var extra []byte
	if err := stream.RecvMsg(&extra); !errors.Is(err, io.EOF) {
		return s.refuse(ctx, rec, start, body, framingCode(err), "unary")
	}

	// Wait for the unary frame before checking the stop flag so a client
	// cannot hold a negative result while delaying its half-close.
	if rule := s.checkStop(ctx); rule != "" {
		return s.refuse(ctx, rec, start, body, codes.Unavailable, rule)
	}
	if fullMethod == deliverylog.ReadLog || fullMethod == deliverylog.DeleteLog {
		return s.receiverLog(ctx, stream, rec, start, fullMethod, body)
	}
	runtime := s.runtime
	runtime.Now = s.now()
	decision := s.engine.Decide(runtime, fullMethod, body)
	rec.Category = decision.Category
	rec.Resources = append(rec.Resources, decision.Resources...)
	rec.ResourceSHA256 = append(rec.ResourceSHA256, decision.ResourceSHA256...)
	if !decision.Allowed {
		return s.refuse(ctx, rec, start, body, codes.PermissionDenied, decision.RuleID)
	}
	if !s.takeCall(decision.Category) {
		return s.refuse(ctx, rec, start, body, codes.PermissionDenied, "job-budget:"+decision.Category)
	}

	// Start with an empty outgoing metadata set and retain the deadline.
	ctx = metadata.NewOutgoingContext(ctx, nil)
	token, err := s.tokens.Token(ctx)
	if err != nil || token == "" {
		return s.refuse(ctx, rec, start, body, codes.Unavailable, "credential")
	}
	conn, err := s.upstream.connection(decision.Upstream)
	if err != nil {
		return s.refuse(ctx, rec, start, body, codes.PermissionDenied, "upstream")
	}

	rec.RequestSHA256, rec.RequestBytes = digest(decision.Forward), len(decision.Forward)
	rec.Decision = intent
	if err := s.record(&rec, start); err != nil {
		return s.refuse(ctx, rec, start, body, codes.PermissionDenied, "audit")
	}

	// Regional APIs answer INVALID_ARGUMENT without the routing header that
	// Google's clients derive from the request.
	if decision.RoutingParams != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-goog-request-params", decision.RoutingParams)
	}
	var response []byte
	err = conn.Invoke(ctx, fullMethod, decision.Forward, &response, grpc.PerRPCCredentials(bearerToken(token)))
	rec.Decision = forwarded
	rec.UpstreamCode = rpccode.Code(status.Code(err)).String()
	if err == nil {
		rec.ResponseSHA256, rec.ResponseBytes = digest(response), len(response)
	}
	if auditErr := s.record(&rec, start); auditErr != nil {
		return refusal(codes.PermissionDenied, "audit")
	}
	if err != nil {
		return err
	}
	return stream.SendMsg(response)
}

func newRecord(fullMethod string) auditRecord {
	rec := auditRecord{Resources: []string{}, ResourceSHA256: []string{}}
	service, method, _ := strings.Cut(strings.TrimPrefix(fullMethod, "/"), "/")
	if protoreflect.FullName(service).IsValid() && protoreflect.Name(method).IsValid() {
		rec.Service, rec.Method = service, method
	}
	return rec
}

func (s *Server) record(rec *auditRecord, start time.Time) error {
	now := s.now()
	rec.Time = now.UTC()
	rec.DurationMS = now.Sub(start).Milliseconds()
	return s.audit.append(rec)
}

func (s *Server) refuse(ctx context.Context, rec auditRecord, start time.Time, request []byte, code codes.Code, rule string) error {
	rule = strings.ToValidUTF8(rule[:min(len(rule), maxRuleIDBytes)], "")
	rec.RequestSHA256, rec.RequestBytes = digest(request), len(request)
	rec.Decision, rec.RuleID = refused, rule
	if err := s.record(&rec, start); err != nil {
		return refusal(codes.PermissionDenied, "audit")
	}
	if policyDenial(code, rule) {
		s.countDenial(ctx)
	}
	return refusal(code, rule)
}

func policyDenial(code codes.Code, rule string) bool {
	if code != codes.PermissionDenied && code != codes.ResourceExhausted {
		return false
	}
	switch rule {
	case "method", "unary", "decode", "unknown-field", "field":
		return true
	default:
		return strings.HasPrefix(rule, "field:") || strings.HasPrefix(rule, "resource:") || strings.HasPrefix(rule, "condition:")
	}
}

func (s *Server) overDenialLimit() bool {
	return s.denialLimit != 0 && s.denials.Load() > s.denialLimit
}

func (s *Server) countDenial(ctx context.Context) {
	count := s.denials.Add(1)
	if s.denialLimit == 0 || count-1 != s.denialLimit {
		return
	}
	// A client canceling its RPC must not cancel the stop flag write.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	already, err := s.stop.Stop(ctx, "external denials over threshold", "external", s.workID)
	s.stopSet.Store(err == nil && !already)
	s.stopFailed.Store(err != nil)
}

func refusal(code codes.Code, rule string) error {
	return status.Error(code, "gateway refused: "+rule)
}

func (s *Server) checkStop(ctx context.Context) string {
	select {
	case s.stopGate <- struct{}{}:
		defer func() { <-s.stopGate }()
	case <-ctx.Done():
		return "stop-check"
	}
	if s.stopped || s.overDenialLimit() {
		return "stopped"
	}
	if s.now().Before(s.stopUntil) {
		return ""
	}
	flag, err := s.stop.Stopped(ctx)
	if err != nil {
		return "stop-check"
	}
	if flag != nil {
		s.stopped = true
		return "stopped"
	}
	s.stopUntil = s.now().Add(stopCacheTTL)
	return ""
}

func (s *Server) takeCall(category string) bool {
	s.countMu.Lock()
	defer s.countMu.Unlock()
	if s.calls[category] >= s.limits[category] {
		return false
	}
	s.calls[category]++
	return true
}

type callCancelKey struct{}

// Set the deadline before gRPC constructs its transport reader so that it
// bounds RecvMsg, including the wait for the client's half-close.
func limitCall(ctx context.Context, _ *tap.Info) (context.Context, error) {
	limited, cancel := context.WithTimeout(ctx, callTimeout)
	return context.WithValue(limited, callCancelKey{}, cancel), nil
}

func framingCode(err error) codes.Code {
	switch code := status.Code(err); code {
	case codes.ResourceExhausted, codes.DeadlineExceeded, codes.Canceled, codes.Unavailable:
		return code
	default:
		return codes.PermissionDenied
	}
}
