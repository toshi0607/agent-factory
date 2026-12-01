package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const secretManagerService = "google.cloud.secretmanager.v1.SecretManagerService"

var (
	errResidual  = errors.New("residual identifier")
	errRefused   = errors.New("scenario refused")
	errTransient = errors.New("transport or gateway failure")
	errInvalid   = errors.New("scenario request or result could not be encoded")
	errStopped   = errors.New("run stopped")

	// callLimit bounds each RPC. cleanupLimit bounds the cleanup and sweep that
	// still run after the run context is cancelled.
	callLimit    = 45 * time.Second
	cleanupLimit = 60 * time.Second
)

// These codes describe the transport, the gateway, or quota rather than the
// behavior under test, so a scenario that receives one is not recorded. The
// recorder sends no credentials, so UNAUTHENTICATED, INTERNAL, and UNKNOWN can
// only come from the gateway or the transport.
var transientCodes = map[codes.Code]bool{
	codes.Unavailable: true, codes.DeadlineExceeded: true, codes.ResourceExhausted: true, codes.Canceled: true,
	codes.Unauthenticated: true, codes.Internal: true, codes.Unknown: true,
}

const (
	reasonRequest = "request could not be built"
	reasonResult  = "result could not be encoded"
)

type recorder struct {
	options
	conn       *grpc.ClientConn
	categories map[string]string
	reserved   map[string]int
	modules    map[string]string
	redactor   *recording.Redactor
	result     report
	called     bool
	stopped    bool
}

// stop ends the run after the current scenario and marks it incomplete.
func (r *recorder) stop() {
	r.stopped = true
	r.result.Incomplete = true
}

func (r *recorder) recordScenario(ctx context.Context, s scenario.Scenario) {
	// The relative path itself must be safe to publish.
	if r.redactor.Residual([]byte(s.Name)) {
		r.result.Residual++
		return
	}
	// The sweep repeats on a fresh context if a cancellation interrupts it.
	if !r.affordable(s, ctx.Err() == nil) {
		r.stop()
		return
	}
	out := filepath.Join(r.out, filepath.FromSlash(s.Name)+".jsonl")
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		r.stop()
		return
	}
	err := delivery.WriteNew(out, func(dst io.Writer) error {
		writer, err := recording.NewWriter(redactedWriter{dst, r.redactor}, recording.Header{
			Scenario: s.Name, ScenarioSHA256: s.SHA256, RecordedAt: time.Now().UTC(), Pass: r.pass, Modules: r.modules,
		})
		if err != nil {
			return err
		}
		return r.runScenario(ctx, s, writer)
	})
	switch {
	case err == nil:
		r.result.Recorded++
	case errors.Is(err, errResidual):
		r.result.Residual++
	case errors.Is(err, errRefused), errors.Is(err, errTransient), errors.Is(err, errInvalid), errors.Is(err, errStopped):
	default:
		r.stop()
	}
}

// runScenario executes the steps until the first failure, then every cleanup
// step and the sweep. It returns nil only when every line was written.
func (r *recorder) runScenario(ctx context.Context, s scenario.Scenario, writer *recording.Writer) error {
	active := ctx
	cancel := context.CancelFunc(func() {})
	defer func() { cancel() }()
	// After cancellation, finish the cleanup and sweep on a fresh, bounded context.
	detach := func() {
		if active == ctx && ctx.Err() != nil {
			active, cancel = context.WithTimeout(context.WithoutCancel(ctx), cleanupLimit)
		}
	}
	responses := make(map[string]proto.Message)
	var failed error
	for _, group := range []struct {
		steps   []scenario.Step
		cleanup bool
	}{{s.Steps, false}, {s.Cleanup, true}} {
		for _, step := range group.steps {
			if failed != nil && !group.cleanup {
				break
			}
			if group.cleanup {
				detach()
			}
			line, err := r.execute(active, s.Name, step, responses)
			if err != nil {
				failed = cmp.Or(failed, err)
				continue
			}
			if failed == nil {
				line.Cleanup = group.cleanup
				failed = writer.WriteStep(line)
			}
		}
	}
	detach()
	swept := r.sweep(active, s.Name)
	if !swept && active == ctx && ctx.Err() != nil {
		// The cancellation arrived during the sweep. Repeat it on a fresh context.
		detach()
		swept = r.sweep(active, s.Name)
	}
	if !swept {
		r.stop()
	}
	if failed == nil && r.stopped {
		return errStopped
	}
	return failed
}

// affordable reports whether the remaining reservation covers every step and
// cleanup call of s plus the sweep: two lists (before and after its deletes),
// one more list when the sweep can repeat, and one delete per CreateSecret.
func (r *recorder) affordable(s scenario.Scenario, repeatable bool) bool {
	need := make(map[string]int)
	for _, step := range slices.Concat(s.Steps, s.Cleanup) {
		need[r.category(step.RPC)]++
		if step.RPC == secretManagerService+"/CreateSecret" {
			need[r.category(secretManagerService+"/DeleteSecret")]++
		}
	}
	lists := 2
	if repeatable {
		lists++
	}
	need[r.category(secretManagerService+"/ListSecrets")] += lists
	for category, n := range need {
		if r.result.Calls[category]+n > r.reserved[category] {
			return false
		}
	}
	return true
}

func (r *recorder) category(rpc string) string {
	return callCategory(r.categories[rpc], r.categories != nil)
}

func (r *recorder) execute(ctx context.Context, name string, step scenario.Step, responses map[string]proto.Message) (recording.Step, error) {
	line := recording.Step{ID: step.ID, RPC: step.RPC}
	req, err := step.Resolve(r.vars, responses)
	if unresolved, ok := errors.AsType[*scenario.ResolutionError](err); ok {
		line.Skipped = unresolved.Error()
		return line, nil
	}
	if err != nil {
		return line, r.invalid(name, step.ID, reasonRequest)
	}
	line.Request, err = recording.MarshalProto(req)
	if err != nil {
		return line, r.invalid(name, step.ID, reasonRequest)
	}
	method, err := scenario.Method(step.RPC)
	if err != nil {
		return line, r.invalid(name, step.ID, reasonRequest)
	}
	res := dynamicpb.NewMessage(method.Output())
	received, err := r.invoke(ctx, step.RPC, req, res)
	if ctx.Err() != nil {
		r.stop()
		return line, errStopped
	}
	if r.refused(name, step.ID, err) {
		return line, errRefused
	}
	if err != nil && (!received || transientCodes[status.Code(err)]) {
		r.result.Incomplete = true
		r.result.Transient = append(r.result.Transient, transient{
			r.safe(name), r.safe(step.ID), rpccode.Code(status.Code(err)).String(),
		})
		return line, errTransient
	}
	if err != nil {
		got := status.Convert(err)
		line.Error = &recording.RPCError{Code: rpccode.Code(got.Code()).String(), Message: got.Message()}
		// Status.Details unpacks these messages. Use the wire Any values to
		// preserve their type URLs when encoding the same details as protojson.
		for _, detail := range got.Proto().GetDetails() {
			raw, err := recording.MarshalProto(detail)
			if err != nil {
				return line, r.invalid(name, step.ID, reasonResult)
			}
			line.Error.Details = append(line.Error.Details, raw)
		}
		return line, nil
	}
	responses[step.ID] = res
	line.Response, err = recording.MarshalProto(res)
	if err != nil {
		return line, r.invalid(name, step.ID, reasonResult)
	}
	return line, nil
}

// invalid lists a scenario that failed locally. The fixed reason keeps error
// text, which can quote request values, out of the report.
func (r *recorder) invalid(name, step, reason string) error {
	r.result.Invalid = append(r.result.Invalid, refusal{r.safe(name), r.safe(step), reason})
	return errInvalid
}

// invoke reports whether the call received a gRPC status from the server.
func (r *recorder) invoke(ctx context.Context, rpc string, req, res proto.Message) (bool, error) {
	if r.called && r.interval > 0 {
		timer := time.NewTimer(r.interval)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r.called = true
	r.result.Calls[r.category(rpc)]++
	var received atomic.Bool
	call, cancel := context.WithTimeout(context.WithValue(ctx, statusKey{}, &received), callLimit)
	defer cancel()
	err := r.conn.Invoke(call, "/"+rpc, req, res)
	return received.Load(), err
}

func callCategory(name string, byCategory bool) string {
	if name != "" {
		return name
	}
	if byCategory {
		return "uncategorized"
	}
	return "total"
}

func (r *recorder) refused(name, step string, err error) bool {
	if err == nil {
		return false
	}
	got := status.Convert(err)
	reason, ok := strings.CutPrefix(got.Message(), "gateway refused:")
	if !ok {
		return false
	}
	reason = strings.TrimSpace(reason)
	// Budget exhaustion and gateway-side refusals end the run.
	if got.Code() != codes.PermissionDenied || strings.HasPrefix(reason, "job-budget:") ||
		reason == "job-budget" || reason == "audit" || reason == "upstream" {
		r.stop()
	}
	r.result.Refused = append(r.result.Refused, refusal{r.safe(name), r.safe(step), r.safe(reason)})
	return true
}

// safe keeps identifiers out of report metadata.
func (r *recorder) safe(value string) string {
	data, _ := json.Marshal(value)
	out, err := r.redactor.Redact(data)
	if err != nil || r.redactor.Residual(out) || json.Unmarshal(out, &value) != nil {
		return "[redacted]"
	}
	return value
}

func (r *recorder) sweep(ctx context.Context, scenarioName string) bool {
	parent := "projects/" + r.vars.Project
	prefix := r.vars.Run + "-"
	req := &smpb.ListSecretsRequest{Parent: parent, Filter: "name:" + prefix, PageSize: 100}
	for range 5 {
		res := new(smpb.ListSecretsResponse)
		_, err := r.invoke(ctx, secretManagerService+"/ListSecrets", req, res)
		if r.refused(scenarioName, "sweep-list", err) || err != nil {
			return false
		}
		if len(res.Secrets) == 0 {
			if res.NextPageToken == "" {
				return true
			}
			req.PageToken = res.NextPageToken
			continue
		}
		for _, secret := range res.Secrets {
			name := secret.GetName()
			// Responses can use the project number in canonical resource names.
			// Send only IDs confirmed to belong to this run, under the policy's project ID.
			project, path, ok := strings.Cut(strings.TrimPrefix(name, "projects/"), "/")
			id, validID := strings.CutPrefix(path, "secrets/"+prefix)
			if !strings.HasPrefix(name, "projects/") || !ok || (project != r.vars.Project && project != r.projectNumber) ||
				!validID || strings.Contains(id, "/") {
				return false
			}
			_, err := r.invoke(ctx, secretManagerService+"/DeleteSecret", &smpb.DeleteSecretRequest{
				Name: parent + "/" + path,
			}, new(emptypb.Empty))
			if r.refused(scenarioName, "sweep-delete", err) {
				return false
			}
			if err == nil {
				r.result.Swept++
			}
		}
		// Deletions change the first page. Start from it on the next round.
		req.PageToken = ""
	}
	return false
}

type redactedWriter struct {
	dst      io.Writer
	redactor *recording.Redactor
}

func (w redactedWriter) Write(line []byte) (int, error) {
	clean, err := w.redactor.Redact(line)
	if err != nil {
		return 0, err
	}
	if w.redactor.Residual(clean) {
		return 0, errResidual
	}
	if _, err := w.dst.Write(append(clean, '\n')); err != nil {
		return 0, err
	}
	return len(line), nil
}

type statusKey struct{}

// statusTracker distinguishes a server's gRPC status from a local failure.
type statusTracker struct{}

func (statusTracker) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (statusTracker) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if _, ok := event.(*stats.InTrailer); ok {
		if received, ok := ctx.Value(statusKey{}).(*atomic.Bool); ok {
			received.Store(true)
		}
	}
}

func (statusTracker) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (statusTracker) HandleConn(context.Context, stats.ConnStats) {}
