package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/recordservice"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

var (
	errResidual  = errors.New("residual identifier")
	errRefused   = errors.New("scenario refused")
	errTransient = errors.New("transient failure")
	errInvalid   = errors.New("scenario request or result could not be encoded")
	errStopped   = errors.New("run stopped")

	// callLimit bounds each RPC. cleanupLimit bounds the cleanup and sweep that
	// still run after the run context is cancelled.
	callLimit    = 45 * time.Second
	cleanupLimit = 60 * time.Second
)

// A scenario that receives one of these codes is abandoned: it is not recorded,
// because they describe quota, an outage, or the path to the service rather
// than the behavior under test.
//
// The gateway marks its own refusals with "gateway refused:", and refused
// handles those first. Without that prefix, a status that the recorder received
// is the result of the gateway's call to the service, but it does not prove
// that the service answered. The gateway's gRPC client also creates statuses:
// RESOURCE_EXHAUSTED for a response over 4 MiB, UNAVAILABLE for a DNS or TLS
// failure, DEADLINE_EXCEEDED at the gateway's 30-second limit, and INTERNAL for
// a codec error. The recorder cannot tell these from the service's own, so it
// tolerates both, and abandonedTolerance is the only bound on them.
//
// Two cases make the run incomplete at once. If no status was received, the
// gateway or the connection to it failed. UNAUTHENTICATED points to the
// gateway's credential, since the recorder sends none.
var transientCodes = map[codes.Code]bool{
	codes.Unavailable: true, codes.DeadlineExceeded: true, codes.ResourceExhausted: true, codes.Canceled: true,
	codes.Unauthenticated: true, codes.Internal: true, codes.Unknown: true,
}

// A run tolerates abandonedMinimum abandoned scenarios, or abandonedPercent of
// the loaded scenarios if that is more, but never all of them. One more makes
// the run incomplete.
const (
	abandonedMinimum = 3
	abandonedPercent = 2
)

func abandonedTolerance(scenarios int) int {
	return min(max(abandonedMinimum, scenarios*abandonedPercent/100), max(scenarios-1, 0))
}

const (
	reasonRequest = "request could not be built"
	reasonResult  = "result could not be encoded"
)

type recorder struct {
	options
	stderr     io.Writer
	conn       *grpc.ClientConn
	categories map[string]string
	reserved   map[string]int
	modules    map[string]string
	redactor   *recording.Redactor
	result     report
	called     bool
	stopped    bool

	identifiers map[string]string // Pairs of the run's redactor.
	receiverKey string            // Read key of the current scenario's receiver log, if it has one.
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
	if s.UsesReceiver() {
		restore, err := r.openReceiver(ctx, s.Name)
		defer restore()
		if err != nil {
			r.countAbandoned(err)
			return
		}
	}
	out := filepath.Join(r.out, filepath.FromSlash(s.Name)+".jsonl")
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		r.stop()
		return
	}
	err := delivery.WriteNew(out, func(dst io.Writer) error {
		writer, err := recording.NewWriter(redactedWriter{dst, r.redactor}, recording.Header{
			Scenario: s.Name, ScenarioSHA256: s.SHA256, RecordedAt: time.Now().UTC(), Pass: r.pass, Modules: r.scenarioModules(s.Service()),
		})
		if err != nil {
			return err
		}
		return r.runScenario(ctx, s, writer)
	})
	r.countAbandoned(err)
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

// countAbandoned takes the scenario's first failure. A scenario that was refused
// or invalid before its cleanup got a transient code is not abandoned, because
// re-recording must not accept its missing recording.
func (r *recorder) countAbandoned(err error) {
	if !errors.Is(err, errTransient) {
		return
	}
	r.result.Abandoned++
	if r.result.Abandoned > abandonedTolerance(r.result.Scenarios) {
		r.result.Incomplete = true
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
	service := s.Service()
	sweepFailed := false
	for _, parent := range s.SweepParents(r.vars.Project) {
		detach()
		stage := r.sweepParent(active, s.Name, service, parent)
		if stage != "" && active == ctx && ctx.Err() != nil {
			// Repeat only the sweep that was interrupted.
			detach()
			stage = r.sweepParent(active, s.Name, service, parent)
		}
		if stage != "" {
			if !sweepFailed {
				fmt.Fprintf(r.stderr, "recorder: stopping: %s failed in scenario %s\n", stage, r.safe(s.Name))
			}
			sweepFailed = true
			r.stop()
		}
	}
	if r.receiverKey != "" {
		detach()
		r.closeReceiver(active)
	}
	if failed == nil && r.stopped {
		return errStopped
	}
	return failed
}

func (r *recorder) scenarioModules(service recordservice.Service) map[string]string {
	modules := make(map[string]string, len(r.modules))
	for key, version := range r.modules {
		modules[key] = version
	}
	for _, other := range recordservice.Services() {
		if other.Proto != service.Proto {
			delete(modules, other.Module)
		}
	}
	return modules
}

// affordable reports whether the reservation covers the scenario and its sweep.
func (r *recorder) affordable(s scenario.Scenario, repeatable bool) bool {
	need := make(map[string]int)
	for rpc, count := range s.CallCost(repeatable) {
		need[r.category(rpc)] += count
	}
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
	vars := r.vars
	vars.Now = time.Now()
	req, err := step.Resolve(vars, responses)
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
	if harness.IsStep(step.RPC) {
		res, err := r.harnessStep(ctx, name, step.ID, step.RPC, req)
		if err != nil {
			return line, err
		}
		responses[step.ID] = res
		if line.Response, err = recording.MarshalProto(res); err != nil {
			return line, r.invalid(name, step.ID, reasonResult)
		}
		return line, nil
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
		if !received || status.Code(err) == codes.Unauthenticated {
			r.result.Incomplete = true
		}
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

// sweepParent deletes the run's resources under parent until a list shows none
// left. It returns the stage that failed, or an empty string.
func (r *recorder) sweepParent(ctx context.Context, name string, service recordservice.Service, parent string) string {
	listRPC, deleteRPC := service.RPC(service.List), service.RPC(service.Delete)
	list, listErr := scenario.Method(listRPC)
	del, deleteErr := scenario.Method(deleteRPC)
	if listErr != nil || deleteErr != nil {
		return "sweep-list"
	}
	prefix := r.vars.Run + "-"
	request := scenario.Step{RPC: listRPC, Request: map[string]any{
		"parent": parent, "filter": "name:" + prefix, "page_size": 100,
	}}
	numericParent := strings.Replace(parent, "projects/"+r.vars.Project, "projects/"+r.projectNumber, 1)
	for range 5 {
		req, err := request.Resolve(r.vars, nil)
		if err != nil {
			return "sweep-list"
		}
		res := dynamicpb.NewMessage(list.Output())
		_, err = r.invoke(ctx, listRPC, req, res)
		if r.refused(name, "sweep-list", err) || err != nil {
			return "sweep-list"
		}
		fields := res.Descriptor().Fields()
		resources := res.Get(fields.ByName(protoreflect.Name(service.Collection))).List()
		deleted := false
		for i := 0; i < resources.Len(); i++ {
			resource := resources.Get(i).Message()
			fullName := resource.Get(resource.Descriptor().Fields().ByName("name")).String()
			// The service can return canonical names containing a project number.
			path := cmp.Or(service.ResourceID(fullName, parent), service.ResourceID(fullName, numericParent))
			if path == "" {
				return "sweep-list"
			}
			if !strings.HasPrefix(path, prefix) {
				if service.SubstringFilter {
					continue
				}
				return "sweep-list"
			}
			deleteRequest := dynamicpb.NewMessage(del.Input())
			deleteRequest.Set(del.Input().Fields().ByName("name"), protoreflect.ValueOfString(parent+"/"+service.Collection+"/"+path))
			_, err := r.invoke(ctx, deleteRPC, deleteRequest, dynamicpb.NewMessage(del.Output()))
			if r.refused(name, "sweep-delete", err) {
				return "sweep-delete"
			}
			if err == nil {
				r.result.Swept++
			}
			deleted = true
		}
		if deleted {
			// Deletions change the first page. Start from it on the next round.
			delete(request.Request, "page_token")
			continue
		}
		next := res.Get(fields.ByName("next_page_token")).String()
		if next == "" {
			return ""
		}
		request.Request["page_token"] = next
	}
	return "sweep-verify"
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
