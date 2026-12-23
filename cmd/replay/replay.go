package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
	"github.com/toshi0607/agent-factory/internal/ticket"
)

const callLimit = 10 * time.Second

var errInterrupted = errors.New("interrupted")

func replay(ctx context.Context, opts options, start emulatorStarter) trainingMetrics {
	report := trainingMetrics{
		summary:     summary{Mode: opts.mode},
		PerRPC:      make(map[string]rpcMetrics),
		Tickets:     ticket.Metrics{ByKind: make(map[string]int), Stale: []string{}},
		ToolErrors:  []string{},
		stepResults: []stepResult{},
	}
	rules, err := loadComparePolicy(opts.policy, opts.mode)
	if err != nil {
		report.ToolErrors = append(report.ToolErrors, err.Error())
		return report
	}
	root := os.DirFS(opts.recordings)
	var names []string
	err = fs.WalkDir(root, ".", func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			report.ToolErrors = append(report.ToolErrors, err.Error())
		} else if !entry.IsDir() && path.Ext(file) == ".jsonl" {
			if entry.Type().IsRegular() {
				names = append(names, strings.TrimSuffix(file, ".jsonl"))
			} else {
				report.ToolErrors = append(report.ToolErrors, file+": expected a regular recording file")
			}
		}
		return nil
	})
	if err != nil {
		report.ToolErrors = append(report.ToolErrors, err.Error())
	}
	slices.Sort(names)
	var issues *ticket.Set
	if opts.issues != "" {
		issues = ticket.NewSet(opts.corpusCommit, rules)
	}
	for _, name := range names {
		if ctx.Err() != nil {
			report.ToolErrors = append(report.ToolErrors, errInterrupted.Error())
			break
		}
		s, recorded, err := loadPair(opts.scenarios, root, name)
		if err != nil {
			report.ToolErrors = append(report.ToolErrors, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		report.Scenarios++
		report.Steps += len(s.Steps)
		matching, pending, results, errs := replayScenario(ctx, opts, start, s, recorded, rules, issues)
		if len(errs) == 0 {
			report.stepResults = append(report.stepResults, results...)
		}
		report.MatchingSteps += matching
		report.PendingSteps += pending
		group := report.PerRPC[s.RPCUnderTest]
		group.Steps += len(s.Steps)
		group.MatchingSteps += matching
		report.PerRPC[s.RPCUnderTest] = group
		for _, err := range errs {
			report.ToolErrors = append(report.ToolErrors, fmt.Sprintf("%s: %v", name, err))
		}
	}
	if report.Steps != 0 {
		report.MatchRate = float64(report.MatchingSteps) / float64(report.Steps)
	}
	if opts.regenerate {
		if len(report.ToolErrors) == 0 {
			opened, closed, err := issues.Regenerate(opts.issues)
			if err != nil {
				report.ToolErrors = append(report.ToolErrors, err.Error())
			}
			report.regeneration = ticketRegeneration{
				Steps: report.Steps, MatchingSteps: report.MatchingSteps, PendingSteps: report.PendingSteps,
				TicketsOpen: issues.Count(), Opened: opened, Closed: closed,
			}
		}
	} else if issues != nil {
		metrics, errs := issues.Write(opts.issues)
		if opts.stepsOut == "" {
			metrics.Opened = nil
		}
		report.Tickets = metrics
		for _, err := range errs {
			report.ToolErrors = append(report.ToolErrors, err.Error())
		}
	}
	return report
}

func loadPair(scenarios string, root fs.FS, name string) (scenario.Scenario, map[string]recording.Step, error) {
	var s scenario.Scenario
	f, err := root.Open(name + ".jsonl")
	if err != nil {
		return s, nil, err
	}
	defer f.Close()
	r, err := recording.NewReader(f)
	if err != nil {
		return s, nil, err
	}
	if r.Header.Scenario != name || strings.Count(name, "/") != 1 {
		return s, nil, errors.New("recording scenario must match <service>/<slug>.jsonl")
	}
	s, violations, err := scenario.LoadFile(scenarios, name+".yaml")
	if err != nil {
		return s, nil, err
	}
	if !strings.EqualFold(r.Header.ScenarioSHA256, s.SHA256) {
		return s, nil, errors.New("scenario_sha256 mismatch")
	}
	if len(violations) != 0 {
		v := violations[0]
		return s, nil, fmt.Errorf("invalid scenario (%s, step %q): %s", v.Rule, v.Step, v.Detail)
	}

	recorded := make(map[string]recording.Step)
	for {
		step, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return s, nil, err
		}
		if _, ok := recorded[step.ID]; ok {
			return s, nil, fmt.Errorf("duplicate recorded step %q", step.ID)
		}
		recorded[step.ID] = step
	}
	for group, steps := range [][]scenario.Step{s.Steps, s.Cleanup} {
		for _, step := range steps {
			baseline, ok := recorded[step.ID]
			if !ok {
				return s, nil, fmt.Errorf("missing recorded step %q", step.ID)
			}
			if baseline.RPC != step.RPC || baseline.Cleanup != (group == 1) {
				return s, nil, fmt.Errorf("recorded RPC or cleanup flag differs for step %q", step.ID)
			}
		}
	}
	if len(recorded) != len(s.Steps)+len(s.Cleanup) {
		return s, nil, errors.New("recording contains steps absent from the scenario")
	}
	return s, recorded, nil
}

func replayScenario(ctx context.Context, opts options, start emulatorStarter, s scenario.Scenario, recorded map[string]recording.Step,
	rules *policy.Compare, issues *ticket.Set,
) (matching, pending int, results []stepResult, errs []error) {
	var env *deliveryEnv // Only for services with deliveries.
	if s.Service().Deliveries {
		var err error
		if env, err = newDeliveryEnv(opts.socketDir); err != nil {
			return 0, 0, nil, []error{err}
		}
		defer func() {
			if err := env.close(); err != nil {
				errs = append(errs, fmt.Errorf("close delivery receiver: %w", err))
			}
		}()
	}
	conn, stop, err := start(opts.emulator, emulatorArgs(opts.emulatorArgs, env)...)
	if err != nil {
		return 0, 0, nil, []error{err}
	}
	defer func() {
		if err := stop(); err != nil {
			errs = append(errs, fmt.Errorf("stop emulator: %w", err))
		}
	}()

	session := compare.NewSession(rules)
	responses := make(map[string]proto.Message)
	if opts.stepsOut != "" {
		results = make([]stepResult, len(s.Steps))
	}
	failed := false
	for group, steps := range [][]scenario.Step{s.Steps, s.Cleanup} {
		cleanup := group == 1
		for i, step := range steps {
			candidate, transportFailed, err := execute(ctx, conn, env, step, cleanup, responses)
			// A cancelled call says nothing about the emulator. Stop without scoring it.
			if ctx.Err() != nil {
				return matching, pending, nil, append(errs, fmt.Errorf("step %s: %w", step.ID, errInterrupted))
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("step %s: %w", step.ID, err))
			}
			var score *stepResult
			if !cleanup && opts.stepsOut != "" {
				_, rpc, _ := strings.Cut(step.RPC, "/")
				results[i] = stepResult{Scenario: s.Name, Step: step.ID, RPC: rpc, Result: "pending"}
				score = &results[i]
			}
			if !cleanup && failed {
				pending++
			}
			if err != nil {
				continue
			}
			baseline := recorded[step.ID]
			diffs := session.Step(baseline, candidate)
			if cleanup || failed || len(errs) != 0 {
				continue
			}
			if len(diffs) == 0 {
				matching++
				if score != nil {
					score.Result, score.Outcome = "match", "same"
				}
				continue
			}
			failed = true
			if score != nil {
				score.Result, score.Outcome = "mismatch", "different"
				if !transportFailed && ticket.Outcome(baseline) == ticket.Outcome(candidate) {
					score.Outcome = "same"
				}
			}
			if issues != nil {
				if err := issues.Add(s.Name, baseline, candidate, diffs); err != nil {
					errs = append(errs, fmt.Errorf("step %s: %w", step.ID, err))
				}
			}
		}
	}
	return matching, pending, results, errs
}

// execute runs one step and, with a delivery environment, the timers that the
// step made due. It reports whether the call failed in the local transport.
func execute(ctx context.Context, conn *grpc.ClientConn, env *deliveryEnv, step scenario.Step, cleanup bool, responses map[string]proto.Message) (recording.Step, bool, error) {
	if env == nil {
		return call(ctx, conn, nil, step, cleanup, responses)
	}
	if harness.IsStep(step.RPC) {
		// An exhausted limit fails the advance in progress, which counts as a
		// transport failure. The caller's context stays valid.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, harnessLimit)
		defer cancel()
	}
	result, transportFailed, err := call(ctx, conn, env, step, cleanup, responses)
	if err != nil {
		return result, transportFailed, err
	}
	if !transportFailed && env.advance(ctx, 0) != nil {
		// A timer callback crashed the emulator or never returned.
		result.Response, result.Skipped = nil, ""
		result.Error, transportFailed = transportError(), true
	}
	return result, transportFailed, env.redact(&result)
}

func transportError() *recording.RPCError {
	return &recording.RPCError{Code: "UNAVAILABLE", Message: "emulator transport failed", Details: []json.RawMessage{}}
}

func call(ctx context.Context, conn *grpc.ClientConn, env *deliveryEnv, step scenario.Step, cleanup bool, responses map[string]proto.Message) (recording.Step, bool, error) {
	result := recording.Step{ID: step.ID, RPC: step.RPC, Cleanup: cleanup}
	vars := scenario.Variables{
		Project: recording.ExampleProject, Run: recording.ExampleRun, TestMember: recording.ExampleTestMember,
	}
	clockFailed := false
	if env != nil {
		vars.Receiver = env.receiver.Address()
		if step.UsesClock() {
			now, err := env.now(ctx)
			vars.Now, clockFailed = now, err != nil
		}
	}
	request, err := step.Resolve(vars, responses)
	if err != nil {
		if unresolved, ok := errors.AsType[*scenario.ResolutionError](err); ok {
			result.Skipped = unresolved.Error()
			return result, false, nil
		}
		return result, false, fmt.Errorf("resolve request: %w", err)
	}
	method, err := scenario.Method(step.RPC)
	if err != nil {
		return result, false, err
	}
	result.Request, err = recording.MarshalProto(request)
	if err != nil {
		return result, false, fmt.Errorf("encode request: %w", err)
	}
	if clockFailed {
		result.Error = transportError()
		return result, true, nil
	}
	if harness.IsStep(step.RPC) {
		if env == nil {
			return result, false, errors.New("harness step without a delivery environment")
		}
		response, err := env.run(ctx, step.RPC, request)
		if errors.Is(err, errClock) {
			result.Error = transportError()
			return result, true, nil
		}
		if err != nil {
			return result, false, err
		}
		responses[step.ID] = response
		result.Response, err = recording.MarshalProto(response)
		return result, false, err
	}
	response := dynamicpb.NewMessage(method.Output())
	var receivedStatus atomic.Bool
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, statusKey{}, &receivedStatus), callLimit)
	defer cancel()
	if err := conn.Invoke(ctx, "/"+step.RPC, request, response); err != nil {
		if !receivedStatus.Load() {
			result.Error = transportError()
			return result, true, nil
		}
		st := status.Convert(err)
		details := st.Proto().GetDetails()
		result.Error = &recording.RPCError{
			Code: rpccode.Code(st.Code()).String(), Message: st.Message(), Details: make([]json.RawMessage, len(details)),
		}
		for i, detail := range details {
			result.Error.Details[i], err = recording.MarshalProto(detail)
			if err != nil {
				return result, false, fmt.Errorf("encode status detail: %w", err)
			}
		}
		return result, false, nil
	}
	responses[step.ID] = response
	result.Response, err = recording.MarshalProto(response)
	if err != nil {
		return result, false, fmt.Errorf("encode response: %w", err)
	}
	return result, false, nil
}
