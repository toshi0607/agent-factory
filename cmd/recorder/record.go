package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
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
	errResidual = errors.New("residual identifier")
	errRefused  = errors.New("scenario refused")
)

type recorder struct {
	options
	conn       *grpc.ClientConn
	categories map[string]string
	modules    map[string]string
	redactor   *recording.Redactor
	result     report
	called     bool
}

func (r *recorder) recordScenario(ctx context.Context, s scenario.Scenario) {
	// The relative path itself must be safe to publish.
	if r.redactor.Residual([]byte(s.Name)) {
		r.result.Residual++
		return
	}
	out := filepath.Join(r.out, filepath.FromSlash(s.Name)+".jsonl")
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		r.result.Incomplete = true
		return
	}
	err := delivery.WriteNew(out, func(dst io.Writer) error {
		writer, err := recording.NewWriter(redactedWriter{dst, r.redactor}, recording.Header{
			Scenario: s.Name, ScenarioSHA256: s.SHA256, RecordedAt: time.Now().UTC(), Pass: r.pass, Modules: r.modules,
		})
		if err != nil {
			return err
		}
		responses := make(map[string]proto.Message)
		var failed error
		for _, group := range []struct {
			steps   []scenario.Step
			cleanup bool
		}{{s.Steps, false}, {s.Cleanup, true}} {
			for _, step := range group.steps {
				line, err := r.execute(ctx, s.Name, step, responses)
				switch {
				case err != nil && failed == nil:
					failed = err
				case failed == nil:
					line.Cleanup = group.cleanup
					failed = writer.WriteStep(line)
					if failed != nil && !errors.Is(failed, errResidual) {
						r.result.Incomplete = true
					}
				}
				if err != nil && !errors.Is(err, errRefused) {
					r.result.Incomplete = true
				}
				if failed != nil && !group.cleanup {
					break
				}
			}
		}
		if !r.sweep(ctx, s.Name) || ctx.Err() != nil {
			r.result.Incomplete = true
		}
		if r.result.Incomplete && failed == nil {
			return errors.New("incomplete scenario")
		}
		return failed
	})
	switch {
	case err == nil:
		r.result.Recorded++
	case errors.Is(err, errResidual):
		r.result.Residual++
	case errors.Is(err, errRefused):
	default:
		r.result.Incomplete = true
	}
}

func (r *recorder) execute(ctx context.Context, name string, step scenario.Step, responses map[string]proto.Message) (recording.Step, error) {
	line := recording.Step{ID: step.ID, RPC: step.RPC}
	req, err := step.Resolve(r.vars, responses)
	if unresolved, ok := errors.AsType[*scenario.ResolutionError](err); ok {
		line.Skipped = unresolved.Error()
		return line, nil
	}
	if err != nil {
		return line, err
	}
	line.Request, err = recording.MarshalProto(req)
	if err != nil {
		return line, err
	}
	method, err := scenario.Method(step.RPC)
	if err != nil {
		return line, err
	}
	res := dynamicpb.NewMessage(method.Output())
	err = r.invoke(ctx, step.RPC, req, res)
	if ctx.Err() != nil {
		return line, ctx.Err()
	}
	if r.refused(name, step.ID, err) {
		return line, errRefused
	}
	if err != nil {
		got := status.Convert(err)
		line.Error = &recording.RPCError{Code: rpccode.Code(got.Code()).String(), Message: got.Message()}
		// Status.Details unpacks these messages. Use the wire Any values to
		// preserve their type URLs when encoding the same details as protojson.
		for _, detail := range got.Proto().GetDetails() {
			raw, err := recording.MarshalProto(detail)
			if err != nil {
				return line, err
			}
			line.Error.Details = append(line.Error.Details, raw)
		}
		return line, nil
	}
	responses[step.ID] = res
	line.Response, err = recording.MarshalProto(res)
	return line, err
}

func (r *recorder) invoke(ctx context.Context, rpc string, req, res proto.Message) error {
	if r.called && r.interval > 0 {
		timer := time.NewTimer(r.interval)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.called = true
	r.result.Calls[callCategory(r.categories[rpc], r.categories != nil)]++
	call, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return r.conn.Invoke(call, "/"+rpc, req, res)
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
	if got.Code() != codes.PermissionDenied || strings.HasPrefix(reason, "job-budget:") ||
		reason == "job-budget" || reason == "audit" || reason == "upstream" {
		r.result.Incomplete = true
	}
	// Refusal text is report metadata. Keep identifiers out of it as well.
	safe := func(value string) string {
		data, _ := json.Marshal(value)
		out, err := r.redactor.Redact(data)
		if err != nil || r.redactor.Residual(out) || json.Unmarshal(out, &value) != nil {
			return "[redacted]"
		}
		return value
	}
	r.result.Refused = append(r.result.Refused, refusal{safe(name), safe(step), safe(reason)})
	return true
}

func (r *recorder) sweep(ctx context.Context, scenarioName string) bool {
	parent := "projects/" + r.vars.Project
	prefix := r.vars.Run + "-"
	req := &smpb.ListSecretsRequest{Parent: parent, Filter: "name:" + prefix, PageSize: 100}
	for range 5 {
		res := new(smpb.ListSecretsResponse)
		err := r.invoke(ctx, secretManagerService+"/ListSecrets", req, res)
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
			err := r.invoke(ctx, secretManagerService+"/DeleteSecret", &smpb.DeleteSecretRequest{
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
