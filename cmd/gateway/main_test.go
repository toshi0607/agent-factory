package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/gateway"
	"github.com/toshi0607/agent-factory/internal/policy"
)

var requiredFlags = []string{
	"-listen", "172.18.0.1:50051", "-policy", "../../policy/google-cloud-emulator.yaml", "-project", "recording-test",
	"-run", "runtest", "-test-member", "test@example.com", "-audit", "audit.jsonl", "-summary", "summary.json",
	"-work-id", "work-1", "-reservation", "reservation.json",
}

var gatewayEnv = map[string]string{
	factorystate.EnvProvider:       "projects/123456789/locations/global/workloadIdentityPools/factory-pool/providers/github-main",
	factorystate.EnvServiceAccount: "factory-state@factory-project.iam.gserviceaccount.com",
	factorystate.EnvBucket:         "factory-state-test",
	envExternalServiceAccount:      "recording@recording-project.iam.gserviceaccount.com",
}

func TestParseFlags(t *testing.T) {
	for _, tc := range []struct {
		name, listen, missingEnv, want string
		listenAny                      bool
	}{
		{name: "valid IPv4"},
		{name: "valid IPv6", listen: "[fd00::1]:50051"},
		{name: "IPv4 wildcard", listen: "0.0.0.0:50051", want: "-listen-any"},
		{name: "IPv6 wildcard", listen: "[::]:50051", want: "-listen-any"},
		{name: "mapped wildcard", listen: "[::ffff:0.0.0.0]:50051", want: "-listen-any"},
		{name: "implicit wildcard", listen: ":50051", want: "-listen-any"},
		{name: "intentional wildcard", listen: "0.0.0.0:50051", listenAny: true},
		{name: "invalid address", listen: "172.18.0.1", want: "-listen"},
		{name: "invalid port", listen: "172.18.0.1:99999", want: "-listen"},
		{name: "missing provider", missingEnv: factorystate.EnvProvider, want: factorystate.EnvProvider},
		{name: "missing state account", missingEnv: factorystate.EnvServiceAccount, want: factorystate.EnvServiceAccount},
		{name: "missing state bucket", missingEnv: factorystate.EnvBucket, want: factorystate.EnvBucket},
		{name: "missing recording account", missingEnv: envExternalServiceAccount, want: envExternalServiceAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := slices.Clone(requiredFlags)
			if tc.listen != "" {
				args[1] = tc.listen
			}
			if tc.listenAny {
				args = append(args, "-listen-any")
			}
			_, err := parseFlags(args, func(name string) string {
				if name == tc.missingEnv {
					return ""
				}
				return gatewayEnv[name]
			})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseFlags = %v; want error about %s", err, tc.want)
			}
			for _, value := range gatewayEnv {
				if strings.Contains(err.Error(), value) {
					t.Fatal("configuration error exposed the environment")
				}
			}
		})
	}
	for i := 0; i < len(requiredFlags); i += 2 {
		name := requiredFlags[i]
		t.Run("missing "+name, func(t *testing.T) {
			args := slices.Delete(slices.Clone(requiredFlags), i, i+2)
			code, err := run(t.Context(), append([]string{"serve"}, args...), func(name string) string { return gatewayEnv[name] }, io.Discard, io.Discard)
			if code != 2 || err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("run = %d, %v; want configuration error about %s", code, err, name)
			}
		})
	}
}

func TestParseFlagsReceiverURL(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", ""},
		{"https://receiver.example", "https://receiver.example"},
		{"https://Receiver.Example/", "https://receiver.example"},
		{"http://receiver.example", "invalid"},
		{"https://receiver.example:8443", "invalid"},
		{"https://receiver.example/r", "invalid"},
		{"https://receiver.example?x=1", "invalid"},
		{"https://receiver.example?", "invalid"},
		{"https://receiver.example/#x", "invalid"},
		{"https://user:pass@receiver.example", "invalid"},
		{"https://127.0.0.1", "invalid"},
		{"https://localhost", "invalid"},
		{"receiver.example", "invalid"},
	} {
		opts, err := parseFlags(requiredFlags, func(name string) string {
			if name == envReceiverURL {
				return tc.raw
			}
			return gatewayEnv[name]
		})
		if tc.want == "invalid" {
			if err == nil || !strings.Contains(err.Error(), envReceiverURL) || strings.Contains(err.Error(), "receiver.example") {
				t.Errorf("%q: error = %v", tc.raw, err)
			}
		} else if err != nil || opts.runtime.Receiver != tc.want {
			t.Errorf("%q: receiver = %q, %v, want %q", tc.raw, opts.runtime.Receiver, err, tc.want)
		}
	}
}

func TestRunRejectsInvalidRecordingAccountBeforeListen(t *testing.T) {
	const badAccount = "private-config-value"
	var stdout strings.Builder
	c := testCommands(&fakeBudgetState{}, io.Discard)
	c.stdout = &stdout
	args := slices.Clone(requiredFlags)
	args[slices.Index(args, "-reservation")+1] = writeReservationForMonth(t, "work-1", "2026-11")
	c.getenv = func(name string) string {
		if name == envExternalServiceAccount {
			return badAccount
		}
		return gatewayEnv[name]
	}
	code, err := c.run(t.Context(), append([]string{"serve"}, args...))
	if code != 2 || err == nil || !strings.Contains(err.Error(), envExternalServiceAccount) ||
		strings.Contains(err.Error(), badAccount) || stdout.Len() != 0 {
		t.Fatalf("run = %d, %v, stdout %q", code, err, stdout.String())
	}
}

type readyListener struct {
	net.Listener
	ready func()
}

func (l readyListener) Accept() (net.Conn, error) {
	l.ready()
	return l.Listener.Accept()
}

func TestServeClaimsReservationBeforeListening(t *testing.T) {
	for _, tc := range []struct {
		name               string
		preexistingSummary bool
		wantCode           int
	}{
		{"clean shutdown", false, 0},
		{"summary write failure", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCommands(&fakeBudgetState{}, io.Discard)
			// testCommands uses a local December timestamp that is still November UTC.
			path := writeReservationForMonth(t, "work-1", "2026-11")
			marker := path + ".serving"
			dir := t.TempDir()
			summaryPath := filepath.Join(dir, "summary.json")
			if tc.preexistingSummary {
				writeBudgetFile(t, summaryPath, "existing")
			}
			args := slices.Clone(requiredFlags)
			args[slices.Index(args, "-reservation")+1] = path
			args[slices.Index(args, "-audit")+1] = filepath.Join(dir, "audit.jsonl")
			args[slices.Index(args, "-summary")+1] = summaryPath
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			listens := 0
			c.listen = func(_, _ string) (net.Listener, error) {
				listens++
				if info, err := os.Stat(marker); err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("marker before listen = %v, %v", info, err)
				}
				return readyListener{Listener: bufconn.Listen(1 << 10), ready: cancel}, nil
			}
			code, err := c.runServe(ctx, args)
			if code != tc.wantCode || (err != nil) != tc.preexistingSummary || listens != 1 {
				t.Fatalf("first serve = %d, %v, listens = %d", code, err, listens)
			}
			args[slices.Index(args, "-audit")+1] = filepath.Join(dir, "another-audit.jsonl")
			code, err = c.runServe(t.Context(), args)
			if code != 2 || err == nil || !strings.Contains(err.Error(), "already been used") || listens != 1 {
				t.Fatalf("second serve = %d, %v, listens = %d", code, err, listens)
			}
		})
	}
}

type unusedSources struct{}

func (unusedSources) Stopped(context.Context) (*factorystate.StopFlag, error) { return nil, nil }
func (unusedSources) Stop(context.Context, string, string, string) (bool, error) {
	panic("stop flag unexpectedly set")
}

func (unusedSources) Token(context.Context) (string, error) {
	panic("default-denied call requested credentials")
}

func TestServeWritesSummaryOnShutdown(t *testing.T) {
	engine, err := extpolicy.Load(policy.Policy{}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	auditPath, summaryPath := filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "summary.json")
	server, err := gateway.New(gateway.Config{Engine: engine, Stop: unusedSources{}, Tokens: unusedSources{}, AuditPath: auditPath})
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1 << 20)
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var stdout strings.Builder
	done := make(chan error, 1)
	res := reservation{WorkID: "work-1", Month: "2026-11"}
	go func() { done <- serve(ctx, server, listener, res, summaryPath, &stdout) }()

	conn, err := grpc.NewClient("passthrough:///gateway", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	err = conn.Invoke(ctx, "/test.Service/Unknown", &emptypb.Empty{}, &emptypb.Empty{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("call = %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "gateway ready\n" {
		t.Errorf("stdout = %q", stdout.String())
	}
	data, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	var summary gateway.Summary
	if err := json.Unmarshal(data, &summary); err != nil {
		t.Fatal(err)
	}
	if !summary.CleanShutdown || summary.AuditError || summary.WorkID != res.WorkID || summary.Month != res.Month ||
		summary.FirstSeq != 1 || summary.LastSeq != 1 ||
		summary.Categories[""] != (gateway.CategoryCounts{Refused: 1}) || summary.Rules["method"] != 1 {
		t.Errorf("summary = %+v", summary)
	}
}
