package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	_ "cloud.google.com/go/iam/apiv1/iampb"
	_ "cloud.google.com/go/pubsub/v2/apiv1/pubsubpb"
	_ "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/claudeauth"
	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/gateway"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const envExternalServiceAccount = "FACTORY_GCP_EXTERNAL_SERVICE_ACCOUNT"

type options struct {
	listen, policy, audit, summary string
	listenAny                      bool
	runtime                        extpolicy.Runtime
	state                          factorystate.Config
	externalAccount                string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code, err := run(ctx, os.Args[1:], os.Getenv, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
	}
	os.Exit(code)
}

func parseFlags(args []string, getenv func(string) string) (options, error) {
	var opts options
	flags := flag.NewFlagSet("gateway", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.listen, "listen", "", "listen address for the internal Docker network")
	flags.BoolVar(&opts.listenAny, "listen-any", false, "allow a wildcard listen address")
	flags.StringVar(&opts.policy, "policy", "", "policy file")
	flags.StringVar(&opts.runtime.Project, "project", "", "recording project ID")
	flags.StringVar(&opts.runtime.Run, "run", "", "run prefix")
	flags.StringVar(&opts.runtime.TestMember, "test-member", "", "test member email address")
	flags.StringVar(&opts.audit, "audit", "", "new audit JSONL file")
	flags.StringVar(&opts.summary, "summary", "", "new summary JSON file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return opts, errors.New("invalid gateway flags")
	}
	for _, required := range []struct{ name, value string }{
		{"listen", opts.listen}, {"policy", opts.policy}, {"project", opts.runtime.Project},
		{"run", opts.runtime.Run}, {"test-member", opts.runtime.TestMember},
		{"audit", opts.audit}, {"summary", opts.summary},
	} {
		if strings.TrimSpace(required.value) == "" {
			return opts, fmt.Errorf("-%s is required", required.name)
		}
	}

	host, port, err := net.SplitHostPort(opts.listen)
	if err != nil {
		return opts, errors.New("-listen must be a host and port")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return opts, errors.New("-listen requires a numeric port")
	}
	ip, _ := netip.ParseAddr(host)
	if !opts.listenAny && (host == "" || ip.Unmap().IsUnspecified()) {
		return opts, errors.New("wildcard -listen requires -listen-any")
	}
	if filepath.Clean(opts.audit) == filepath.Clean(opts.summary) {
		return opts, errors.New("-audit and -summary must be different files")
	}
	cfg, configured, err := factorystate.ConfigFromEnv(getenv)
	if err != nil {
		return opts, err
	}
	if !configured {
		return opts, errors.New("factory state is required; set " +
			factorystate.EnvProvider + ", " + factorystate.EnvServiceAccount + ", and " + factorystate.EnvBucket)
	}
	opts.state = cfg
	opts.externalAccount = getenv(envExternalServiceAccount)
	if opts.externalAccount == "" {
		return opts, errors.New(envExternalServiceAccount + " is required")
	}
	return opts, nil
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout io.Writer) (int, error) {
	opts, err := parseFlags(args, getenv)
	if err != nil {
		return 2, err
	}
	p, err := policy.Load(opts.policy)
	if err != nil {
		return 2, errors.New("could not load -policy")
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		return 2, errors.New("could not compile external policy")
	}
	var limits policy.CallLimits
	if p.External != nil {
		limits = p.External.Budgets.JobCalls
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	oidc := claudeauth.ConfigFromEnv()
	stop, err := factorystate.New(opts.state, client, oidc)
	if err != nil {
		return 2, err
	}
	tokens, err := factorystate.NewTokenSource(opts.state.Provider, opts.externalAccount, factorystate.CloudPlatformScope, client, oidc)
	if err != nil {
		return 2, errors.New("invalid " + envExternalServiceAccount)
	}
	addr, err := net.ResolveTCPAddr("tcp", opts.listen)
	if err != nil {
		return 2, errors.New("could not resolve -listen")
	}
	if !opts.listenAny && (len(addr.IP) == 0 || addr.IP.IsUnspecified()) {
		return 2, errors.New("wildcard -listen requires -listen-any")
	}
	listener, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return 2, errors.New("could not open -listen")
	}
	defer listener.Close()

	server, err := gateway.New(gateway.Config{
		Engine: engine, Runtime: opts.runtime, JobCalls: limits, Stop: stop, Tokens: tokens, AuditPath: opts.audit,
	})
	if err != nil {
		return 2, errors.New("could not create -audit")
	}
	if err := serve(ctx, server, listener, opts.summary, stdout); err != nil {
		return 1, err
	}
	return 0, nil
}

func serve(ctx context.Context, server *gateway.Server, listener net.Listener, summaryPath string, stdout io.Writer) error {
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Fprintln(stdout, "gateway ready")

	var serveErr error
	select {
	case <-ctx.Done():
	case err := <-done:
		if err != nil {
			serveErr = errors.New("gateway listener failed")
		}
	}
	drain, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	summary, err := server.Shutdown(drain)
	if err != nil {
		serveErr = errors.Join(serveErr, errors.New("could not finish audit or close upstream connections"))
	}
	if err := delivery.WriteNew(summaryPath, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(summary)
	}); err != nil {
		serveErr = errors.Join(serveErr, errors.New("could not write -summary"))
	}
	return serveErr
}
