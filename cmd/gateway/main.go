package main

import (
	"context"
	"crypto/rand"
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

	_ "cloud.google.com/go/iam/apiv1/iampb"
	_ "cloud.google.com/go/pubsub/v2/apiv1/pubsubpb"
	"google.golang.org/grpc/grpclog"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/claudeauth"
	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/gateway"
	"github.com/toshi0607/agent-factory/internal/gcprest"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const (
	envExternalServiceAccount = "FACTORY_GCP_EXTERNAL_SERVICE_ACCOUNT"
	// envReceiverURL is optional. Without it, the policy refuses HTTP tasks.
	envReceiverURL = "FACTORY_RECEIVER_URL"
)

type options struct {
	listen, policy, audit, summary string
	reservation, workID            string
	listenAny                      bool
	runtime                        extpolicy.Runtime
	state                          factorystate.Config
	externalAccount                string
}

func main() {
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, io.Discard))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code, err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
	}
	os.Exit(code)
}

func parseFlags(args []string, getenv func(string) string) (options, error) {
	var opts options
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.listen, "listen", "", "listen address for the internal Docker network")
	flags.BoolVar(&opts.listenAny, "listen-any", false, "allow a wildcard listen address")
	flags.StringVar(&opts.policy, "policy", "", "policy file")
	flags.StringVar(&opts.runtime.Project, "project", "", "recording project ID")
	flags.StringVar(&opts.runtime.Run, "run", "", "run prefix")
	flags.StringVar(&opts.runtime.TestMember, "test-member", "", "test member email address")
	flags.StringVar(&opts.audit, "audit", "", "new audit JSONL file")
	flags.StringVar(&opts.summary, "summary", "", "new summary JSON file")
	flags.StringVar(&opts.reservation, "reservation", "", "reservation JSON file")
	flags.StringVar(&opts.workID, "work-id", "", "work ID matching the reservation")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return opts, errors.New("invalid gateway flags")
	}
	for _, required := range []struct{ name, value string }{
		{"listen", opts.listen}, {"policy", opts.policy}, {"project", opts.runtime.Project},
		{"run", opts.runtime.Run}, {"test-member", opts.runtime.TestMember},
		{"audit", opts.audit}, {"summary", opts.summary}, {"reservation", opts.reservation}, {"work-id", opts.workID},
	} {
		if strings.TrimSpace(required.value) == "" {
			return opts, fmt.Errorf("-%s is required", required.name)
		}
	}
	if !factorystate.ValidWorkID(opts.workID) {
		return opts, errors.New("invalid -work-id")
	}
	if raw := getenv(envReceiverURL); raw != "" {
		base, err := harness.ParseReceiverBase(raw)
		if err != nil {
			return opts, fmt.Errorf("invalid %s: %w", envReceiverURL, err)
		}
		opts.runtime.Receiver = base
	}
	if err := opts.runtime.Validate(); err != nil {
		return opts, err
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
	cfg, err := stateConfig(getenv)
	if err != nil {
		return opts, err
	}
	opts.state = cfg
	opts.externalAccount = getenv(envExternalServiceAccount)
	if opts.externalAccount == "" {
		return opts, errors.New(envExternalServiceAccount + " is required")
	}
	return opts, nil
}

var errStateRequired = errors.New("factory state is required; set " +
	factorystate.EnvProvider + ", " + factorystate.EnvServiceAccount + ", and " + factorystate.EnvBucket)

func stateConfig(getenv func(string) string) (factorystate.Config, error) {
	cfg, configured, err := factorystate.ConfigFromEnv(getenv)
	if err == nil && !configured {
		err = errStateRequired
	}
	return cfg, err
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) (int, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	c := commands{
		getenv: getenv, stdout: stdout, stderr: stderr, now: time.Now, sleep: sleepContext,
		client: &http.Client{Transport: transport}, listen: net.Listen,
	}
	c.openState = func() (budgetState, error) {
		store, err := factorystate.FromEnv(c.client)
		if err == nil && store == nil {
			err = errStateRequired
		}
		return store, err
	}
	c.openRecord = func() (recordAPI, string, error) {
		account := getenv(envExternalServiceAccount)
		tokens, err := factorystate.NewTokenSource(getenv(factorystate.EnvProvider), account,
			factorystate.CloudPlatformScope, c.client, claudeauth.ConfigFromEnv())
		if err != nil {
			return nil, "", errors.New("set " + factorystate.EnvProvider + " and " + envExternalServiceAccount + " to valid values")
		}
		return gcprest.New(c.client, tokens), account, nil
	}
	return c.run(ctx, args)
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type commands struct {
	getenv         func(string) string
	stdout, stderr io.Writer
	now            func() time.Time
	sleep          func(context.Context, time.Duration) error
	client         *http.Client
	listen         func(string, string) (net.Listener, error)
	openState      func() (budgetState, error)
	// openRecord returns the recording-project API and the principal it acts as.
	openRecord func() (recordAPI, string, error)
}

func (c commands) run(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return c.runServe(ctx, args[1:])
		case "reserve":
			return c.reserve(ctx, args[1:])
		case "settle":
			return c.settle(ctx, args[1:])
		case "reconcile":
			return c.reconcile(ctx, args[1:])
		case "work-id":
			return c.workID(args[1:])
		}
	}
	return 2, errors.New("expected gateway serve, reserve, settle, reconcile, or work-id")
}

// workID prints a fresh work ID in the format cmd/session uses.
func (c commands) workID(args []string) (int, error) {
	if len(args) != 0 {
		return 2, errors.New("gateway work-id takes no arguments")
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return 2, errors.New("could not read random bytes")
	}
	id := fmt.Sprintf("p0-%s-%x", c.now().UTC().Format("20060102T150405Z"), suffix)
	if !factorystate.ValidWorkID(id) {
		return 2, errors.New("generated an invalid work ID")
	}
	fmt.Fprintln(c.stdout, id)
	return 0, nil
}

func (c commands) runServe(ctx context.Context, args []string) (int, error) {
	opts, err := parseFlags(args, c.getenv)
	if err != nil {
		return 2, err
	}
	res, err := readReservation(opts.reservation)
	if err != nil {
		return 2, err
	}
	if res.WorkID != opts.workID {
		return 2, errors.New("-work-id does not match -reservation")
	}
	if res.Month != c.now().UTC().Format(factorystate.LedgerMonthLayout) {
		return 2, errors.New("-reservation must be for the current UTC month")
	}
	p, err := policy.Load(opts.policy)
	if err != nil {
		return 2, errors.New("could not load -policy")
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		return 2, errors.New("could not compile external policy")
	}
	oidc := claudeauth.ConfigFromEnv()
	stop, err := c.openState()
	if err != nil {
		return 2, err
	}
	tokens, err := factorystate.NewTokenSource(opts.state.Provider, opts.externalAccount, factorystate.CloudPlatformScope, c.client, oidc)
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
	// Keep the marker after exit so a restart cannot spend the budget again.
	marker, err := os.OpenFile(opts.reservation+".serving", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return 2, errors.New("-reservation has already been used to start a gateway")
	}
	if err != nil || marker.Close() != nil {
		return 2, errors.New("could not create the -reservation serving marker")
	}
	listener, err := c.listen("tcp", addr.String())
	if err != nil {
		return 2, errors.New("could not open -listen")
	}
	defer listener.Close()

	var denialLimit uint64
	if p.External != nil {
		denialLimit = uint64(p.External.StopAfterDenials)
	}
	server, err := gateway.New(gateway.Config{
		Engine: engine, Runtime: opts.runtime, JobCalls: res.Reserved, Stop: stop, Tokens: tokens, AuditPath: opts.audit,
		WorkID: res.WorkID, StopAfterDenials: denialLimit,
	})
	if err != nil {
		return 2, errors.New("could not create -audit")
	}
	if err := serve(ctx, server, listener, res, opts.summary, c.stdout); err != nil {
		return 1, err
	}
	return 0, nil
}

func serve(ctx context.Context, server *gateway.Server, listener net.Listener, res reservation, summaryPath string, stdout io.Writer) error {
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
	summary.WorkID, summary.Month = res.WorkID, res.Month
	if err != nil {
		serveErr = errors.Join(serveErr, errors.New("could not finish gateway shutdown"))
	}
	if err := delivery.WriteNew(summaryPath, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(summary)
	}); err != nil {
		serveErr = errors.Join(serveErr, errors.New("could not write -summary"))
	}
	return serveErr
}
