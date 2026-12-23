package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/toshi0607/agent-factory/internal/clientisolation"
	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/recordservice"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const policyPath = "/etc/factory/policy.yaml"

type options struct {
	addr, scenarios, out, projectNumber, recorderAccount, reservation string
	vars                                                              scenario.Variables
	pass, reservedRead, reservedWrite                                 int
	interval                                                          time.Duration
}

type refusal struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
	Reason   string `json:"reason"`
}

// transient identifies a step that got a transient code or no gRPC status.
type transient struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
	Code     string `json:"code"`
}

type report struct {
	Scenarios int         `json:"scenarios"`
	Recorded  int         `json:"recorded"`
	Refused   []refusal   `json:"refused"`
	Transient []transient `json:"transient"`
	Invalid   []refusal   `json:"invalid"`
	// Abandoned counts the scenarios whose first failure is listed in Transient.
	Abandoned  int            `json:"abandoned"`
	Residual   int            `json:"residual"`
	Swept      int            `json:"swept"`
	Incomplete bool           `json:"incomplete"`
	Calls      map[string]int `json:"calls"`
	// ReceiverLogsLeft counts scenarios whose receiver log could not be deleted.
	ReceiverLogsLeft int `json:"receiver_logs_left,omitzero"`
}

func newReport(calls map[string]int) report {
	return report{Refused: []refusal{}, Transient: []transient{}, Invalid: []refusal{}, Calls: calls}
}

var projectNumberPattern = regexp.MustCompile(`^[1-9][0-9]{5,19}$`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, clientisolation.Check, policyPath)
	stop()
	os.Exit(code)
}

func parseOptions(args []string) (options, bool) {
	var opts options
	flags := flag.NewFlagSet("recorder", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.addr, "addr", "gateway:8443", "gateway address")
	flags.StringVar(&opts.scenarios, "scenarios", "", "scenario directory")
	flags.StringVar(&opts.out, "out", "", "recording output directory")
	flags.StringVar(&opts.vars.Project, "project", "", "recording project ID")
	flags.StringVar(&opts.projectNumber, "project-number", "", "recording project number")
	flags.StringVar(&opts.vars.Run, "run", "", "run prefix")
	flags.StringVar(&opts.vars.TestMember, "test-member", "", "test member email")
	flags.StringVar(&opts.recorderAccount, "recorder-account", "", "recording service account email")
	pass := flags.String("pass", "", "recording pass")
	flags.DurationVar(&opts.interval, "interval", 200*time.Millisecond, "pause between RPCs")
	flags.StringVar(&opts.reservation, "reservation", "", "gateway reservation JSON file")
	flags.IntVar(&opts.reservedRead, "reserved-read", 0, "reserved reads per service")
	flags.IntVar(&opts.reservedWrite, "reserved-write", 0, "reserved writes per service")
	if flags.Parse(args) != nil || flags.NArg() != 0 || opts.addr == "" || opts.scenarios == "" || opts.out == "" ||
		!projectNumberPattern.MatchString(opts.projectNumber) || opts.recorderAccount == "" ||
		(*pass != "1" && *pass != "2") || opts.interval < 0 || (opts.reservation == "" && (opts.reservedRead < 1 || opts.reservedWrite < 1)) {
		return opts, false
	}
	opts.pass = int((*pass)[0] - '0')
	runtime := extpolicy.Runtime{Project: opts.vars.Project, Run: opts.vars.Run, TestMember: opts.vars.TestMember}
	return opts, runtime.Validate() == nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, checkIsolation func(context.Context) clientisolation.Result, policyFile string, dialOptions ...grpc.DialOption) int {
	result := newReport(map[string]int{"total": 0})
	result.Incomplete = true
	opts, ok := parseOptions(args)
	if !ok {
		fmt.Fprintln(stderr, "recorder: invalid flags")
	} else if isolation := checkIsolation(ctx); !isolation.EnvAbsent || !isolation.NetworkOK() {
		fmt.Fprintln(stderr, "recorder: isolation check failed")
	} else {
		result = record(ctx, opts, stderr, policyFile, dialOptions)
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil || result.Incomplete || result.Residual > 0 {
		return 1
	}
	return 0
}

func record(ctx context.Context, opts options, stderr io.Writer, policyFile string, dialOptions []grpc.DialOption) report {
	categories, calls := callCategories(policyFile)
	identifiers := map[string]string{
		opts.vars.Project:    recording.ExampleProject,
		opts.projectNumber:   recording.ExampleProjectNumber,
		opts.vars.TestMember: recording.ExampleTestMember,
		opts.recorderAccount: recording.ExampleRecorder,
		opts.vars.Run:        recording.ExampleRun,
	}
	r := recorder{
		options: opts, stderr: stderr, categories: categories, modules: moduleVersions(),
		result: newReport(calls), identifiers: identifiers, redactor: recording.NewRedactor(identifiers),
	}
	scenarios, violations, err := scenario.Load(opts.scenarios)
	r.result.Scenarios = len(scenarios)
	if err != nil || len(violations) != 0 {
		fmt.Fprintln(stderr, "recorder: could not load valid scenarios")
		r.result.Incomplete = true
		return r.result
	}
	if categories == nil {
		fmt.Fprintln(stderr, "recorder: could not read the call categories needed for the budget")
		r.result.Incomplete = true
		return r.result
	}
	r.reserved, err = reservedCalls(opts, calls)
	if err != nil {
		fmt.Fprintln(stderr, "recorder: could not read the reservation")
		r.result.Incomplete = true
		return r.result
	}
	slices.SortFunc(scenarios, func(a, b scenario.Scenario) int { return cmp.Compare(a.Name, b.Name) })
	defaults := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry(),
		grpc.WithStatsHandler(statusTracker{}),
	}
	conn, err := grpc.NewClient(opts.addr, append(defaults, dialOptions...)...)
	if err != nil {
		fmt.Fprintln(stderr, "recorder: could not configure gateway client")
		r.result.Incomplete = true
		return r.result
	}
	defer conn.Close()
	r.conn = conn
	for _, s := range scenarios {
		if ctx.Err() != nil {
			r.stop()
			break
		}
		r.recordScenario(ctx, s)
		if r.stopped {
			break
		}
	}
	if r.result.Recorded == 0 {
		r.result.Incomplete = true
	}
	if r.result.ReceiverLogsLeft > 0 {
		fmt.Fprintln(stderr, "recorder: could not delete every receiver log")
	}
	if r.result.Incomplete {
		fmt.Fprintln(stderr, "recorder: run incomplete")
	}
	return r.result
}

func moduleVersions() map[string]string {
	modules := make(map[string]string)
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			// Only the modules that provide the service definitions belong in the header.
			if !strings.HasPrefix(dep.Path, "cloud.google.com/go/") {
				continue
			}
			if dep.Replace != nil {
				if dep.Replace.Version != "" {
					modules[dep.Path] = dep.Replace.Version
				}
				continue
			}
			modules[dep.Path] = dep.Version
		}
	}
	return modules
}

func callCategories(file string) (map[string]string, map[string]int) {
	p, err := policy.Load(file)
	if err != nil || p.External == nil {
		return nil, map[string]int{"total": 0}
	}
	categories := make(map[string]string)
	counts := make(map[string]int)
	for _, service := range recordservice.Services() {
		for method, rules := range p.External.Services[service.Proto].Methods {
			categories[service.RPC(method)] = rules.Category
			counts[rules.Category] = 0
		}
	}
	if len(counts) == 0 {
		return nil, map[string]int{"total": 0}
	}
	return categories, counts
}

func reservedCalls(opts options, categories map[string]int) (map[string]int, error) {
	if opts.reservation != "" {
		data, err := os.ReadFile(opts.reservation)
		var file struct {
			Reserved map[string]int `json:"reserved"`
		}
		if err != nil || json.Unmarshal(data, &file) != nil || len(file.Reserved) == 0 {
			return nil, fmt.Errorf("invalid reservation")
		}
		for category, count := range file.Reserved {
			if _, ok := categories[category]; !ok || count <= 0 {
				return nil, fmt.Errorf("invalid reservation category or count")
			}
		}
		return file.Reserved, nil
	}
	reserved := make(map[string]int)
	for category := range categories {
		switch {
		case strings.HasSuffix(category, "-read"):
			reserved[category] = opts.reservedRead
		case strings.HasSuffix(category, "-write"):
			reserved[category] = opts.reservedWrite
		}
	}
	return reserved, nil
}
