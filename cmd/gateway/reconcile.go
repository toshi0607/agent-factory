package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/gcprest"
)

const (
	secretManagerService = "google.cloud.secretmanager.v1.SecretManagerService"
	reconcilePoll        = 10 * time.Second
	logWindowSlack       = 60 * time.Second
	maxAuditLine         = 1 << 20
)

// recordAPI is what reconcile reads from the recording project.
type recordAPI interface {
	ListLogEntries(ctx context.Context, project, filter string) ([]gcprest.LogEntry, error)
	ListSecretNames(ctx context.Context, project, filter string) ([]string, error)
}

// logMapping says which audit resource a forwarded call is recorded under in
// Cloud Audit Logs, and how to normalise the logged resourceName to it.
type logMapping struct {
	resource  int
	normalize func(logged, project string) string
}

var (
	versionSuffix = regexp.MustCompile(`/versions/[0-9]+$`)
	projectNumber = regexp.MustCompile(`^[0-9]{1,20}$`)
	runPrefix     = regexp.MustCompile(`^[a-z][a-z0-9]{5,20}$`)
	projectIDFlag = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// Rows follow what the recording project logged on 2026-11-29. A forwarded
// method without a row is an error, not a guess.
var secretManagerLogs = map[string]logMapping{
	// Admin Activity; resourceName is the new secret, the audit's second resource (parent + secret_id).
	"CreateSecret": {resource: 1},
	// Data Access; resourceName is the requested secret, also for NOT_FOUND (status.code 5).
	"GetSecret": {resource: 0},
	// Admin Activity; resourceName is the deleted secret.
	"DeleteSecret": {resource: 0},
	// Admin Activity; resourceName is the new version (.../versions/<n>), the audit only knows the parent secret.
	"AddSecretVersion": {resource: 0, normalize: func(logged, _ string) string { return versionSuffix.ReplaceAllString(logged, "") }},
	// Data Access; resourceName is the requested version.
	"AccessSecretVersion": {resource: 0},
	// Data Access; resourceName was the project or empty.
	"ListSecrets": {resource: 0, normalize: func(logged, project string) string {
		if logged == "" {
			return "projects/" + project
		}
		return logged
	}},
	// Not observed (the acceptance run refuses it); assumed to be logged on the secret.
	"SetIamPolicy": {resource: 0},
}

type callKey struct {
	Method   string `json:"method"`
	Resource string `json:"resource"`
	Code     string `json:"code"`
}

type callCount struct {
	callKey
	Count int `json:"count"`
}

type reconcileResult struct {
	Expected              int         `json:"expected"`
	Actual                int         `json:"actual"`
	Polls                 int         `json:"polls"`
	MissingInCloudLogs    []callCount `json:"missing_in_cloud_logs"`
	UnexpectedInCloudLogs []callCount `json:"unexpected_in_cloud_logs"`
	LeftoverResources     []string    `json:"leftover_resources"`
	Matched               bool        `json:"matched"`
}

type reconcileOptions struct {
	audit, project, number, run, out string
	wait                             time.Duration
}

func (c commands) reconcile(ctx context.Context, args []string) (int, error) {
	flags := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts reconcileOptions
	flags.StringVar(&opts.audit, "audit", "", "gateway audit JSONL file")
	flags.StringVar(&opts.project, "project", "", "recording project ID")
	flags.StringVar(&opts.number, "project-number", "", "recording project number, if Cloud Audit Logs records it")
	flags.StringVar(&opts.run, "run", "", "run prefix")
	flags.StringVar(&opts.out, "out", "", "new result JSON file")
	flags.DurationVar(&opts.wait, "wait", 180*time.Second, "how long to wait for Cloud Audit Logs")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid reconcile flags")
	}
	switch {
	case strings.TrimSpace(opts.audit) == "" || strings.TrimSpace(opts.out) == "":
		return 2, errors.New("-audit and -out are required")
	case !projectIDFlag.MatchString(opts.project):
		return 2, errors.New("invalid -project")
	case !runPrefix.MatchString(opts.run):
		return 2, errors.New("invalid -run")
	case opts.number != "" && !projectNumber.MatchString(opts.number):
		return 2, errors.New("invalid -project-number")
	case opts.wait < 0:
		return 2, errors.New("invalid -wait")
	}
	if _, err := os.Lstat(opts.out); !errors.Is(err, os.ErrNotExist) {
		return 2, errors.New("-out must be a new file")
	}
	expected, since, err := readForwarded(opts.audit)
	if err != nil {
		return 2, err
	}
	api, principal, err := c.openRecord()
	if err != nil {
		return 2, err
	}
	filter := fmt.Sprintf(`protoPayload.serviceName="secretmanager.googleapis.com" AND `+
		`protoPayload.authenticationInfo.principalEmail="%s" AND timestamp>="%s"`,
		principal, since.Add(-logWindowSlack).UTC().Format(time.RFC3339Nano))

	result := reconcileResult{Expected: total(expected)}
	deadline := c.now().Add(opts.wait)
	for {
		entries, err := api.ListLogEntries(ctx, opts.project, filter)
		if err != nil {
			return 2, err
		}
		result.Polls++
		actual := loggedCalls(entries, opts)
		result.Actual = total(actual)
		result.MissingInCloudLogs = difference(expected, actual)
		result.UnexpectedInCloudLogs = difference(actual, expected)
		if len(result.MissingInCloudLogs) == 0 && len(result.UnexpectedInCloudLogs) == 0 {
			result.Matched = true
			break
		}
		if !c.now().Before(deadline) {
			break
		}
		if err := c.sleep(ctx, reconcilePoll); err != nil {
			return 2, errors.New("reconcile was cancelled")
		}
	}

	// Listing is itself a logged ListSecrets call, so it runs after the last log query.
	names, err := api.ListSecretNames(ctx, opts.project, "name:"+opts.run)
	if err != nil {
		return 2, err
	}
	result.LeftoverResources = []string{}
	for _, name := range names {
		_, rest, ok := strings.Cut(strings.TrimPrefix(name, "projects/"), "/")
		if ok && strings.HasPrefix(name, "projects/") && strings.HasPrefix(rest, "secrets/"+opts.run+"-") {
			result.LeftoverResources = append(result.LeftoverResources, name)
		}
	}
	if err := delivery.WriteNew(opts.out, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}); err != nil {
		return 2, errors.New("could not write -out")
	}
	if !result.Matched || len(result.LeftoverResources) > 0 {
		return 1, nil
	}
	return 0, nil
}

// readForwarded returns the forwarded Secret Manager calls as a multiset and
// the time of the earliest audit record.
func readForwarded(path string) (map[callKey]int, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, errors.New("could not read -audit")
	}
	defer f.Close()
	expected := make(map[callKey]int)
	var first time.Time
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), maxAuditLine)
	invalid := errors.New("invalid -audit record")
	for scanner.Scan() {
		var rec struct {
			Time         time.Time `json:"time"`
			Service      string    `json:"service"`
			Method       string    `json:"method"`
			Resources    []string  `json:"resources"`
			Decision     string    `json:"decision"`
			UpstreamCode string    `json:"upstream_code"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil || rec.Time.IsZero() {
			return nil, time.Time{}, invalid
		}
		if first.IsZero() || rec.Time.Before(first) {
			first = rec.Time
		}
		if rec.Decision != "forwarded" || rec.Service != secretManagerService {
			continue
		}
		mapping, ok := secretManagerLogs[rec.Method]
		if !ok {
			return nil, time.Time{}, errors.New("forwarded Secret Manager method has no Cloud Audit Logs mapping")
		}
		if mapping.resource >= len(rec.Resources) || rec.UpstreamCode == "" {
			return nil, time.Time{}, invalid
		}
		expected[callKey{rec.Method, rec.Resources[mapping.resource], rec.UpstreamCode}]++
	}
	if err := scanner.Err(); err != nil {
		return nil, time.Time{}, errors.New("could not read -audit")
	}
	if first.IsZero() {
		return nil, time.Time{}, errors.New("-audit has no records")
	}
	return expected, first, nil
}

func loggedCalls(entries []gcprest.LogEntry, opts reconcileOptions) map[callKey]int {
	actual := make(map[callKey]int)
	seen := make(map[[2]string]bool)
	for _, entry := range entries {
		if entry.InsertID != "" {
			id := [2]string{entry.LogName, entry.InsertID}
			if seen[id] {
				continue
			}
			seen[id] = true
		}
		method := entry.ProtoPayload.MethodName
		method = method[strings.LastIndexByte(method, '.')+1:]
		resource := entry.ProtoPayload.ResourceName
		if opts.number != "" {
			if rest, ok := strings.CutPrefix(resource, "projects/"+opts.number); ok && (rest == "" || rest[0] == '/') {
				resource = "projects/" + opts.project + rest
			}
		}
		if mapping, ok := secretManagerLogs[method]; ok && mapping.normalize != nil {
			resource = mapping.normalize(resource, opts.project)
		}
		actual[callKey{method, resource, rpccode.Code(entry.StatusCode()).String()}]++
	}
	return actual
}

// difference lists the calls in a beyond their count in b.
func difference(a, b map[callKey]int) []callCount {
	out := []callCount{}
	for key, count := range a {
		if extra := count - b[key]; extra > 0 {
			out = append(out, callCount{key, extra})
		}
	}
	slices.SortFunc(out, func(x, y callCount) int {
		return strings.Compare(x.Method+"\x00"+x.Resource+"\x00"+x.Code, y.Method+"\x00"+y.Resource+"\x00"+y.Code)
	})
	return out
}

func total(calls map[callKey]int) int {
	n := 0
	for _, count := range calls {
		n += count
	}
	return n
}
