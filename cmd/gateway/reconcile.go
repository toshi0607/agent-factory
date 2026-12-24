package main

import (
	"bufio"
	"cmp"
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
	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/gateway"
	"github.com/toshi0607/agent-factory/internal/gcprest"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recordservice"
)

const (
	reconcilePoll  = 10 * time.Second
	logWindowSlack = 60 * time.Second
	maxAuditLine   = 1 << 20
)

// recordAPI is what reconcile reads from the recording project.
type recordAPI interface {
	ListLogEntries(ctx context.Context, project, filter string) ([]gcprest.LogEntry, error)
	ListResourceNames(ctx context.Context, service recordservice.Service, project, filter string) ([]string, error)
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
	queueID       = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	resourceHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)

	errAuditSequence = errors.New("non-increasing -audit sequence or duplicate final record")
)

// The acceptance rows follow observations from 2026-11-29. A forwarded
// method without a row is a mismatch.
var serviceLogs = map[string]map[string]logMapping{
	recordservice.SecretManager: {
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
		// Recording rows use the requested secret, the list parent, or the requested version.
		"UpdateSecret":         {resource: 0},
		"ListSecretVersions":   {resource: 0},
		"GetSecretVersion":     {resource: 0},
		"DisableSecretVersion": {resource: 0},
		"EnableSecretVersion":  {resource: 0},
		"DestroySecretVersion": {resource: 0},
		"GetIamPolicy":         {resource: 0},
		// Google documents no Cloud Audit Logs entry for this method; mayBeUnlogged
		// accepts its absence.
		"TestIamPermissions": {resource: 0},
	},
	// Observed on 2026-12-24 with one real call per method and a recording of 74
	// scenarios. CreateQueue is logged on the location, unlike CreateSecret, and
	// the other calls on the requested resource or list parent. An UpdateQueue that
	// creates its queue is also logged on the location, and only
	// protoPayload.request.queue.name identifies the queue. GetQueue,
	// DeleteQueue, and RunTask are also logged for NOT_FOUND, and RunTask for
	// RESOURCE_EXHAUSTED. GetIamPolicy and SetIamPolicy left no entry for
	// NOT_FOUND, and TestIamPermissions and CreateTask left none at all.
	recordservice.CloudTasks: {
		"CreateQueue": {resource: 0},
		"ListQueues":  {resource: 0},
		"GetQueue":    {resource: 0},
		// Logged on the location when it creates the queue; see upsertedQueue.
		"UpdateQueue":        {resource: 0},
		"DeleteQueue":        {resource: 0},
		"PurgeQueue":         {resource: 0},
		"PauseQueue":         {resource: 0},
		"ResumeQueue":        {resource: 0},
		"GetIamPolicy":       {resource: 0},
		"SetIamPolicy":       {resource: 0},
		"TestIamPermissions": {resource: 0},
		"ListTasks":          {resource: 0},
		"GetTask":            {resource: 0},
		"DeleteTask":         {resource: 0},
		"RunTask":            {resource: 0},
		// Google documents that CreateTask does not generate an audit log.
		"CreateTask": {resource: 0},
	},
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

// callIdentity tells calls apart by the SHA-256 of the full resource name.
// Reports show only the shortened name in callKey. The digest is empty for
// audit records written before the gateway recorded it.
type callIdentity struct {
	callKey
	service string
	digest  string
}

type unmappedCall struct {
	Service  string `json:"service"`
	Method   string `json:"method"`
	Resource string `json:"resource"`
}

type unmappedCount struct {
	unmappedCall
	Count int `json:"count"`
}

type unfinishedIntent struct {
	Seq      uint64 `json:"seq"`
	Method   string `json:"method"`
	Resource string `json:"resource"`
}

type reconcileResult struct {
	Expected              int                `json:"expected"`
	Actual                int                `json:"actual"`
	Polls                 int                `json:"polls"`
	MissingInCloudLogs    []callCount        `json:"missing_in_cloud_logs"`
	UnloggedOptional      int                `json:"unlogged_optional"`
	UnexpectedInCloudLogs []callCount        `json:"unexpected_in_cloud_logs"`
	LeftoverResources     []string           `json:"leftover_resources"`
	UnreconciledForwarded []unmappedCount    `json:"unreconciled_forwarded"`
	UnfinishedIntents     []unfinishedIntent `json:"unfinished_intents"`
	GatewayUnclean        bool               `json:"gateway_unclean"`
	Matched               bool               `json:"matched"`
	Outcome               string             `json:"outcome"`
}

type reconcileOptions struct {
	audit, summary, project, number, run, out string
	wait                                      time.Duration
}

func (c commands) reconcile(ctx context.Context, args []string) (int, error) {
	flags := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts reconcileOptions
	flags.StringVar(&opts.audit, "audit", "", "gateway audit JSONL file")
	flags.StringVar(&opts.summary, "summary", "", "gateway summary JSON file")
	flags.StringVar(&opts.project, "project", "", "recording project ID")
	flags.StringVar(&opts.number, "project-number", "", "recording project number, if Cloud Audit Logs records it")
	flags.StringVar(&opts.run, "run", "", "run prefix")
	flags.StringVar(&opts.out, "out", "", "new result JSON file")
	flags.DurationVar(&opts.wait, "wait", 180*time.Second, "how long to wait for Cloud Audit Logs")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid reconcile flags")
	}
	switch {
	case strings.TrimSpace(opts.audit) == "" || strings.TrimSpace(opts.summary) == "" || strings.TrimSpace(opts.out) == "":
		return 2, errors.New("-audit, -summary, and -out are required")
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
	result := reconcileResult{
		GatewayUnclean:        !cleanGatewaySummary(opts.summary),
		UnreconciledForwarded: []unmappedCount{},
		UnfinishedIntents:     []unfinishedIntent{},
	}
	f, err := os.Open(opts.audit)
	if err != nil {
		if result.GatewayUnclean {
			return writeReconcileResult(opts.out, result)
		}
		return 2, errors.New("could not read -audit")
	}
	defer f.Close()
	expected, since, err := readForwarded(f, &result)
	// A write failure can leave a partial audit line. Report the unclean
	// gateway and any intents recorded before it.
	if err != nil && !result.GatewayUnclean {
		return 2, err
	}
	result.Expected = total(expected)
	if len(result.UnreconciledForwarded) > 0 || len(result.UnfinishedIntents) > 0 {
		return writeReconcileResult(opts.out, result)
	}
	if since.IsZero() {
		if result.GatewayUnclean {
			return writeReconcileResult(opts.out, result)
		}
		return 2, errors.New("-audit has no records")
	}
	// An unclean gateway still has its Cloud Audit Logs read: an operation
	// that Google recorded and the gateway did not is a mismatch either way.
	api, principal, err := c.openRecord()
	if err != nil {
		return 2, err
	}
	var hosts []string
	for _, service := range recordservice.Services() {
		hosts = append(hosts, fmt.Sprintf(`protoPayload.serviceName=%q`, service.Host))
	}
	filter := fmt.Sprintf(`(%s) AND `+
		`protoPayload.authenticationInfo.principalEmail="%s" AND timestamp>="%s"`,
		strings.Join(hosts, " OR "), principal, since.Add(-logWindowSlack).UTC().Format(time.RFC3339Nano))

	deadline := c.now().Add(opts.wait)
	// With no call that must appear, an early match proves nothing: wait the
	// full period so that a call from outside the gateway can still show up.
	_, optional := missingCalls(expected, nil)
	waitFull := optional == result.Expected
	previousMatch := false
	var actual map[callIdentity]int
	for {
		entries, err := api.ListLogEntries(ctx, opts.project, filter)
		if err != nil {
			return 2, err
		}
		result.Polls++
		actual = loggedCalls(entries, opts, expected)
		result.Actual = total(actual)
		result.MissingInCloudLogs, result.UnloggedOptional = missingCalls(expected, actual)
		result.UnexpectedInCloudLogs = difference(actual, expected)
		if len(result.UnexpectedInCloudLogs) > 0 {
			// A later poll can fill in missing entries, but cannot resolve this discrepancy.
			break
		}
		matches := len(result.MissingInCloudLogs) == 0
		if matches && previousMatch && (!waitFull || !c.now().Before(deadline)) {
			result.Matched = true
			break
		}
		// Allow a confirmation poll even if the first match reaches the deadline.
		if !matches && !c.now().Before(deadline) {
			break
		}
		previousMatch = matches
		if err := c.sleep(ctx, reconcilePoll); err != nil {
			return 2, errors.New("reconcile was cancelled")
		}
	}

	// Listing is itself audited, so it runs after the last log query.
	active := make(map[string]bool)
	for call := range expected {
		active[call.service] = true
	}
	for call := range actual {
		active[call.service] = true
	}
	result.LeftoverResources = []string{}
	for _, service := range recordservice.Services() {
		// Preserve the project-wide secret check for acceptance and old audits.
		// A regional scan is needed only when the run involves that service.
		if service.Regional && !active[service.Proto] {
			continue
		}
		filter := "name:" + opts.run
		if service.SubstringFilter {
			filter += "-"
		}
		names, err := api.ListResourceNames(ctx, service, opts.project, filter)
		if err != nil {
			if len(result.UnexpectedInCloudLogs) > 0 {
				// Keep the mismatch verdict if the subsequent resource check fails.
				code, writeErr := writeReconcileResult(opts.out, result)
				return code, errors.Join(err, writeErr)
			}
			return 2, err
		}
		for _, name := range names {
			root, _, _ := strings.Cut(strings.TrimPrefix(name, "projects/"), "/")
			if parent := service.Parent(name, root); parent != "" && strings.HasPrefix(service.ResourceID(name, parent), opts.run+"-") {
				result.LeftoverResources = append(result.LeftoverResources, name)
			}
		}
	}
	return writeReconcileResult(opts.out, result)
}

func writeReconcileResult(path string, result reconcileResult) (int, error) {
	exit := 0
	if result.GatewayUnclean {
		result.Matched = false
	}
	switch {
	case len(result.UnreconciledForwarded) > 0, len(result.UnfinishedIntents) > 0, len(result.UnexpectedInCloudLogs) > 0:
		result.Outcome, exit = "mismatch", 1
	// An unclean gateway alone shows only that the comparison could not run.
	case result.GatewayUnclean, len(result.MissingInCloudLogs) > 0, len(result.LeftoverResources) > 0:
		result.Outcome, exit = "incomplete", 4
	default:
		result.Outcome = "match"
	}
	if err := delivery.WriteNew(path, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}); err != nil {
		return 2, errors.New("could not write -out")
	}
	return exit, nil
}

func cleanGatewaySummary(path string) bool {
	data, err := os.ReadFile(path)
	var summary gateway.Summary
	return err == nil && json.Unmarshal(data, &summary) == nil &&
		summary.CleanShutdown && !summary.AuditError && strings.TrimSpace(summary.WorkID) != ""
}

// readForwarded returns the forwarded calls as a multiset and
// the time of the earliest audit record. It records calls it cannot reconcile.
func readForwarded(r io.Reader, result *reconcileResult) (map[callIdentity]int, time.Time, error) {
	expected := make(map[callIdentity]int)
	unmapped := make(map[unmappedCall]int)
	pending := make(map[uint64]unfinishedIntent)
	var first time.Time
	var lastSeq uint64
	var readErr error
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), maxAuditLine)
	invalid := errors.New("invalid -audit record")
	for scanner.Scan() {
		var rec struct {
			Seq            uint64    `json:"seq"`
			Time           time.Time `json:"time"`
			Service        string    `json:"service"`
			Method         string    `json:"method"`
			Resources      []string  `json:"resources"`
			ResourceSHA256 []string  `json:"resource_sha256"`
			Decision       string    `json:"decision"`
			UpstreamCode   string    `json:"upstream_code"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil || rec.Time.IsZero() ||
			(rec.Decision != "intent" && rec.Decision != "forwarded" && rec.Decision != "refused") {
			readErr = invalid
			break
		}
		if first.IsZero() || rec.Time.Before(first) {
			first = rec.Time
		}
		var resource string
		if len(rec.Resources) > 0 {
			resource = rec.Resources[0]
		}
		// Each new sequence increases. A final record can close an earlier
		// intent after newer calls because the gateway handles calls concurrently.
		_, hasIntent := pending[rec.Seq]
		if rec.Decision != "intent" && hasIntent {
			delete(pending, rec.Seq)
		} else {
			if rec.Seq <= lastSeq {
				return nil, time.Time{}, errAuditSequence
			}
			lastSeq = rec.Seq
		}
		if rec.Decision == "intent" {
			pending[rec.Seq] = unfinishedIntent{rec.Seq, rec.Method, resource}
		}
		// Receiver log calls do not reach a Google API, so no log entry can match them.
		if rec.Decision != "forwarded" || rec.Service == harness.ReceiverLogService {
			continue
		}
		mapping, ok := serviceLogs[rec.Service][rec.Method]
		if !ok {
			unmapped[unmappedCall{rec.Service, rec.Method, resource}]++
			continue
		}
		if mapping.resource >= len(rec.Resources) || rec.UpstreamCode == "" {
			readErr = invalid
			break
		}
		call := callIdentity{callKey: callKey{rec.Method, rec.Resources[mapping.resource], rec.UpstreamCode}, service: rec.Service}
		if rec.ResourceSHA256 != nil {
			if len(rec.ResourceSHA256) != len(rec.Resources) || !resourceHash.MatchString(rec.ResourceSHA256[mapping.resource]) {
				readErr = invalid
				break
			}
			call.digest = rec.ResourceSHA256[mapping.resource]
		}
		expected[call]++
	}
	if err := scanner.Err(); err != nil {
		readErr = errors.New("could not read -audit")
	}
	for call, count := range unmapped {
		result.UnreconciledForwarded = append(result.UnreconciledForwarded, unmappedCount{call, count})
	}
	slices.SortFunc(result.UnreconciledForwarded, func(a, b unmappedCount) int {
		return cmp.Or(cmp.Compare(a.Service, b.Service), cmp.Compare(a.Method, b.Method), cmp.Compare(a.Resource, b.Resource))
	})
	for _, intent := range pending {
		result.UnfinishedIntents = append(result.UnfinishedIntents, intent)
	}
	slices.SortFunc(result.UnfinishedIntents, func(a, b unfinishedIntent) int { return cmp.Compare(a.Seq, b.Seq) })
	return expected, first, readErr
}

// loggedCalls keys each entry by the digest of its full resource name. It uses
// the shortened name alone only where an older audit record has no digest.
func loggedCalls(entries []gcprest.LogEntry, opts reconcileOptions, expected map[callIdentity]int) map[callIdentity]int {
	actual := make(map[callIdentity]int)
	seen := make(map[[2]string]bool)
	for _, entry := range entries {
		if entry.InsertID != "" {
			id := [2]string{entry.LogName, entry.InsertID}
			if seen[id] {
				continue
			}
			seen[id] = true
		}
		fullMethod := entry.ProtoPayload.MethodName
		i := strings.LastIndexByte(fullMethod, '.') + 1
		service, method := strings.TrimSuffix(fullMethod[:i], "."), fullMethod[i:]
		// The host identifies the service even if the logged method has another prefix.
		if config := recordservice.ByHost(entry.ProtoPayload.ServiceName); config.Proto != "" {
			service = config.Proto
		}
		resource := entry.ProtoPayload.ResourceName
		config := recordservice.ByProto(service)
		if config.Regional {
			resource = strings.TrimPrefix(resource, "//"+config.Host+"/")
		}
		resource = withProjectID(resource, opts.number, opts.project)
		if service == recordservice.CloudTasks && method == "UpdateQueue" {
			// The request holds the name as the caller sent it, with either project form.
			name := withProjectID(entry.ProtoPayload.Request.QueueName, opts.number, opts.project)
			if queue := upsertedQueue(config, resource, name, opts.project); queue != "" {
				resource = queue
			}
		}
		if mapping, ok := serviceLogs[service][method]; ok && mapping.normalize != nil {
			resource = mapping.normalize(resource, opts.project)
		}
		// The gateway audit shortens long names; reports show that form.
		call := callIdentity{callKey: callKey{method, extpolicy.AuditResourceName(resource), rpccode.Code(entry.StatusCode()).String()}, service: service}
		if expected[call] == 0 {
			call.digest = extpolicy.ResourceDigest(resource)
		}
		actual[call]++
	}
	return actual
}

// upsertedQueue returns the queue that an UpdateQueue entry logged on location
// names in its request. It returns "" if location is not a location, or if the
// name is absent, malformed, or in another location. The entry then stays on
// the location, where it matches no forwarded call.
func upsertedQueue(service recordservice.Service, location, name, project string) string {
	if location == "" || service.Parent(location, project) != location ||
		!queueID.MatchString(service.ResourceID(name, location)) {
		return ""
	}
	return name
}

// withProjectID replaces the project number in a resource name, if number is set.
func withProjectID(name, number, project string) string {
	if number != "" {
		if rest, ok := strings.CutPrefix(name, "projects/"+number); ok && (rest == "" || rest[0] == '/') {
			return "projects/" + project + rest
		}
	}
	return name
}

// missingCalls lists the expected calls beyond their count in actual. It counts
// calls that Cloud Audit Logs does not reliably record separately.
func missingCalls(expected, actual map[callIdentity]int) ([]callCount, int) {
	required := make(map[callIdentity]int)
	optional := 0
	for call, count := range expected {
		n := count - actual[call]
		switch {
		case n <= 0:
		case mayBeUnlogged(call):
			optional += n
		default:
			required[call] = n
		}
	}
	return difference(required, nil), optional
}

// mayBeUnlogged reports whether Cloud Audit Logs may omit a call:
// TestIamPermissions and CreateTask (documented as unlogged), calls the service
// rejected with INVALID_ARGUMENT or ABORTED (observed 2026-12-01 and 2026-12-02:
// most such calls were not logged), and Cloud Tasks GetIamPolicy and SetIamPolicy
// with NOT_FOUND (observed 2026-12-24: none was logged), and Cloud Tasks calls
// rejected with PERMISSION_DENIED (observed 2026-12-24: one was not logged; assumed for every method).
// When such a call is logged, it must still match a forwarded call.
func mayBeUnlogged(call callIdentity) bool {
	switch {
	case call.Method == "TestIamPermissions", call.Method == "CreateTask",
		call.Code == "INVALID_ARGUMENT", call.Code == "ABORTED":
		return true
	case call.service == recordservice.CloudTasks && call.Code == "PERMISSION_DENIED":
		return true
	case call.Method == "GetIamPolicy", call.Method == "SetIamPolicy":
		return call.service == recordservice.CloudTasks && call.Code == "NOT_FOUND"
	}
	return false
}

// difference lists the calls in a beyond their count in b.
func difference(a, b map[callIdentity]int) []callCount {
	type extra struct {
		callIdentity
		count int
	}
	var extras []extra
	for key, count := range a {
		if n := count - b[key]; n > 0 {
			extras = append(extras, extra{key, n})
		}
	}
	slices.SortFunc(extras, func(x, y extra) int {
		return strings.Compare(x.Method+"\x00"+x.Resource+"\x00"+x.Code+"\x00"+x.digest, y.Method+"\x00"+y.Resource+"\x00"+y.Code+"\x00"+y.digest)
	})
	out := []callCount{}
	for _, e := range extras {
		out = append(out, callCount{e.callKey, e.count})
	}
	return out
}

func total(calls map[callIdentity]int) int {
	n := 0
	for _, count := range calls {
		n += count
	}
	return n
}
