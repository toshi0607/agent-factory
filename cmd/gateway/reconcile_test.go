package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/gcprest"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recordservice"
)

const (
	secretManagerService = recordservice.SecretManager
	recProject           = "recording-test"
	recRun               = "rabc123def45"
	recPrincipal         = "recording@recording-project.iam.gserviceaccount.com"
)

var recStart = time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type staticToken struct{}

func (staticToken) Token(context.Context) (string, error) { return "test-token", nil }

func secretName(id string) string { return "projects/" + recProject + "/secrets/" + recRun + "-" + id }

// auditFixture mirrors the gateway records of an acceptance run.
func auditFixture(t *testing.T) string {
	t.Helper()
	secret := secretName("a")
	lines := []map[string]any{
		{"decision": "refused", "service": secretManagerService, "method": "UpdateSecret", "rule_id": "method"},
		{"decision": "intent", "service": secretManagerService, "method": "CreateSecret", "resources": []string{"projects/" + recProject, secret}},
		{"decision": "forwarded", "service": secretManagerService, "method": "AddSecretVersion", "resources": []string{secret}, "upstream_code": "OK"},
		{"seq": 2, "decision": "forwarded", "service": secretManagerService, "method": "CreateSecret", "resources": []string{"projects/" + recProject, secret}, "upstream_code": "OK"},
		{"decision": "forwarded", "service": secretManagerService, "method": "AccessSecretVersion", "resources": []string{secret + "/versions/1"}, "upstream_code": "OK"},
		{"decision": "forwarded", "service": secretManagerService, "method": "GetSecret", "resources": []string{secret}, "upstream_code": "OK"},
		{"decision": "forwarded", "service": secretManagerService, "method": "GetSecret", "resources": []string{secretName("missing")}, "upstream_code": "NOT_FOUND"},
		{"decision": "forwarded", "service": secretManagerService, "method": "ListSecrets", "resources": []string{"projects/" + recProject}, "upstream_code": "OK"},
		{"decision": "forwarded", "service": secretManagerService, "method": "DeleteSecret", "resources": []string{secret}, "upstream_code": "OK"},
		{"decision": "forwarded", "service": secretManagerService, "method": "GetSecret", "resources": []string{secretName("missing")}, "upstream_code": "NOT_FOUND"},
		{"decision": "refused", "service": secretManagerService, "method": "GetSecret", "resources": []string{secretName("missing")}, "rule_id": "job-budget:sm-read"},
	}
	var b strings.Builder
	for i, line := range lines {
		if line["seq"] == nil {
			line["seq"] = i + 1
		}
		line["time"] = recStart.Add(time.Duration(i) * time.Second)
		if line["resources"] == nil {
			line["resources"] = []string{}
		}
		data, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(data, '\n'))
	}
	return reconcileFixture(t, "audit.jsonl", b.String())
}

func reconcileFixture(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func cleanSummaryFixture(t *testing.T) string {
	t.Helper()
	return reconcileFixture(t, "summary.json", `{"clean_shutdown":true,"work_id":"test-work"}`)
}

func entry(id, method, resource string, code int) map[string]any {
	payload := map[string]any{
		"methodName":   "google.cloud.secretmanager.v1.SecretManagerService." + method,
		"resourceName": resource,
	}
	if code != 0 {
		payload["status"] = map[string]any{"code": code, "message": "secret recording-test was not found"}
	}
	return map[string]any{"logName": "projects/recording-test/logs/cloudaudit.googleapis.com%2Fdata_access", "insertId": id, "protoPayload": payload}
}

// matchingEntries is what Cloud Audit Logs records for auditFixture.
func matchingEntries() []map[string]any {
	secret := secretName("a")
	return []map[string]any{
		entry("1", "CreateSecret", secret, 0),
		entry("2", "AddSecretVersion", secret+"/versions/1", 0),
		entry("3", "AccessSecretVersion", secret+"/versions/1", 0),
		entry("4", "GetSecret", secret, 0),
		entry("5", "GetSecret", secretName("missing"), 5),
		entry("6", "ListSecrets", "", 0),
		entry("7", "DeleteSecret", secret, 0),
		entry("8", "GetSecret", secretName("missing"), 5),
	}
}

type fakeGoogle struct {
	t        *testing.T
	mu       sync.Mutex
	logCalls int
	// logPages returns the pages for one entries.list poll (1-based).
	logPages    func(poll int) [][]map[string]any
	secretPages [][]string
	tasksPages  map[string][]string
	logBody     func(poll int) string // overrides logPages when set
	secretBody  string                // overrides secretPages when set
	filters     []string
	tokens      []string
}

func (f *fakeGoogle) roundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		f.t.Errorf("missing bearer token on %s", r.URL.Host)
	}
	respond := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	}
	switch {
	case r.Method == http.MethodPost && r.URL.String() == "https://logging.googleapis.com/v2/entries:list":
		var req struct {
			ResourceNames []string `json:"resourceNames"`
			Filter        string   `json:"filter"`
			PageToken     string   `json:"pageToken"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			f.t.Fatal(err)
		}
		if len(req.ResourceNames) != 1 || req.ResourceNames[0] != "projects/"+recProject {
			f.t.Errorf("resourceNames = %v", req.ResourceNames)
		}
		page := 0
		if req.PageToken != "" {
			fmt.Sscanf(req.PageToken, "page-%d", &page)
		} else {
			f.logCalls++
			f.filters = append(f.filters, req.Filter)
		}
		if f.logBody != nil {
			return respond(200, f.logBody(f.logCalls))
		}
		pages := f.logPages(f.logCalls)
		body := map[string]any{"entries": []map[string]any{}}
		if page < len(pages) {
			body["entries"] = pages[page]
		}
		if page+1 < len(pages) {
			body["nextPageToken"] = fmt.Sprintf("page-%d", page+1)
		}
		data, _ := json.Marshal(body)
		return respond(200, string(data))
	case r.Method == http.MethodGet && r.URL.Host == "secretmanager.googleapis.com" &&
		r.URL.Path == "/v1/projects/"+recProject+"/secrets":
		if got := r.URL.Query().Get("filter"); got != "name:"+recRun {
			f.t.Errorf("secret filter = %q", got)
		}
		if f.secretBody != "" {
			return respond(200, f.secretBody)
		}
		page := 0
		fmt.Sscanf(r.URL.Query().Get("pageToken"), "s-%d", &page)
		body := map[string]any{}
		if page < len(f.secretPages) {
			var secrets []map[string]string
			for _, name := range f.secretPages[page] {
				secrets = append(secrets, map[string]string{"name": name})
			}
			body["secrets"] = secrets
		}
		if page+1 < len(f.secretPages) {
			body["nextPageToken"] = fmt.Sprintf("s-%d", page+1)
		}
		data, _ := json.Marshal(body)
		return respond(200, string(data))
	case r.Method == http.MethodGet && r.URL.Host == "cloudtasks.googleapis.com" && f.tasksPages != nil:
		path := "/v2/projects/" + recProject + "/locations"
		if r.URL.Path == path {
			if r.URL.Query().Get("pageToken") == "" {
				return respond(200, `{"locations":[{"locationId":"example-region"}],"nextPageToken":"loc-next"}`)
			}
			if r.URL.Query().Get("pageToken") == "loc-next" {
				return respond(200, `{"locations":[{"locationId":"other-region"}]}`)
			}
		}
		for _, region := range []string{"example-region", "other-region"} {
			if r.URL.Path == path+"/"+region+"/queues" {
				if got := r.URL.Query().Get("filter"); got != "name:"+recRun+"-" {
					f.t.Errorf("queue filter = %q", got)
				}
				if r.URL.Query().Get("pageToken") == "" {
					return respond(200, `{"nextPageToken":"queue-next"}`)
				}
				var queues []map[string]string
				for _, name := range f.tasksPages[region] {
					queues = append(queues, map[string]string{"name": name})
				}
				data, _ := json.Marshal(map[string]any{"queues": queues})
				return respond(200, string(data))
			}
		}
	}
	f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
	return respond(404, `{}`)
}

type reconcileRun struct {
	code   int
	err    error
	result reconcileResult
	sleeps int
}

func runReconcile(t *testing.T, google *fakeGoogle, extra ...string) reconcileRun {
	t.Helper()
	if google.logPages == nil {
		google.logPages = func(int) [][]map[string]any { return [][]map[string]any{matchingEntries()} }
	}
	clock := recStart.Add(time.Hour)
	var run reconcileRun
	c := commands{
		stdout: io.Discard, stderr: io.Discard,
		now: func() time.Time { return clock },
		sleep: func(_ context.Context, d time.Duration) error {
			run.sleeps++
			clock = clock.Add(d)
			return nil
		},
		openRecord: func() (recordAPI, string, error) {
			return gcprest.New(&http.Client{Transport: roundTripFunc(google.roundTrip)}, staticToken{}), recPrincipal, nil
		},
	}
	out := filepath.Join(t.TempDir(), "reconcile.json")
	args := append([]string{"-audit", auditFixture(t), "-summary", cleanSummaryFixture(t),
		"-project", recProject, "-run", recRun, "-out", out, "-wait", "60s"}, extra...)
	run.code, run.err = c.reconcile(t.Context(), args)
	if data, err := os.ReadFile(out); err == nil {
		if err := json.Unmarshal(data, &run.result); err != nil {
			t.Fatal(err)
		}
	}
	return run
}

func TestReconcileExactMatch(t *testing.T) {
	google := &fakeGoogle{t: t, secretPages: [][]string{{"projects/123456789012/secrets/other-secret"}}}
	run := runReconcile(t, google)
	if run.code != 0 || run.err != nil {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
	r := run.result
	if r.Outcome != "match" || !r.Matched || r.Expected != 8 || r.Actual != 8 || r.Polls != 2 || len(r.LeftoverResources) != 0 || run.sleeps != 1 {
		t.Fatalf("result = %+v", r)
	}
	want := `(protoPayload.serviceName="cloudtasks.googleapis.com" OR protoPayload.serviceName="secretmanager.googleapis.com") AND protoPayload.authenticationInfo.principalEmail="` +
		recPrincipal + `" AND timestamp>="2026-11-29T02:59:00Z"`
	if !slices.Equal(google.filters, []string{want, want}) {
		t.Fatalf("filters = %q", google.filters)
	}
}

func TestReconcileWaitsForLateEntries(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(poll int) [][]map[string]any {
		entries := matchingEntries()
		if poll < 3 {
			entries = entries[:len(entries)-1]
		}
		return [][]map[string]any{entries}
	}}
	run := runReconcile(t, google)
	if run.code != 0 || !run.result.Matched || run.result.Polls != 4 || run.sleeps != 3 {
		t.Fatalf("exit %d, err %v, sleeps %d, result %+v", run.code, run.err, run.sleeps, run.result)
	}
}

func TestReconcileConfirmationFindsLateUnexpectedEntry(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(poll int) [][]map[string]any {
		entries := matchingEntries()
		if poll > 1 {
			entries = append(entries, entry("9", "GetSecret", secretName("a"), 0))
		}
		return [][]map[string]any{entries}
	}}
	run := runReconcile(t, google, "-wait", "0s")
	want := []callCount{{callKey{"GetSecret", secretName("a"), "OK"}, 1}}
	if run.code != 1 || run.err != nil || run.result.Matched || run.result.Polls != 2 || run.sleeps != 1 ||
		!slices.Equal(run.result.UnexpectedInCloudLogs, want) {
		t.Fatalf("exit %d, err %v, sleeps %d, result %+v", run.code, run.err, run.sleeps, run.result)
	}
}

func TestReconcileRequiresConsecutiveMatches(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(poll int) [][]map[string]any {
		entries := matchingEntries()
		if poll == 2 {
			entries = entries[:len(entries)-1]
		}
		return [][]map[string]any{entries}
	}}
	run := runReconcile(t, google)
	if run.code != 0 || run.err != nil || !run.result.Matched || run.result.Polls != 4 || run.sleeps != 3 {
		t.Fatalf("exit %d, err %v, sleeps %d, result %+v", run.code, run.err, run.sleeps, run.result)
	}
}

func TestReconcileTimesOutOnMissingEntry(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any {
		entries := matchingEntries()
		return [][]map[string]any{entries[:len(entries)-1]}
	}}
	run := runReconcile(t, google)
	missing := []callCount{{callKey{"GetSecret", secretName("missing"), "NOT_FOUND"}, 1}}
	if run.code != 4 || run.err != nil || run.result.Outcome != "incomplete" || run.result.Matched ||
		run.result.Polls != 7 || !slices.Equal(run.result.MissingInCloudLogs, missing) {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileUnexpectedEntry(t *testing.T) {
	for _, tc := range []struct{ name, secretBody string }{
		{"listed resources", ""},
		{"could not list resources", `{"secrets":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			google := &fakeGoogle{t: t, secretBody: tc.secretBody, logPages: func(int) [][]map[string]any {
				return [][]map[string]any{append(matchingEntries(), entry("9", "GetSecret", secretName("a"), 0))}
			}}
			run := runReconcile(t, google)
			want := []callCount{{callKey{"GetSecret", secretName("a"), "OK"}, 1}}
			if run.code != 1 || (run.err != nil) != (tc.secretBody != "") || run.result.Outcome != "mismatch" ||
				run.result.Polls != 1 || run.result.Matched || !slices.Equal(run.result.UnexpectedInCloudLogs, want) ||
				len(run.result.MissingInCloudLogs) != 0 {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
		})
	}
}

func TestReconcileLeftoverSecret(t *testing.T) {
	leftover := "projects/123456789012/secrets/" + recRun + "-b"
	google := &fakeGoogle{t: t, secretPages: [][]string{{"projects/123456789012/secrets/x" + recRun + "-b", leftover}}}
	run := runReconcile(t, google)
	if run.code != 4 || run.err != nil || run.result.Outcome != "incomplete" ||
		!run.result.Matched || !slices.Equal(run.result.LeftoverResources, []string{leftover}) {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcilePaging(t *testing.T) {
	leftover := "projects/123456789012/secrets/" + recRun + "-c"
	google := &fakeGoogle{t: t,
		logPages: func(int) [][]map[string]any {
			entries := matchingEntries()
			// A page without entries but with a token must not end the listing.
			return [][]map[string]any{entries[:3], {}, entries[3:]}
		},
		secretPages: [][]string{{"projects/123456789012/secrets/other"}, {leftover}},
	}
	run := runReconcile(t, google)
	if run.code != 4 || !run.result.Matched || run.result.Actual != 8 || !slices.Equal(run.result.LeftoverResources, []string{leftover}) {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileStatusCodeMapping(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any {
		entries := matchingEntries()
		// Logged without a status, the NOT_FOUND read counts as OK.
		entries[len(entries)-1] = entry("8", "GetSecret", secretName("missing"), 0)
		return [][]map[string]any{entries}
	}}
	run := runReconcile(t, google, "-wait", "0s")
	missing := []callCount{{callKey{"GetSecret", secretName("missing"), "NOT_FOUND"}, 1}}
	unexpected := []callCount{{callKey{"GetSecret", secretName("missing"), "OK"}, 1}}
	if run.code != 1 || run.result.Outcome != "mismatch" || !slices.Equal(run.result.MissingInCloudLogs, missing) ||
		!slices.Equal(run.result.UnexpectedInCloudLogs, unexpected) {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileProjectNumber(t *testing.T) {
	numbered := func() [][]map[string]any {
		entries := matchingEntries()
		entries[0] = entry("1", "CreateSecret", "projects/123456789012/secrets/"+recRun+"-a", 0)
		return [][]map[string]any{entries}
	}
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return numbered() }}
	if run := runReconcile(t, google, "-wait", "0s"); run.code != 1 {
		t.Fatalf("project number matched without -project-number: exit %d, err %v", run.code, run.err)
	}
	google = &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return numbered() }}
	if run := runReconcile(t, google, "-project-number", "123456789012"); run.code != 0 {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileDeduplicatesInsertID(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any {
		entries := matchingEntries()
		return [][]map[string]any{entries, entries[:1]}
	}}
	if run := runReconcile(t, google); run.code != 0 {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileMalformedResponses(t *testing.T) {
	t.Run("cannot list resources after matching calls", func(t *testing.T) {
		run := runReconcile(t, &fakeGoogle{t: t, secretBody: `{"secrets":{}}`})
		if run.code != 2 || run.err == nil || run.result.Outcome != "" {
			t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
		}
	})
	for name, body := range map[string]string{
		"not JSON":       `{"entries": [`,
		"string status":  `{"entries": [{"protoPayload": {"methodName": "x.GetSecret", "status": {"code": "5"}}}]}`,
		"entries object": `{"entries": {}}`,
	} {
		t.Run(name, func(t *testing.T) {
			google := &fakeGoogle{t: t, logBody: func(int) string { return body }}
			run := runReconcile(t, google)
			if run.code != 2 || run.err == nil {
				t.Fatalf("exit %d, err %v", run.code, run.err)
			}
		})
	}
	t.Run("HTTP error", func(t *testing.T) {
		c := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			body := `{"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "principal ` + recPrincipal + ` denied"}}`
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}
		_, err := gcprest.New(c, staticToken{}).ListLogEntries(context.Background(), recProject, "")
		if err == nil || strings.Contains(err.Error(), recPrincipal) || !strings.Contains(err.Error(), "PERMISSION_DENIED") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestReconcileRecordingMethods(t *testing.T) {
	const number = "876543210"
	secret := secretName("a")
	version := secret + "/versions/1"
	methods := []struct{ method, resource string }{
		{"UpdateSecret", secret}, {"ListSecretVersions", secret}, {"GetSecretVersion", version},
		{"DisableSecretVersion", version}, {"EnableSecretVersion", version}, {"DestroySecretVersion", version},
		{"GetIamPolicy", secret}, {"TestIamPermissions", secret},
	}
	var lines strings.Builder
	var entries []map[string]any
	for i, row := range methods {
		fmt.Fprintf(&lines, `{"seq":%d,"time":%q,"decision":"forwarded","service":%q,"method":%q,"resources":[%q],"upstream_code":"OK"}`+"\n",
			i+1, recStart.Format(time.RFC3339), secretManagerService, row.method, row.resource)
		resource := strings.Replace(row.resource, "projects/"+recProject, "projects/"+number, 1)
		entries = append(entries, entry(fmt.Sprint(i+1), row.method, resource, 0))
	}
	audit := reconcileFixture(t, "audit.jsonl", lines.String())
	for _, tc := range []struct {
		name    string
		n, code int
		outcome string
	}{
		{"observed logs", len(entries), 0, "match"},
		{"missing TestIamPermissions log", len(entries) - 1, 0, "match"},
		{"missing GetIamPolicy log", len(entries) - 2, 4, "incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return [][]map[string]any{entries[:tc.n]} }}
			run := runReconcile(t, google, "-audit", audit, "-project-number", number)
			if run.code != tc.code || run.err != nil || run.result.Outcome != tc.outcome ||
				run.result.Expected != len(entries) || run.result.Actual != tc.n || len(run.result.UnreconciledForwarded) != 0 {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
		})
	}
}

func TestReconcileUnmappedForwardedCalls(t *testing.T) {
	const tasksService = recordservice.CloudTasks
	audit := reconcileFixture(t, "audit.jsonl", fmt.Sprintf(
		`{"seq":1,"time":"2026-11-29T03:00:00Z","decision":"forwarded","service":%q,"method":"UploadQueueYaml","resources":["location","queue"],"upstream_code":"OK"}
{"seq":2,"time":"2026-11-29T03:00:00Z","decision":"forwarded","service":%q,"method":"RotateSecret","resources":["version"],"upstream_code":"OK"}
{"seq":3,"time":"2026-11-29T03:00:00Z","decision":"forwarded","service":%q,"method":"UploadQueueYaml","resources":["location","queue"],"upstream_code":"ALREADY_EXISTS"}
{"seq":4,"time":"2026-11-29T03:00:00Z","decision":"forwarded","service":%q,"method":"GetSecret","upstream_code":"OK"}
{"seq":5,"time":"2026-11-29T03:00:00Z","decision":"refused","service":%q,"method":"DeleteQueue"}
`, tasksService, secretManagerService, tasksService, tasksService, tasksService))
	run := runReconcile(t, &fakeGoogle{t: t}, "-audit", audit)
	want := []unmappedCount{
		{unmappedCall{secretManagerService, "RotateSecret", "version"}, 1},
		{unmappedCall{tasksService, "GetSecret", ""}, 1},
		{unmappedCall{tasksService, "UploadQueueYaml", "location"}, 2},
	}
	if run.code != 1 || run.err != nil || run.result.Matched || run.result.Outcome != "mismatch" ||
		!slices.Equal(run.result.UnreconciledForwarded, want) {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileUncleanGateway(t *testing.T) {
	for _, tc := range []struct {
		name, summary string
	}{
		{"missing summary", ""},
		{"missing shutdown flag", `{"work_id":"test-work"}`},
		{"unclean shutdown", `{"clean_shutdown":false,"work_id":"test-work"}`},
		{"audit error", `{"clean_shutdown":true,"audit_error":true,"work_id":"test-work"}`},
		{"empty work ID", `{"clean_shutdown":true,"work_id":""}`},
		{"malformed summary", `{"clean_shutdown":"true","work_id":"test-work"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing.json")
			if tc.summary != "" {
				path = reconcileFixture(t, "summary.json", tc.summary)
			}
			run := runReconcile(t, &fakeGoogle{t: t}, "-summary", path)
			if run.code != 4 || run.err != nil || run.result.Matched || run.result.Outcome != "incomplete" || !run.result.GatewayUnclean {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
		})
	}
	t.Run("no audit or summary produced", func(t *testing.T) {
		dir := t.TempDir()
		run := runReconcile(t, &fakeGoogle{t: t}, "-summary", filepath.Join(dir, "summary.json"),
			"-audit", filepath.Join(dir, "audit.jsonl"))
		if run.code != 4 || run.err != nil || run.result.Matched || run.result.Outcome != "incomplete" || !run.result.GatewayUnclean {
			t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
		}
	})
}

func TestReconcileAuditSequence(t *testing.T) {
	const intent = `{"seq":1,"time":"2026-11-29T03:00:00Z","decision":"intent","method":"GetSecret","resources":["target"]}` + "\n"
	const final = `{"seq":1,"time":"2026-11-29T03:00:00Z","decision":"refused"}` + "\n"
	const newer = `{"seq":2,"time":"2026-11-29T03:00:00Z","decision":"refused"}` + "\n"
	t.Run("unfinished intent", func(t *testing.T) {
		run := runReconcile(t, &fakeGoogle{t: t}, "-audit", reconcileFixture(t, "audit.jsonl", intent+newer))
		want := []unfinishedIntent{{1, "GetSecret", "target"}}
		if run.code != 1 || run.err != nil || run.result.Matched || run.result.Outcome != "mismatch" ||
			!slices.Equal(run.result.UnfinishedIntents, want) {
			t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
		}
	})
	t.Run("audit write failure leaves a partial record", func(t *testing.T) {
		audit := reconcileFixture(t, "audit.jsonl", intent+`{"seq":1,`)
		summary := reconcileFixture(t, "summary.json", `{"work_id":"test-work","audit_error":true}`)
		run := runReconcile(t, &fakeGoogle{t: t}, "-audit", audit, "-summary", summary)
		want := []unfinishedIntent{{1, "GetSecret", "target"}}
		if run.code != 1 || run.err != nil || run.result.Matched || run.result.Outcome != "mismatch" || !run.result.GatewayUnclean ||
			!slices.Equal(run.result.UnfinishedIntents, want) {
			t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
		}
	})
	for _, tc := range []struct {
		name, audit string
	}{
		{"duplicate final", intent + final + final},
		{"non-increasing sequence", newer + final},
		{"duplicate intent", intent + intent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runReconcile(t, &fakeGoogle{t: t}, "-audit", reconcileFixture(t, "audit.jsonl", tc.audit))
			if run.code != 2 || run.err == nil {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
			summary := reconcileFixture(t, "summary.json", `{"work_id":"test-work","audit_error":true}`)
			run = runReconcile(t, &fakeGoogle{t: t}, "-audit", reconcileFixture(t, "audit.jsonl", tc.audit), "-summary", summary)
			if run.code != 4 || run.err != nil || run.result.Outcome != "incomplete" || !run.result.GatewayUnclean {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
		})
	}
}

func TestReconcileIgnoresReceiverLogCalls(t *testing.T) {
	data, err := os.ReadFile(auditFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	const read = `{"seq":%d,"time":"2026-11-29T03:01:00Z","service":"` + harness.ReceiverLogService + `","method":"Read","resources":["receiver-log/run"],"decision":%q,"upstream_code":%q}` + "\n"
	audit := string(data) + fmt.Sprintf(read, 100, "intent", "") + fmt.Sprintf(read, 100, "forwarded", "UNAVAILABLE")
	run := runReconcile(t, &fakeGoogle{t: t}, "-audit", reconcileFixture(t, "audit.jsonl", audit))
	if run.code != 0 || run.err != nil || run.result.Expected != 8 {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileRejectsBadFlags(t *testing.T) {
	dir := t.TempDir()
	audit := auditFixture(t)
	summary := cleanSummaryFixture(t)
	c := commands{now: time.Now, openRecord: func() (recordAPI, string, error) {
		t.Fatal("opened the recording project")
		return nil, "", nil
	}}
	for _, args := range [][]string{
		{"-audit", audit, "-project", recProject, "-run", recRun, "-out", filepath.Join(dir, "a.json")},
		{"-audit", audit, "-summary", summary, "-project", "Bad", "-run", recRun, "-out", filepath.Join(dir, "b.json")},
		{"-audit", audit, "-summary", summary, "-project", recProject, "-run", "short", "-out", filepath.Join(dir, "c.json")},
		{"-audit", audit, "-summary", summary, "-project", recProject, "-run", recRun, "-out", audit},
		{"-audit", audit, "-summary", summary, "-project", recProject, "-run", recRun, "-project-number", "p1", "-out", filepath.Join(dir, "d.json")},
	} {
		if code, err := c.reconcile(t.Context(), args); code != 2 || err == nil {
			t.Fatalf("%v: exit %d, err %v", args, code, err)
		}
	}
}

func TestWorkID(t *testing.T) {
	var out strings.Builder
	c := commands{stdout: &out, now: func() time.Time { return recStart }}
	if code, err := c.workID(nil); code != 0 || err != nil {
		t.Fatalf("exit %d, err %v", code, err)
	}
	id := strings.TrimSpace(out.String())
	if !strings.HasPrefix(id, "p0-20261129T030000Z-") || len(id) != len("p0-20261129T030000Z-")+8 {
		t.Fatalf("work id = %q", id)
	}
	if code, _ := c.workID([]string{"x"}); code != 2 {
		t.Fatalf("extra argument accepted")
	}
}

func TestReconcileUncleanGatewayStillFindsUnexpectedEntry(t *testing.T) {
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any {
		return [][]map[string]any{append(matchingEntries(), entry("9", "GetSecret", secretName("a"), 0))}
	}}
	summary := reconcileFixture(t, "summary.json", `{"clean_shutdown":false,"work_id":"test-work"}`)
	run := runReconcile(t, google, "-summary", summary)
	if run.code != 1 || run.err != nil || run.result.Matched || run.result.Outcome != "mismatch" ||
		!run.result.GatewayUnclean || len(run.result.UnexpectedInCloudLogs) != 1 {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileLongNamesAndUnloggedRejections(t *testing.T) {
	const number = "876543210"
	long := secretName(strings.Repeat("x", 240))
	audited := extpolicy.AuditResourceName(long)
	if audited == long {
		t.Fatal("fixture name is not shortened by the gateway audit")
	}
	lines := fmt.Sprintf(
		`{"seq":1,"time":%[1]q,"decision":"forwarded","service":%[2]q,"method":"GetSecret","resources":[%[3]q],"upstream_code":"OK"}
{"seq":2,"time":%[1]q,"decision":"forwarded","service":%[2]q,"method":"GetSecret","resources":[%[4]q],"upstream_code":"INVALID_ARGUMENT"}
{"seq":3,"time":%[1]q,"decision":"forwarded","service":%[2]q,"method":"SetIamPolicy","resources":[%[4]q],"upstream_code":"ABORTED"}
`, recStart.Format(time.RFC3339), secretManagerService, audited, secretName("a"))
	audit := reconcileFixture(t, "audit.jsonl", lines)
	logged := strings.Replace(long, "projects/"+recProject, "projects/"+number, 1)
	entries := []map[string]any{entry("1", "GetSecret", logged, 0)}
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return [][]map[string]any{entries} }}
	run := runReconcile(t, google, "-audit", audit, "-project-number", number)
	if run.code != 0 || run.err != nil || run.result.Outcome != "match" || run.result.UnloggedOptional != 2 ||
		len(run.result.MissingInCloudLogs) != 0 || len(run.result.UnexpectedInCloudLogs) != 0 {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileWaitsFullPeriodWithoutRequiredCalls(t *testing.T) {
	lines := fmt.Sprintf(
		`{"seq":1,"time":%[1]q,"decision":"forwarded","service":%[2]q,"method":"GetSecret","resources":[%[3]q],"upstream_code":"INVALID_ARGUMENT"}
{"seq":2,"time":%[1]q,"decision":"forwarded","service":%[2]q,"method":"TestIamPermissions","resources":[%[3]q],"upstream_code":"OK"}
`, recStart.Format(time.RFC3339), secretManagerService, secretName("a"))
	for _, tc := range []struct {
		name         string
		wait         string
		lateFromPoll int
		code, polls  int
		outcome      string
	}{
		{"nothing logged", "60s", 0, 0, 7, "match"},
		{"outside call on a late poll", "60s", 5, 1, 5, "mismatch"},
		{"no wait", "0s", 0, 0, 2, "match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			google := &fakeGoogle{t: t, logPages: func(poll int) [][]map[string]any {
				if tc.lateFromPoll > 0 && poll >= tc.lateFromPoll {
					return [][]map[string]any{{entry("1", "GetSecret", secretName("a"), 0)}}
				}
				return [][]map[string]any{{}}
			}}
			run := runReconcile(t, google, "-audit", reconcileFixture(t, "audit.jsonl", lines), "-wait", tc.wait)
			if run.code != tc.code || run.err != nil || run.result.Outcome != tc.outcome || run.result.Polls != tc.polls ||
				run.result.UnloggedOptional != 2 {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
		})
	}
}

// digestAudit writes forwarded records in the current audit format, with the
// SHA-256 of each full resource name.
func digestAudit(t *testing.T, calls ...[3]string) string {
	t.Helper()
	var b strings.Builder
	for i, call := range calls {
		method, full, code := call[0], call[1], call[2]
		data, err := json.Marshal(map[string]any{
			"seq": i + 1, "time": recStart, "decision": "forwarded", "service": secretManagerService, "method": method,
			"resources": []string{extpolicy.AuditResourceName(full)}, "resource_sha256": []string{extpolicy.ResourceDigest(full)},
			"upstream_code": code,
		})
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(data, '\n'))
	}
	return reconcileFixture(t, "audit.jsonl", b.String())
}

func TestReconcileDistinguishesLongNamesByDigest(t *testing.T) {
	// Both names are 255 bytes and share their first 254, so the audit shortens them alike.
	id := strings.Repeat("x", 255-len(secretName(""))-1)
	audited, outside := secretName(id+"a"), secretName(id+"b")
	if len(audited) != 255 || extpolicy.AuditResourceName(audited) != extpolicy.AuditResourceName(outside) {
		t.Fatal("fixture names are not shortened to the same audit name")
	}
	audit := digestAudit(t, [3]string{"GetSecret", audited, "OK"})
	for _, tc := range []struct {
		name, logged string
		code         int
		outcome      string
	}{
		{"same name", audited, 0, "match"},
		{"other name", outside, 1, "mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := []map[string]any{entry("1", "GetSecret", tc.logged, 0)}
			google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return [][]map[string]any{entries} }}
			run := runReconcile(t, google, "-audit", audit)
			if run.code != tc.code || run.err != nil || run.result.Outcome != tc.outcome {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
			}
			if tc.outcome == "mismatch" {
				want := []callCount{{callKey{"GetSecret", extpolicy.AuditResourceName(outside), "OK"}, 1}}
				if !slices.Equal(run.result.UnexpectedInCloudLogs, want) {
					t.Fatalf("unexpected = %+v, want %+v", run.result.UnexpectedInCloudLogs, want)
				}
			}
		})
	}
}

func TestReconcileDigestsNormalizedLoggedNames(t *testing.T) {
	const number = "876543210"
	secret := secretName("a")
	audit := digestAudit(t,
		[3]string{"AddSecretVersion", secret, "OK"},
		[3]string{"ListSecrets", "projects/" + recProject, "OK"},
		[3]string{"GetSecret", secret, "OK"},
	)
	numbered := "projects/" + number + "/secrets/" + recRun + "-a"
	entries := []map[string]any{
		entry("1", "AddSecretVersion", numbered+"/versions/1", 0),
		entry("2", "ListSecrets", "", 0),
		entry("3", "GetSecret", numbered, 0),
	}
	google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return [][]map[string]any{entries} }}
	run := runReconcile(t, google, "-audit", audit, "-project-number", number)
	if run.code != 0 || run.err != nil || run.result.Outcome != "match" || run.result.Expected != 3 || run.result.Actual != 3 {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}

func TestReconcileRejectsInvalidResourceDigests(t *testing.T) {
	line := `{"seq":1,"time":%q,"decision":"forwarded","service":%q,"method":"GetSecret","resources":[%q],"resource_sha256":%s,"upstream_code":"OK"}` + "\n"
	for name, digests := range map[string]string{
		"short":   `["abc"]`,
		"missing": `[]`,
		"upper":   fmt.Sprintf("[%q]", strings.ToUpper(extpolicy.ResourceDigest(secretName("a")))),
	} {
		t.Run(name, func(t *testing.T) {
			audit := reconcileFixture(t, "audit.jsonl", fmt.Sprintf(line, recStart.Format(time.RFC3339), secretManagerService, secretName("a"), digests))
			if run := runReconcile(t, &fakeGoogle{t: t}, "-audit", audit); run.code != 2 || run.err == nil {
				t.Fatalf("exit %d, err %v", run.code, run.err)
			}
		})
	}
}

func TestReconcileCloudTasks(t *testing.T) {
	const number = "123456789012"
	parent := "projects/" + recProject + "/locations/example-region"
	queue := parent + "/queues/" + recRun + "-queue"
	otherParent := "projects/" + recProject + "/locations/other-region"
	leftover := otherParent + "/queues/" + recRun + "-leftover"
	var audit strings.Builder
	logs := []map[string]any{}
	for i, row := range []struct {
		service, method, resource string
		resources                 []string
	}{
		{recordservice.CloudTasks, "CreateQueue", parent, []string{parent, queue}},
		{recordservice.CloudTasks, "UpdateQueue", queue, []string{queue}},
		{recordservice.CloudTasks, "ListQueues", parent, []string{parent}},
		{recordservice.CloudTasks, "DeleteQueue", queue, []string{queue}},
		{recordservice.CloudTasks, "RunTask", queue + "/tasks/" + recRun + "-task", []string{queue + "/tasks/" + recRun + "-task"}},
		{recordservice.CloudTasks, "TestIamPermissions", "", []string{queue}},
		{recordservice.SecretManager, "GetIamPolicy", secretName("a"), []string{secretName("a")}},
		{recordservice.CloudTasks, "GetIamPolicy", queue, []string{queue}},
	} {
		var digests []string
		for _, resource := range row.resources {
			digests = append(digests, extpolicy.ResourceDigest(resource))
		}
		data, err := json.Marshal(map[string]any{
			"seq": i + 1, "time": recStart, "decision": "forwarded", "service": row.service,
			"method": row.method, "resources": row.resources, "resource_sha256": digests, "upstream_code": "OK",
		})
		if err != nil {
			t.Fatal(err)
		}
		audit.Write(append(data, '\n'))
		if row.resource != "" {
			resource := row.resource
			config := recordservice.ByProto(row.service)
			if config.Regional {
				resource = "//" + config.Host + "/" + strings.Replace(resource, "projects/"+recProject, "projects/"+number, 1)
			}
			log := entry(fmt.Sprint(i), row.method, resource, 0)
			payload := log["protoPayload"].(map[string]any)
			payload["methodName"], payload["serviceName"] = row.service+"."+row.method, config.Host
			if row.method == "GetIamPolicy" {
				payload["methodName"] = "google.iam.v1.IAMPolicy.GetIamPolicy" // The host tells the services apart.
			}
			logs = append(logs, log)
		}
	}
	path := reconcileFixture(t, "audit.jsonl", audit.String())
	for _, tc := range []struct {
		name string
		code int
		leak []string
	}{
		{"match", 0, nil},
		{"queue in a different location", 4, []string{leftover}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return [][]map[string]any{logs} },
				tasksPages: map[string][]string{
					"example-region": {parent + "/queues/other-" + recRun + "-queue"},
					"other-region":   tc.leak,
				},
			}
			run := runReconcile(t, google, "-audit", path, "-project-number", number)
			got := run.result
			if run.code != tc.code || run.err != nil || got.Expected != 8 || got.Actual != 7 || got.UnloggedOptional != 1 ||
				len(got.MissingInCloudLogs) != 0 || len(got.UnexpectedInCloudLogs) != 0 || !slices.Equal(got.LeftoverResources, tc.leak) {
				t.Fatalf("reconcile = %+v", run)
			}
		})
	}
}

func TestReconcileCloudTasksObservedLogging(t *testing.T) {
	const (
		tasks   = recordservice.CloudTasks
		secrets = recordservice.SecretManager
	)
	parent := "projects/" + recProject + "/locations/example-region"
	otherParent := "projects/" + recProject + "/locations/other-region"
	queue, queueB := parent+"/queues/"+recRun+"-a", parent+"/queues/"+recRun+"-b"
	longQueue := parent + "/queues/" + recRun + "-" + strings.Repeat("x", 240)
	type call struct {
		service, method, resource string
		code                      int
		request                   any // protoPayload.request of a logged entry
	}
	codes := map[int]string{0: "OK", 5: "NOT_FOUND", 7: "PERMISSION_DENIED"}
	update := func(resource string) call { return call{tasks, "UpdateQueue", resource, 0, nil} }
	// upsert is the entry of an UpdateQueue that created the queue called name.
	upsert := func(location, name string) call {
		return call{tasks, "UpdateQueue", location, 0, map[string]any{
			"@type": "type.googleapis.com/google.cloud.tasks.v2.UpdateQueueRequest", "queue": map[string]any{"name": name}}}
	}
	badRequest := func(request any) call { return call{tasks, "UpdateQueue", parent, 0, request} }
	count := func(c call, n int) callCount {
		return callCount{callKey{c.method, extpolicy.AuditResourceName(c.resource), codes[c.code]}, n}
	}
	getIAM, setIAM := call{tasks, "GetIamPolicy", queue, 5, nil}, call{tasks, "SetIamPolicy", queue, 5, nil}
	getIAMOK, setIAMOK := call{tasks, "GetIamPolicy", queue, 0, nil}, call{tasks, "SetIamPolicy", queue, 0, nil}
	secretGetIAM, secretSetIAM := call{secrets, "GetIamPolicy", secretName("a"), 5, nil}, call{secrets, "SetIamPolicy", secretName("a"), 5, nil}
	getQueue, deleteQueue := call{tasks, "GetQueue", queue, 5, nil}, call{tasks, "DeleteQueue", queue, 5, nil}
	deniedIAM, secretDenied := call{tasks, "GetIamPolicy", queue, 7, nil}, call{secrets, "GetIamPolicy", secretName("a"), 7, nil}
	createQueue := call{tasks, "CreateQueue", parent, 0, map[string]any{"parent": parent, "queue": map[string]any{"name": queue}}}
	failedUpdate := upsert(parent, queue)
	failedUpdate.code = 5
	const number = "123456789012"
	numbered := func(name string) string { return strings.Replace(name, "projects/"+recProject, "projects/"+number, 1) }
	hostPrefix := "//" + recordservice.ByProto(tasks).Host + "/"

	for _, tc := range []struct {
		name                string
		forwarded, logged   []call
		exit, optional      int
		polls               int // checked when set
		args                []string
		missing, unexpected []callCount
	}{
		{name: "upsert logged on the location", forwarded: []call{update(queue)}, logged: []call{upsert(parent, queue)}},
		{name: "upsert of a shortened queue name", forwarded: []call{update(longQueue)}, logged: []call{upsert(parent, longQueue)}},
		{name: "create then update", forwarded: []call{update(queue), update(queue)}, logged: []call{upsert(parent, queue), update(queue)}},
		{name: "upserts of two queues", forwarded: []call{update(queue), update(queueB)}, logged: []call{upsert(parent, queueB), upsert(parent, queue)}},
		{name: "upsert with project numbers", forwarded: []call{update(queue)}, args: []string{"-project-number", number},
			logged: []call{upsert(hostPrefix+numbered(parent), numbered(queue))}},
		{name: "upsert with a project number only in the resource name", forwarded: []call{update(queue)}, args: []string{"-project-number", number},
			logged: []call{upsert(hostPrefix+numbered(parent), queue)}},
		{name: "one upsert entry for two calls", forwarded: []call{update(queue), update(queue)}, logged: []call{upsert(parent, queue)},
			exit: 4, missing: []callCount{count(update(queue), 1)}},
		{name: "update without an entry", forwarded: []call{update(queue)}, exit: 4, missing: []callCount{count(update(queue), 1)}},
		{name: "upsert of another queue", forwarded: []call{update(queue)}, logged: []call{upsert(parent, queueB)},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(queueB), 1)}},
		{name: "extra upsert entry", forwarded: []call{update(queue)}, logged: []call{update(queue), upsert(parent, queue)},
			exit: 1, unexpected: []callCount{count(update(queue), 1)}},
		{name: "upsert with another code", forwarded: []call{update(queue)}, logged: []call{failedUpdate},
			exit: 1, missing: []callCount{count(update(queue), 1)},
			unexpected: []callCount{{callKey{"UpdateQueue", queue, "NOT_FOUND"}, 1}}},
		{name: "surplus CreateQueue entry", forwarded: []call{update(queue)}, logged: []call{createQueue},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(createQueue, 1)}},
		{name: "location entry without a request", forwarded: []call{update(queue)}, logged: []call{update(parent)},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(parent), 1)}},
		{name: "request of another shape", forwarded: []call{update(queue)}, logged: []call{badRequest("text")},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(parent), 1)}},
		{name: "request queue of another shape", forwarded: []call{update(queue)}, logged: []call{badRequest(map[string]any{"queue": queue})},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(parent), 1)}},
		{name: "malformed request name", forwarded: []call{update(queue)}, logged: []call{upsert(parent, queue+"/tasks/t")},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(parent), 1)}},
		{name: "empty queue ID", forwarded: []call{update(queue)}, logged: []call{upsert(parent, parent+"/queues/")},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(parent), 1)}},
		{name: "request name in another location", forwarded: []call{update(queue)}, logged: []call{upsert(parent, otherParent+"/queues/"+recRun+"-a")},
			exit: 1, missing: []callCount{count(update(queue), 1)}, unexpected: []callCount{count(update(parent), 1)}},

		{name: "IAM NOT_FOUND unlogged", forwarded: []call{getIAM, getIAM, setIAM}, optional: 3, polls: 7},
		{name: "IAM NOT_FOUND logged", forwarded: []call{getIAM, setIAM}, logged: []call{getIAM, setIAM}},
		{name: "IAM NOT_FOUND logged but not forwarded", forwarded: []call{getIAM}, logged: []call{getIAM, setIAM},
			exit: 1, unexpected: []callCount{count(setIAM, 1)}},
		{name: "IAM OK unlogged", forwarded: []call{getIAMOK, setIAMOK}, exit: 4,
			missing: []callCount{count(getIAMOK, 1), count(setIAMOK, 1)}},
		{name: "Secret Manager IAM NOT_FOUND unlogged", forwarded: []call{secretGetIAM, secretSetIAM}, exit: 4,
			missing: []callCount{count(secretGetIAM, 1), count(secretSetIAM, 1)}},
		{name: "PERMISSION_DENIED unlogged", forwarded: []call{deniedIAM}, optional: 1, polls: 7},
		{name: "PERMISSION_DENIED unlogged on another method", forwarded: []call{{tasks, "GetQueue", queue, 7, nil}}, optional: 1, polls: 7},
		{name: "PERMISSION_DENIED logged", forwarded: []call{deniedIAM}, logged: []call{deniedIAM}},
		{name: "PERMISSION_DENIED logged but not forwarded", forwarded: []call{getIAMOK}, logged: []call{getIAMOK, deniedIAM},
			exit: 1, unexpected: []callCount{count(deniedIAM, 1)}},
		{name: "Secret Manager PERMISSION_DENIED unlogged", forwarded: []call{secretDenied}, exit: 4,
			missing: []callCount{count(secretDenied, 1)}},
		{name: "queue NOT_FOUND unlogged", forwarded: []call{getQueue, deleteQueue}, exit: 4,
			missing: []callCount{count(deleteQueue, 1), count(getQueue, 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var audit strings.Builder
			for i, c := range tc.forwarded {
				data, err := json.Marshal(map[string]any{
					"seq": i + 1, "time": recStart, "decision": "forwarded", "service": c.service, "method": c.method,
					"resources": []string{extpolicy.AuditResourceName(c.resource)}, "resource_sha256": []string{extpolicy.ResourceDigest(c.resource)},
					"upstream_code": codes[c.code],
				})
				if err != nil {
					t.Fatal(err)
				}
				audit.Write(append(data, '\n'))
			}
			logs := []map[string]any{}
			for i, c := range tc.logged {
				log := entry(fmt.Sprint(i), c.method, c.resource, c.code)
				payload := log["protoPayload"].(map[string]any)
				payload["methodName"], payload["serviceName"] = c.service+"."+c.method, recordservice.ByProto(c.service).Host
				if c.request != nil {
					payload["request"] = c.request
				}
				logs = append(logs, log)
			}
			google := &fakeGoogle{t: t, logPages: func(int) [][]map[string]any { return [][]map[string]any{logs} },
				tasksPages: map[string][]string{}}
			args := append([]string{"-audit", reconcileFixture(t, "audit.jsonl", audit.String())}, tc.args...)
			run := runReconcile(t, google, args...)
			got := run.result
			if run.code != tc.exit || run.err != nil || got.Matched != (tc.exit == 0) ||
				tc.polls != 0 && (got.Polls != tc.polls || run.sleeps != tc.polls-1) ||
				got.Expected != len(tc.forwarded) || got.Actual != len(tc.logged) || got.UnloggedOptional != tc.optional ||
				!slices.Equal(got.MissingInCloudLogs, tc.missing) || !slices.Equal(got.UnexpectedInCloudLogs, tc.unexpected) {
				t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, got)
			}
		})
	}
}

func TestReconcileOutsideUpsertBeforeForwardedEntry(t *testing.T) {
	parent := "projects/" + recProject + "/locations/example-region"
	queue, outside := parent+"/queues/"+recRun+"-a", parent+"/queues/"+recRun+"-z"
	audit := fmt.Sprintf(
		`{"seq":1,"time":%q,"decision":"forwarded","service":%q,"method":"UpdateQueue","resources":[%q],"resource_sha256":[%q],"upstream_code":"OK"}`+"\n",
		recStart.Format(time.RFC3339), recordservice.CloudTasks, queue, extpolicy.ResourceDigest(queue))
	upsert := func(id, name string) map[string]any {
		log := entry(id, "UpdateQueue", parent, 0)
		payload := log["protoPayload"].(map[string]any)
		payload["methodName"], payload["serviceName"] = recordservice.CloudTasks+".UpdateQueue", recordservice.ByProto(recordservice.CloudTasks).Host
		payload["request"] = map[string]any{"queue": map[string]any{"name": name}}
		return log
	}
	google := &fakeGoogle{t: t, tasksPages: map[string][]string{}, logPages: func(poll int) [][]map[string]any {
		logs := []map[string]any{upsert("1", outside)}
		if poll > 1 {
			logs = append(logs, upsert("2", queue))
		}
		return [][]map[string]any{logs}
	}}
	run := runReconcile(t, google, "-audit", reconcileFixture(t, "audit.jsonl", audit))
	want := []callCount{{callKey{"UpdateQueue", outside, "OK"}, 1}}
	if run.code != 1 || run.err != nil || run.result.Outcome != "mismatch" || run.result.Matched ||
		!slices.Equal(run.result.UnexpectedInCloudLogs, want) {
		t.Fatalf("exit %d, err %v, result %+v", run.code, run.err, run.result)
	}
}
