package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
	"github.com/toshi0607/agent-factory/internal/factorystate"
)

type fakeStore struct {
	flag         *factorystate.StopFlag
	created      bool
	object       string
	data         []byte
	stopErr      error
	probeErr     error
	probeAllowed bool
	probed       bool
}

func (f *fakeStore) Stopped(context.Context) (*factorystate.StopFlag, error) {
	return f.flag, f.stopErr
}

func (f *fakeStore) PutAudit(_ context.Context, name string, data []byte) (bool, error) {
	f.object, f.data = name, data
	return f.created, nil
}

func (f *fakeStore) ProbeAuditOverwrite(_ context.Context, name string, data []byte) (bool, error) {
	f.probed = true
	if name != f.object || !bytes.Equal(data, f.data) {
		return false, errors.New("probe changed object name or contents")
	}
	return !f.probeAllowed, f.probeErr
}

func writeFixture(t *testing.T, dir, file, value string) {
	t.Helper()
	path := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFixture(t *testing.T, dir, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func testCommand() command {
	env := map[string]string{
		"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_EVENT_NAME": "workflow_dispatch",
		"GITHUB_REPOSITORY_ID": "456", "GITHUB_SHA": "abc", "FACTORY_COMMIT": "def",
	}
	return command{
		getenv:    func(key string) string { return env[key] },
		now:       func() time.Time { return time.Date(2026, 12, 1, 2, 0, 0, 0, time.FixedZone("JST", 9*3600)) },
		openStore: func() (auditStore, error) { return nil, nil },
		stderr:    io.Discard,
	}
}

func runRecord(t *testing.T, cmd command, stage string, files map[string]string) ([]auditlog.Line, receipt, []byte, error) {
	t.Helper()
	in, out := t.TempDir(), t.TempDir()
	for path, contents := range files {
		writeFixture(t, in, path, contents)
	}
	runErr := cmd.run(t.Context(), []string{"record", "-stage", stage, "-in", in, "-out", out, "-result", "check=skipped"})
	log := readFixture(t, out, "audit.jsonl")
	lines, err := auditlog.Verify(log)
	if err != nil {
		t.Fatal(err)
	}
	var rec receipt
	if err := json.Unmarshal(readFixture(t, out, "record.json"), &rec); err != nil {
		t.Fatal(err)
	}
	return lines, rec, log, runErr
}

func TestReflectAuditGateHash(t *testing.T) {
	gate := strings.Repeat("a", 64)
	lines, _, _, err := runRecord(t, testCommand(), "reflect", map[string]string{
		"p0-reflect/decision.json": fmt.Sprintf(`{"task":"ticket:fixture-issue.md","gate_patch_sha256":%q}`, gate),
		"p0-reflect/commit.json":   `{"commit":"fixture-commit","parent":"fixture-parent"}`,
		"p0-reflect/push.json":     `{"commit":"fixture-commit","target_ref":"refs/heads/main","pushed":true}`,
	})
	if err != nil || len(lines) < 2 || lines[1].Event != "reflected" {
		t.Fatal("missing reflect audit event")
	}
	var fields map[string]any
	if json.Unmarshal(lines[1].Data, &fields) != nil || fields["gate_patch_sha256"] != gate {
		t.Fatal("reflect audit did not record the gate patch hash")
	}
}

func TestStageArtifacts(t *testing.T) {
	const result = `{"check_passed":true,"patch_sha256":"patch","regression":{"status":"passed","log_tail":"PRIVATE"},"error":"PRIVATE","failures":[{"message":"PRIVATE"}]}`
	const decision = `{"work_id":"work-1","role":"fixer","task":"bad task","base_commit":"base","patch_sha256":"patch","gen_patch_sha256":null,"policy_sha256":"policy","reason":"PRIVATE","paths":["PRIVATE"]}`
	const gatewayAudit = "PRIVATE gateway audit bytes\n"
	hash := func(data string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data))) }
	const job = `{"workflow_stage":"%s","event_name":"workflow_dispatch","repository_id":"456","sha":"abc","factory_commit":"def","results":{"check":"skipped"}}`
	for _, tc := range []struct {
		stage, id string
		files     map[string]string
		events    []string
		data      []string
	}{
		{"work", "work-1", map[string]string{
			"p0-state/state.json":              `{"work_id":"work-1","candidate":"managed-agents","role":"fixer","task":"bad task","base_commit":"base","factory_commit":"def","model":"claude","session_id":"session-1","environment_id":"env-1","agent_id":"agent-1","environment_request_sha256":"env-sha","agent_request_sha256":"agent-sha","budget_cents":100,"minutes_limit":10,"started_at":"2026-11-29T00:00:00Z","uploaded_file_ids":["PRIVATE"]}`,
			"p0-collected/record.partial.json": `{"stop_reason":"unused","notes":"PRIVATE"}`,
			"p0-record/record.json":            `{"stop_reason":"completed","usage":{"input_tokens":200,"output_tokens":10,"cache_read_input_tokens":8,"cache_creation_5m_input_tokens":5,"cache_creation_1h_input_tokens":2,"reported_cost":{"amount":"12","currency":"USD"},"web_search_requests":5},"patch":{"sha256":"patch","bytes":1024,"paths":["PRIVATE"]},"notes":"PRIVATE"}`,
			"p0-check/checkresult.json":        result,
		}, []string{"session_started", "session_collected", "judged"}, []string{
			`{"work_id":"work-1","candidate":"managed-agents","role":"fixer","task":"invalid","base_commit":"base","factory_commit":"def","model":"claude","session_id":"session-1","environment_id":"env-1","agent_id":"agent-1","environment_request_sha256":"env-sha","agent_request_sha256":"agent-sha","budget_cents":100,"minutes_limit":10,"started_at":"2026-11-29T00:00:00Z"}`,
			`{"stop_reason":"completed","input_tokens":200,"output_tokens":10,"cache_read_input_tokens":8,"cache_creation_5m_input_tokens":5,"cache_creation_1h_input_tokens":2,"reported_cost_cents":"12","patch_sha256":"patch","patch_bytes":1024}`,
			fmt.Sprintf(`{"check_passed":true,"patch_sha256":"patch","regression_status":"passed","result_sha256":%q}`, hash(result)),
		}},
		{"work", "", map[string]string{
			"p0-collected/record.partial.json": `{"work_id":"not-the-state-id","stop_reason":"cancelled","notes":"PRIVATE"}`,
			"p0-collected/probe.log":           "PRIVATE\n",
		}, []string{"session_collected", "missing", "missing"}, []string{
			`{"stop_reason":"cancelled"}`, `{"file":"state"}`, `{"file":"check_result"}`,
		}},
		{"check", "", map[string]string{"p0-check-result/checkresult.json": result}, []string{"judged"}, []string{
			fmt.Sprintf(`{"check_passed":true,"patch_sha256":"patch","regression_status":"passed","result_sha256":%q}`, hash(result)),
		}},
		{"reflect", "work-1", map[string]string{
			"p0-reflect/decision.json": decision,
			"p0-reflect/commit.json":   `{"commit":"head","tree":"tree","parent":"parent","target_ref":"refs/heads/main"}`,
			"p0-reflect/push.json":     `{"pushed":true,"commit":"head","target_ref":"refs/heads/main","previous":"old","other":"PRIVATE"}`,
		}, []string{"reflected"}, []string{
			fmt.Sprintf(`{"work_id":"work-1","role":"fixer","task":"invalid","base_commit":"base","patch_sha256":"patch","gen_patch_sha256":null,"policy_sha256":"policy","commit":"head","tree":"tree","parent":"parent","target_ref":"refs/heads/main","pushed":true,"previous":"old","decision_sha256":%q}`, hash(decision)),
		}},
		{"external", "work-1", map[string]string{
			"p0-external/summary.json":     `{"work_id":"work-1","month":"2026-11","categories":{"read":{"forwarded":2,"refused":1,"note":"PRIVATE"},"bad name":{"forwarded":0}},"first_seq":1,"last_seq":3,"clean_shutdown":true,"denials":2,"stop_set":false,"rules":{"PRIVATE":1}}`,
			"p0-external/reservation.json": `{"work_id":"work-1","month":"2026-11","reserved":{"read":3}}`,
			"p0-external/reconcile.json":   `{"matched":true,"outcome":"incomplete","leftover_resources":["PRIVATE"]}`,
			"p0-external/audit.jsonl":      gatewayAudit,
		}, []string{"external"}, []string{
			fmt.Sprintf(`{"work_id":"work-1","month":"2026-11","categories":{"read":{"forwarded":2,"refused":1},"invalid":{"forwarded":0}},"reserved":{"read":3},"first_seq":1,"last_seq":3,"clean_shutdown":true,"denials":2,"stop_set":false,"outcome":"incomplete","leftover_resources":1,"audit_sha256":%q}`, hash(gatewayAudit)),
		}},
		{"reflect", "", nil, []string{"missing", "missing", "missing"}, []string{
			`{"file":"decision"}`, `{"file":"commit"}`, `{"file":"push"}`,
		}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			cmd := testCommand()
			var notices strings.Builder
			cmd.stderr = &notices
			lines, rec, log, err := runRecord(t, cmd, tc.stage, tc.files)
			if err != nil || !strings.Contains(notices.String(), "::notice::") {
				t.Fatalf("record = %v, notice = %q", err, &notices)
			}
			if bytes.Contains(log, []byte("PRIVATE")) || bytes.Contains(log, []byte("bad task")) {
				t.Fatalf("audit copied a disallowed value: %s", log)
			}
			if rec != (receipt{ImmutableCheck: "not_checked", Object: "audit/2026-11/123-2-" + tc.stage + ".jsonl", SHA256: hash(string(log))}) {
				t.Fatalf("record.json = %+v", rec)
			}
			var events []string
			for _, line := range lines {
				events = append(events, line.Event)
				if line.WorkID != tc.id {
					t.Errorf("work ID = %q, want %q on %s", line.WorkID, tc.id, line.Event)
				}
			}
			wantEvents := append(append([]string{"job"}, tc.events...), "end")
			if !slices.Equal(events, wantEvents) {
				t.Fatalf("events = %v, want %v", events, wantEvents)
			}
			for i, source := range append([]string{fmt.Sprintf(job, tc.stage)}, tc.data...) {
				var got, want any
				if json.Unmarshal(lines[i].Data, &got) != nil || json.Unmarshal([]byte(source), &want) != nil ||
					!reflect.DeepEqual(got, want) {
					t.Errorf("%s data = %s, want %s", events[i], lines[i].Data, source)
				}
			}
		})
	}
}

func TestInvalidArtifacts(t *testing.T) {
	for _, tc := range []struct {
		name, final string
	}{
		{"malformed", `{"PRIVATE":`},
		{"oversize", `{}` + strings.Repeat(" ", 1<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, _, _, err := runRecord(t, testCommand(), "work", map[string]string{
				"p0-record/record.json":            tc.final,
				"p0-collected/record.partial.json": `{"stop_reason":"cancelled"}`,
			})
			if err == nil || !strings.Contains(err.Error(), "invalid collected artifact") {
				t.Fatalf("record error = %v", err)
			}
			var events []string
			for _, line := range lines {
				events = append(events, line.Event)
			}
			want := []string{"job", "session_collected", "missing", "invalid", "missing", "end"}
			if !slices.Equal(events, want) || string(lines[1].Data) != `{"stop_reason":"cancelled"}` ||
				string(lines[3].Data) != `{"file":"collected"}` {
				t.Fatalf("audit events = %+v", lines)
			}
		})
	}
}

func TestUploadAndStopOutputs(t *testing.T) {
	for _, tc := range []struct {
		name             string
		flag             *factorystate.StopFlag
		created, stopSet bool
	}{
		{"this run attempt", &factorystate.StopFlag{RunID: "123", RunAttempt: "2"}, true, true},
		{"prior attempt", &factorystate.StopFlag{RunID: "123", RunAttempt: "1"}, true, false},
		{"other run", &factorystate.StopFlag{RunID: "456", RunAttempt: "2"}, true, false},
		{"legacy stop", &factorystate.StopFlag{}, true, false},
		{"legacy flag with run ID", &factorystate.StopFlag{RunID: "123"}, true, true},
		{"already exists", &factorystate.StopFlag{RunID: "123", RunAttempt: "2"}, false, true},
		{"no flag", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFixture(t, dir, "outputs", "earlier=value\n")
			cmd := testCommand()
			getenv := cmd.getenv
			cmd.getenv = func(key string) string {
				if key == "GITHUB_OUTPUT" {
					return filepath.Join(dir, "outputs")
				}
				return getenv(key)
			}
			store := &fakeStore{created: tc.created, flag: tc.flag}
			var stage, reason string
			if store.flag != nil {
				store.flag.SetBy = "work%-start\r\n"
				store.flag.Reason = "auth%precheck failed\r\n" + strings.Repeat("X", 210)
				stage = "work-start"
				reason = ("authprecheck failed" + strings.Repeat("X", 210))[:200]
			}
			cmd.openStore = func() (auditStore, error) { return store, nil }
			lines, rec, log, err := runRecord(t, cmd, "work", nil)
			if tc.created && err != nil || !tc.created && (err == nil || !strings.Contains(err.Error(), "already exists")) {
				t.Fatalf("record: %v", err)
			}
			present := tc.flag != nil
			if rec.Uploaded != tc.created || rec.StopSet != tc.stopSet || rec.StopPresent != present || rec.StopSetBy != stage || rec.StopReason != reason ||
				store.object != rec.Object || !bytes.Equal(store.data, log) || store.probed != tc.created {
				t.Fatalf("unexpected upload or receipt: %+v", rec)
			}
			stopped := slices.IndexFunc(lines, func(line auditlog.Line) bool { return line.Event == "stopped" })
			if tc.stopSet {
				want := fmt.Sprintf(`{"reason":%q,"set_by":%q}`, reason, stage)
				if stopped != len(lines)-2 || string(lines[stopped].Data) != want {
					t.Fatalf("expected stopped event with sanitized data before end: %+v", lines)
				}
			} else if stopped != -1 {
				t.Fatalf("unexpected stopped event: %s", lines[stopped].Data)
			}
			want := fmt.Sprintf("earlier=value\nstop_set=%t\nstop_present=%t\nstop_set_by=%s\nstop_reason=%s\n", tc.stopSet, present, stage, reason)
			if got := readFixture(t, dir, "outputs"); string(got) != want {
				t.Fatalf("GitHub outputs: %q, want %q", got, want)
			}
		})
	}
}

func TestStopSetByUnknown(t *testing.T) {
	dir := t.TempDir()
	cmd := testCommand()
	getenv := cmd.getenv
	cmd.getenv = func(key string) string {
		if key == "GITHUB_OUTPUT" {
			return filepath.Join(dir, "outputs")
		}
		return getenv(key)
	}
	store := &fakeStore{created: true, flag: &factorystate.StopFlag{RunID: "123", RunAttempt: "2", SetBy: "%\r\n", Reason: "stopped"}}
	cmd.openStore = func() (auditStore, error) { return store, nil }
	lines, rec, _, err := runRecord(t, cmd, "work", nil)
	if err != nil || rec.StopSetBy != "unknown" {
		t.Fatalf("receipt = %+v, error = %v", rec, err)
	}
	if !slices.ContainsFunc(lines, func(line auditlog.Line) bool {
		return line.Event == "stopped" && string(line.Data) == `{"reason":"stopped","set_by":"unknown"}`
	}) {
		t.Fatalf("stopped event = %+v", lines)
	}
	if got := readFixture(t, dir, "outputs"); string(got) != "stop_set=true\nstop_present=true\nstop_set_by=unknown\nstop_reason=stopped\n" {
		t.Fatalf("GitHub outputs: %q", got)
	}
}

func TestRecordKeepsAuditOnStateError(t *testing.T) {
	cmd := testCommand()
	configErr := errors.New("factory state is partially configured")
	cmd.openStore = func() (auditStore, error) { return nil, configErr }
	_, rec, _, err := runRecord(t, cmd, "check", nil)
	if !errors.Is(err, configErr) || rec.Uploaded {
		t.Fatalf("receipt = %+v, error = %v", rec, err)
	}
}

func TestInvalidJobResult(t *testing.T) {
	cmd := testCommand()
	for _, value := range []string{"check=passing", "=success", "bad name=success", "check=failure\nextra=true"} {
		if err := cmd.run(t.Context(), []string{"record", "-stage", "work", "-in", t.TempDir(), "-out", t.TempDir(), "-result", value}); err == nil {
			t.Errorf("accepted invalid job result %q", value)
		}
	}
}

func TestAuditImmutability(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow bool
		err   error
		want  string
	}{
		{"denied", false, nil, "denied"},
		{"allowed", true, nil, "allowed"},
		{"error", false, errors.New("private API response"), "not_checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := testCommand()
			store := &fakeStore{created: true, probeAllowed: tc.allow, probeErr: tc.err}
			cmd.openStore = func() (auditStore, error) { return store, nil }
			_, rec, _, err := runRecord(t, cmd, "work", nil)
			if rec.ImmutableCheck != tc.want || !store.probed || (err != nil) != (tc.allow || tc.err != nil) {
				t.Fatalf("receipt = %+v, error = %v", rec, err)
			}
			if tc.allow && !strings.Contains(err.Error(), "audit objects are replaceable by this stage") {
				t.Fatalf("missing immutability error: %v", err)
			}
			if tc.err != nil && strings.Contains(err.Error(), "private") {
				t.Fatal("probe error leaked API details")
			}
		})
	}
}

func TestExternalRunMetadataAllowlist(t *testing.T) {
	for _, tc := range []struct {
		input externalRun
		want  string
	}{
		{externalRun{"record", "holdout", "2"}, `{"mode":"record","pass":"2","scenario_set":"holdout"}`},
		{externalRun{"record", "private-case", "123"}, `{"mode":"record"}`},
		{externalRun{"acceptance", "training", "1"}, `{"mode":"acceptance"}`},
		{externalRun{"unknown", "training", "1"}, `{}`},
	} {
		fields := map[string]any{}
		tc.input.addFields(fields)
		got, err := json.Marshal(fields)
		if err != nil || string(got) != tc.want {
			t.Errorf("metadata = %s, %v; want %s", got, err, tc.want)
		}
	}
}

func TestExternalRecordUsesOriginalAuditDigest(t *testing.T) {
	original := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, digest, want string
		events             []string
	}{
		{"valid", fmt.Sprintf(`{"sha256":%q,"lines":3}`, original),
			fmt.Sprintf(`{"work_id":"work-1","mode":"record","scenario_set":"holdout","pass":"1","outcome":"match","leftover_resources":0,"audit_sha256":%q,"audit_lines":3}`, original),
			[]string{"external"}},
		{"invalid", `{"sha256":"PRIVATE","lines":3}`,
			`{"work_id":"work-1","mode":"record","scenario_set":"holdout","pass":"1","outcome":"match","leftover_resources":0}`,
			[]string{"external", "invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, out := t.TempDir(), t.TempDir()
			for path, contents := range map[string]string{
				"p0-external/summary.json":      `{"work_id":"work-1"}`,
				"p0-external/reservation.json":  `{"work_id":"work-1"}`,
				"p0-external/reconcile.json":    `{"outcome":"match","leftover_resources":0,"missing_in_cloud_logs":2}`,
				"p0-external/audit.jsonl":       "{\"seq\":1}\n",
				"p0-external/audit-digest.json": tc.digest,
			} {
				writeFixture(t, in, path, contents)
			}
			cmd := testCommand()
			err := cmd.run(t.Context(), []string{"record", "-stage", "external", "-in", in, "-out", out, "-result", "external=success",
				"-mode", "record", "-scenario-set", "holdout", "-pass", "1"})
			if (err == nil) != (tc.name == "valid") {
				t.Fatalf("record = %v", err)
			}
			lines, err := auditlog.Verify(readFixture(t, out, "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			var events []string
			for _, line := range lines[1 : len(lines)-1] {
				events = append(events, line.Event)
			}
			if !slices.Equal(events, tc.events) {
				t.Fatalf("events = %v", events)
			}
			var got, want any
			if json.Unmarshal(lines[1].Data, &got) != nil || json.Unmarshal([]byte(tc.want), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("external data = %s, want %s", lines[1].Data, tc.want)
			}
		})
	}
}
