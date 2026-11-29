package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
	"github.com/toshi0607/agent-factory/internal/claude"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const (
	privateText = "PRIVATE-PAYLOAD"
	factoryPath = "services/example/handler.go"
)

var (
	testNow   = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	testPatch = strings.Repeat("a", 64)
)

type fakeStore struct {
	t            *testing.T
	audits       map[string][]byte
	created      map[string]time.Time
	months       []string
	current      *factorystate.InProgress
	reread       *factorystate.InProgress
	currentReads int
	flag         *factorystate.StopFlag
	stopCalls    int
	heartbeats   []string
	put          string
	putData      []byte
	auditExists  bool
	listErr      error
	readErr      error
	probeErr     error
	probeAllowed bool
	probes       int
}

func (s *fakeStore) ListAudits(_ context.Context, month string) ([]factorystate.AuditObject, error) {
	s.months = append(s.months, month)
	var objects []factorystate.AuditObject
	for name, data := range s.audits {
		if strings.HasPrefix(name, "audit/"+month+"/") {
			objects = append(objects, factorystate.AuditObject{Name: name, Size: int64(len(data)), Generation: 1, Created: s.created[name]})
		}
	}
	return objects, s.listErr
}

func (s *fakeStore) ReadAudit(_ context.Context, obj factorystate.AuditObject) ([]byte, error) {
	if !auditlog.ValidObjectName(obj.Name) {
		s.t.Fatal("invalid audit object read")
	}
	return s.audits[obj.Name], s.readErr
}

func (s *fakeStore) Current(context.Context) (*factorystate.InProgress, int64, error) {
	s.currentReads++
	if s.currentReads > 1 && s.reread != nil {
		return s.reread, 1, nil
	}
	return s.current, 1, nil
}

func (s *fakeStore) Stopped(context.Context) (*factorystate.StopFlag, error) {
	return s.flag, nil
}

func (s *fakeStore) Stop(_ context.Context, reason, stage, work string) (bool, error) {
	s.stopCalls++
	if s.flag != nil {
		return true, nil
	}
	if stage != "reconcile" || work != "" || !strings.HasPrefix(reason, "reconcile: ") {
		s.t.Fatal("invalid stop call")
	}
	s.flag = &factorystate.StopFlag{Reason: reason, SetBy: stage}
	return false, nil
}

func (s *fakeStore) PutAudit(_ context.Context, name string, data []byte) (bool, error) {
	s.put, s.putData = name, bytes.Clone(data)
	return !s.auditExists, nil
}

func (s *fakeStore) ProbeAuditOverwrite(_ context.Context, name string, data []byte) (bool, error) {
	s.probes++
	if s.auditExists || name != s.put || !bytes.Equal(data, s.putData) {
		s.t.Fatal("probe did not use the just-created object's name and bytes")
	}
	return !s.probeAllowed, s.probeErr
}

func (s *fakeStore) PutReconcileHeartbeat(_ context.Context, now time.Time, status, runID string) error {
	if !now.Equal(testNow) || runID != "999" || s.probes != 1 {
		s.t.Fatal("heartbeat sent before publication finished or with wrong metadata")
	}
	s.heartbeats = append(s.heartbeats, status)
	return nil
}

type fakeClaude struct {
	t        *testing.T
	store    *fakeStore
	listed   []claude.ListedSession
	env      claude.Environment
	listErr  error
	envErr   error
	envCalls int
}

func (c *fakeClaude) ListSessions(_ context.Context, since time.Time) ([]claude.ListedSession, error) {
	if c.store.currentReads != 1 || !since.Equal(testNow.AddDate(0, 0, -7)) {
		c.t.Fatal("incorrect session listing order or window")
	}
	return c.listed, c.listErr
}

func (c *fakeClaude) GetEnvironment(_ context.Context, id string) (claude.Environment, error) {
	c.envCalls++
	if id != "env_1" {
		c.t.Fatal("unexpected environment request")
	}
	return c.env, c.envErr
}

type fixture struct {
	t         *testing.T
	cmd       command
	store     *fakeStore
	claude    *fakeClaude
	repo      repository
	anchor    string
	dir       string
	mon       []string
	policy    policy.Policy
	auditAt   time.Time
	runsFrom  string
	runsTotal string
}

func (f *fixture) commitAt(at time.Time) {
	stamp := at.UTC().Format(time.RFC3339)
	f.t.Setenv("GIT_COMMITTER_DATE", stamp)
	f.t.Setenv("GIT_AUTHOR_DATE", stamp)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), repo: repository(t.TempDir()), auditAt: testNow.Add(-time.Hour), runsFrom: "2026-11-18T00:00:00Z", runsTotal: "0"}
	f.commitAt(testNow.Add(-time.Hour))
	f.git("init", "-b", "main")
	f.anchor = f.commit("README.md", "baseline")
	source := read(t, "../../policy/google-cloud-emulator.yaml")
	source = regexp.MustCompile(`runs_since: \S+`).ReplaceAllString(source, "runs_since: 2026-11-30T00:00:00Z")
	write(t, filepath.Join(f.dir, "policy.yaml"), regexp.MustCompile(`anchor_commit: [0-9a-f]{40}`).ReplaceAllString(source, "anchor_commit: "+f.anchor))
	write(t, filepath.Join(f.dir, "runs.json"), "[]")
	p, err := policy.Load(filepath.Join(f.dir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f.policy = p
	write(t, filepath.Join(f.dir, p.Roles["fixer"].Prompt), privateText)
	f.store = &fakeStore{t: t, audits: make(map[string][]byte), created: make(map[string]time.Time)}
	f.claude = &fakeClaude{t: t, store: f.store}
	f.cmd = command{
		getenv: func(name string) string {
			return map[string]string{"GITHUB_RUN_ID": "999", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_OUTPUT": filepath.Join(f.dir, "outputs")}[name]
		},
		now:       func() time.Time { return testNow },
		openStore: func() (stateStore, error) { return f.store, nil },
		sessions:  f.claude,
		monitor: func(_ context.Context, project, status string, now time.Time) error {
			if project != "factory-project" || !now.Equal(testNow) {
				t.Fatal("incorrect monitoring point")
			}
			f.mon = append(f.mon, status)
			return nil
		},
	}
	return f
}

func (f *fixture) git(args ...string) string {
	f.t.Helper()
	out, err := f.repo.git(f.t.Context(), "", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	if err != nil {
		f.t.Fatalf("git %s: %v", args[0], err)
	}
	return strings.TrimSpace(out)
}

func (f *fixture) commit(name, message string) string {
	f.t.Helper()
	write(f.t, filepath.Join(string(f.repo), name), privateText)
	f.git("add", "--", name)
	f.git("commit", "-m", message)
	return f.git("rev-parse", "HEAD")
}

func (f *fixture) audit(month, id, attempt, stage, event string, data map[string]any) string {
	f.t.Helper()
	name, err := auditlog.ObjectName(month, id, attempt, stage)
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := auditlog.New(stage, id, attempt, "", f.auditAt)
	if err != nil || b.Append(event, data) != nil {
		f.t.Fatal("could not build audit fixture")
	}
	body, err := b.Bytes()
	if err != nil {
		f.t.Fatal(err)
	}
	f.store.audits[name] = body
	return name
}

func (f *fixture) run(sessions string) (report, bool, error) {
	f.t.Helper()
	mismatch, err := f.cmd.run(f.t.Context(), []string{"run", "-policy", filepath.Join(f.dir, "policy.yaml"),
		"-product", string(f.repo), "-ref", mainTarget, "-runs", filepath.Join(f.dir, "runs.json"), "-runs-from", f.runsFrom, "-runs-total", f.runsTotal,
		"-factory", f.dir, "-sessions", sessions, "-monitoring-project", "factory-project", "-out", f.dir})
	var result report
	data := read(f.t, filepath.Join(f.dir, "result.json"))
	if json.Unmarshal([]byte(data), &result) != nil {
		f.t.Fatalf("invalid result.json: %s", data)
	}
	for _, output := range []string{data, string(f.store.putData), read(f.t, filepath.Join(f.dir, "outputs"))} {
		if strings.Contains(output, privateText) || strings.Contains(output, "factory-project") {
			f.t.Fatal("output includes private input")
		}
	}
	return result, mismatch, err
}

func write(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRunPublication(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*fixture)
		sessions   string
		mismatch   bool
		immutable  string
		checks     string
		errorText  string
		heartbeats []string
	}{
		{"partial with skipped sessions", func(*fixture) {}, "skip", false, "denied", "checked", "", []string{"partial"}},
		{"mismatch", func(f *fixture) { f.commit(factoryPath, privateText) }, "skip", true, "denied", "checked", "", []string{"mismatch"}},
		{"zero anchor", func(f *fixture) {
			path := filepath.Join(f.dir, "policy.yaml")
			write(f.t, path, strings.Replace(read(f.t, path), f.anchor, strings.Repeat("0", 40), 1))
		}, "skip", false, "not_checked", "not_checked", "zero placeholder", nil},
		{"state required", func(f *fixture) {
			f.cmd.openStore = func() (stateStore, error) { return nil, nil }
		}, "skip", false, "not_checked", "not_checked", "factory state is required", nil},
		{"list error", func(f *fixture) { f.claude.listErr = errors.New(privateText) }, "check", false, "denied", "checked", "could not list Claude sessions: no usable response", nil},
		{"audit list error", func(f *fixture) { f.store.listErr = errors.New(privateText) }, "check", false, "denied", "not_checked", "could not list audit objects", nil},
		{"invalid workflow runs", func(f *fixture) {
			write(f.t, filepath.Join(f.dir, "runs.json"), `[{"body":"`+privateText+`"}]`)
		}, "skip", false, "denied", "checked", "invalid run", nil},
		{"workflow runs over cap", func(f *fixture) {
			write(f.t, filepath.Join(f.dir, "runs.json"), "[]"+strings.Repeat(" ", 4<<20))
		}, "skip", false, "denied", "checked", "4 MiB limit", nil},
		{"audit read error", func(f *fixture) {
			f.audit("2026-12", "1", "1", "work", "job", nil)
			f.store.readErr = errors.New(privateText)
		}, "check", false, "denied", "not_checked", "could not read an audit object", nil},
		{"overwrite allowed", func(f *fixture) { f.store.probeAllowed = true }, "skip", false, "allowed", "checked", "audit objects are replaceable by this stage", nil},
		{"probe error", func(f *fixture) { f.store.probeErr = errors.New(privateText) }, "skip", false, "not_checked", "checked", "could not check audit immutability", nil},
		{"audit exists", func(f *fixture) { f.store.auditExists = true }, "skip", false, "not_checked", "checked", "already exists", nil},
		{"already stopped", func(f *fixture) {
			f.commit(factoryPath, privateText)
			f.store.flag = &factorystate.StopFlag{Reason: "old%stop\nreason", SetBy: "work"}
		}, "skip", true, "denied", "checked", "", []string{"mismatch"}},
		{"existing stop reason contains configured values", func(f *fixture) {
			f.store.flag = &factorystate.StopFlag{Reason: "state error factory-project synthetic-token"}
			getenv := f.cmd.getenv
			f.cmd.getenv = func(name string) string {
				if name == "ACTIONS_ID_TOKEN_REQUEST_TOKEN" {
					return "synthetic-token"
				}
				return getenv(name)
			}
		}, "skip", false, "denied", "checked", "", []string{"partial"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.change(f)
			got, mismatch, err := f.run(tc.sessions)
			if mismatch != tc.mismatch || got.Checks["commits"] != tc.checks || got.Checks["sessions"] != "not_checked" ||
				got.ImmutableCheck != tc.immutable || !slices.Equal(f.store.heartbeats, tc.heartbeats) || !slices.Equal(f.mon, tc.heartbeats) {
				t.Fatalf("unexpected result %+v, mismatch %t, heartbeat %v and error %v", got, mismatch, f.store.heartbeats, err)
			}
			if (err != nil) != (tc.errorText != "") || err != nil && (!strings.Contains(err.Error(), tc.errorText) || strings.Contains(err.Error(), privateText)) {
				t.Fatalf("error = %v, want %q", err, tc.errorText)
			}
			if tc.sessions == "skip" && f.store.currentReads != 0 {
				t.Fatal("skipping sessions read the in-progress record")
			}
			if tc.name == "already stopped" {
				if f.store.stopCalls != 0 || !got.StopPresent || got.StopSet ||
					read(t, filepath.Join(f.dir, "outputs")) != "stop_set=false\nstop_present=true\nstop_set_by=work\nstop_reason=oldstopreason\n" {
					t.Fatal("already-stopped run did not preserve the flag and expose sanitized outputs")
				}
			}
			if tc.name == "overwrite allowed" && (!got.StopSet || f.store.flag.Reason != "reconcile: audit objects replaceable") {
				t.Fatal("replaceable audit objects did not set the stop flag")
			}
			if (got.Status == "error") != (err != nil) || got.Complete {
				t.Fatalf("status %q and complete %t do not reflect the run", got.Status, got.Complete)
			}
			if tc.name == "mismatch" && (!got.StopSet || !got.StopPresent || f.store.stopCalls != 1 ||
				f.store.flag.Reason != "reconcile: unrecorded-change-in-factory-paths") {
				t.Fatal("mismatch did not set the stop flag")
			}
			if strings.Contains(read(t, filepath.Join(f.dir, "outputs")), "synthetic-token") {
				t.Fatal("GitHub outputs include a configured credential")
			}
			if f.store.put != "" {
				lines, err := auditlog.Verify(f.store.putData)
				if err != nil || len(lines) != 3 || lines[0].Event != "job" || lines[1].Event != "reconciled" ||
					f.store.put != "audit/2026-12/999-2-reconcile.jsonl" {
					t.Fatalf("invalid reconciliation audit: %v", err)
				}
				var summary report
				if err := json.Unmarshal(lines[1].Data, &summary); err != nil ||
					tc.errorText == "" && summary.Status != got.Status || summary.Checks["commits"] != tc.checks {
					t.Fatal("audit summary does not match result")
				}
			}
		})
	}
}
