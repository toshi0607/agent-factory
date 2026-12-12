package main

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
	"github.com/toshi0607/agent-factory/internal/claude"
	"github.com/toshi0607/agent-factory/internal/factorystate"
)

func requireFindings(t *testing.T, got report, want ...finding) {
	t.Helper()
	if !slices.Equal(got.Findings, want) {
		t.Fatalf("findings = %+v, want %+v", got.Findings, want)
	}
}

func TestCommitReconciliation(t *testing.T) {
	factoryMessage := privateText + "\n\nFactory-Work-Id: unit-1\nFactory-Patch-Sha256: " + testPatch
	for _, tc := range []struct {
		name, path, message, want string
		change                    func(*fixture, string, map[string]any) string
	}{
		{"matching", factoryPath, factoryMessage, "", func(f *fixture, _ string, fields map[string]any) string {
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return ""
		}},
		{"missing record", factoryPath, factoryMessage, "commit-without-record", nil},
		{"bad trailer", factoryPath, strings.Replace(factoryMessage, testPatch, "bad patch", 1), "commit-without-record", nil},
		{"duplicate trailer", factoryPath, factoryMessage + "\nFactory-Patch-Sha256: " + testPatch, "commit-without-record", nil},
		{"wrong parent", factoryPath, factoryMessage, "commit-without-record", func(f *fixture, hash string, fields map[string]any) string {
			fields["parent"] = hash
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return hash
		}},
		{"wrong patch", factoryPath, factoryMessage, "commit-without-record", func(f *fixture, hash string, fields map[string]any) string {
			fields["patch_sha256"] = strings.Repeat("b", 64)
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return hash
		}},
		{"wrong target", factoryPath, factoryMessage, "commit-without-record", func(f *fixture, hash string, fields map[string]any) string {
			fields["target_ref"] = "refs/heads/other"
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return hash
		}},
		{"non-pushed", factoryPath, factoryMessage, "commit-without-record", func(f *fixture, hash string, fields map[string]any) string {
			fields["pushed"] = false
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return hash
		}},
		{"wrong stage", factoryPath, factoryMessage, "commit-without-record", func(f *fixture, hash string, fields map[string]any) string {
			f.audit("2026-12", "1", "1", "work", "reflected", fields)
			return hash
		}},
		{"changed factory path", factoryPath, privateText, "unrecorded-change-in-factory-paths", nil},
		{"trailer-like body", factoryPath, "Factory-Work-Id: unit-1\n\n" + privateText, "unrecorded-change-in-factory-paths", nil},
		{"outside factory paths", "docs/help.md", privateText, "", nil},
		{"record outside main", "", "", "record-without-commit", func(f *fixture, _ string, fields map[string]any) string {
			hash := f.git("commit-tree", "HEAD^{tree}", "-m", privateText)
			fields["commit"] = hash
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return hash
		}},
		{"record names missing commit", "", "", "record-without-commit", func(f *fixture, _ string, fields map[string]any) string {
			hash := strings.Repeat("b", 40)
			fields["commit"] = hash
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			return hash
		}},
		{"record contains malformed commit", "", "", "record-without-commit", func(f *fixture, _ string, fields map[string]any) string {
			fields["commit"] = privateText
			return f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
		}},
		{"record before anchor", "", "", "", func(f *fixture, _ string, fields map[string]any) string {
			fields["commit"] = f.anchor
			f.audit("2026-11", "1", "1", "reflect", "reflected", fields)
			return ""
		}},
		{"anchor missing", "", "", "anchor-not-ancestor", func(f *fixture, _ string, _ map[string]any) string {
			hash := strings.Repeat("b", 40)
			f.replaceAnchor(hash)
			return hash
		}},
		{"anchor outside main", "", "", "anchor-not-ancestor", func(f *fixture, _ string, _ map[string]any) string {
			hash := f.git("commit-tree", "HEAD^{tree}", "-m", privateText)
			f.replaceAnchor(hash)
			return hash
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			var hash string
			if tc.path != "" {
				hash = f.commit(tc.path, tc.message)
			}
			if tc.change != nil {
				fields := map[string]any{"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true}
				hash = tc.change(f, hash, fields)
			}
			got, mismatch, err := f.run("skip")
			if err != nil || mismatch != (tc.want != "") {
				t.Fatalf("mismatch = %t, error = %v", mismatch, err)
			}
			if tc.want == "" {
				requireFindings(t, got)
			} else {
				requireFindings(t, got, finding{tc.want, hash})
			}
			if (got.Checks["commits"] == "not_checked") != (tc.want == "anchor-not-ancestor") {
				t.Fatalf("unexpected commits check state %v", got.Checks)
			}
		})
	}
}

func TestTicketCommitReconciliation(t *testing.T) {
	gate := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, task, gateTrailer, gateAudit string
		wantFinding                        bool
	}{
		{"matching", "ticket:fixture-issue.md", gate, gate, false},
		{"wrong gate hash", "ticket:fixture-issue.md", gate, testPatch, true},
		{"missing audit gate hash", "ticket:fixture-issue.md", gate, "", true},
		{"missing gate trailer", "ticket:fixture-issue.md", "", gate, true},
		{"bad task ID", "ticket:../fixture-issue.md", gate, gate, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			message := "factory(fixer): fixture-issue\n\nFactory-Work-Id: fixture-run\n" +
				"Factory-Patch-Sha256: " + testPatch + "\nFactory-Task: " + tc.task + "\nTicket-Key: fixture:issue\n"
			if tc.gateTrailer != "" {
				message += "Gate-Patch-Sha256: " + tc.gateTrailer + "\n"
			}
			write(t, filepath.Join(string(f.repo), factoryPath), privateText)
			write(t, filepath.Join(string(f.repo), "metrics/loop.jsonl"), "{}\n")
			f.git("add", "--", factoryPath, "metrics/loop.jsonl")
			hash := f.commit("issues/closed/fixture-issue.md", message)
			fields := map[string]any{
				"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true,
			}
			if tc.gateAudit != "" {
				fields["gate_patch_sha256"] = tc.gateAudit
			}
			f.audit("2026-12", "1", "1", "reflect", "reflected", fields)
			got, mismatch, err := f.run("skip")
			if err != nil || mismatch != tc.wantFinding || len(got.Deferred) != 0 {
				t.Fatalf("mismatch = %t, error = %v, deferred = %d", mismatch, err, len(got.Deferred))
			}
			if tc.wantFinding {
				requireFindings(t, got, finding{"commit-without-record", hash})
			} else {
				requireFindings(t, got)
			}
		})
	}
}

func TestHumanTicketAndCorpusHistory(t *testing.T) {
	f := newFixture(t)
	f.commit("issues/open/fixture-human.md", "Open fixture ticket")
	f.commit("corpus/fixture/data.json", "Add fixture recording")
	got, mismatch, err := f.run("skip")
	if err != nil || mismatch || got.Counts["commits"] != 2 || len(got.Deferred) != 0 {
		t.Fatalf("mismatch = %t, error = %v, commits = %d, deferred = %d", mismatch, err, got.Counts["commits"], len(got.Deferred))
	}
	requireFindings(t, got)
}

func (f *fixture) replaceAnchor(hash string) {
	f.t.Helper()
	path := filepath.Join(f.dir, "policy.yaml")
	write(f.t, path, strings.Replace(read(f.t, path), f.anchor, hash, 1))
}

func TestFirstParentHistory(t *testing.T) {
	f := newFixture(t)
	f.git("checkout", "-b", "side")
	changed := f.commit(factoryPath, privateText)
	f.git("checkout", "main")
	f.commit("docs/main.md", privateText)
	f.git("merge", "--no-ff", "side", "-m", "merge")
	merge := f.git("rev-parse", "HEAD")
	got, _, err := f.run("skip")
	if err != nil || got.Counts["commits"] != 2 || changed == merge {
		t.Fatalf("wrong first-parent scan: %+v, error %v", got, err)
	}
	requireFindings(t, got, finding{"unrecorded-change-in-factory-paths", merge})
}

const (
	workFile      = "factory-p0.yml"
	reconcileFile = "factory-reconcile.yml"
	nowRun        = "2026-12-01T00:04:00Z"
	cutoffRun     = "2026-11-30T00:00:00Z"
)

func runJSON(id int64, attempt int, workflow, timestamp, status, conclusion string) workflowRun {
	stamp, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		panic(err)
	}
	return workflowRun{ID: id, Attempt: attempt, Path: ".github/workflows/" + workflow, Event: "schedule", HeadBranch: "main",
		Status: status, Conclusion: json.RawMessage(conclusion), CreatedAt: stamp}
}

func (f *fixture) writeRuns(runs ...workflowRun) {
	f.t.Helper()
	data, err := json.Marshal(runs)
	if err != nil {
		f.t.Fatal(err)
	}
	write(f.t, filepath.Join(f.dir, "runs.json"), string(data))
}

func TestRunReconciliation(t *testing.T) {
	work := runJSON(100, 2, workFile, cutoffRun, "completed", `"success"`)
	for _, tc := range []struct {
		name   string
		change func(*fixture)
		want   []finding
		state  string
	}{
		{"same month", func(f *fixture) { f.audit("2026-11", "100", "2", "work", "job", nil) }, nil, "checked"},
		{"next month", func(f *fixture) { f.audit("2026-12", "100", "2", "work", "job", nil) }, nil, "checked"},
		{"missing", func(*fixture) {}, []finding{{"run-without-audit", "100"}}, "checked"},
		{"earlier attempt", func(f *fixture) { f.audit("2026-11", "100", "1", "work", "job", nil) }, nil, "checked"},
		{"later attempt", func(f *fixture) { f.audit("2026-11", "100", "3", "work", "job", nil) }, []finding{{"run-without-audit", "100"}}, "checked"},
		{"wrong stage", func(f *fixture) { f.audit("2026-11", "100", "2", "check", "job", nil) },
			[]finding{{"audit-from-wrong-workflow", "audit/2026-11/100-2-check.jsonl"}, {"run-without-audit", "100"}}, "checked"},
		{"bad hash chain", func(f *fixture) {
			const name = "audit/2026-11/100-2-work.jsonl"
			f.audit("2026-11", "100", "2", "work", "job", nil)
			f.store.audits[name] = []byte(strings.Replace(string(f.store.audits[name]), `"job"`, `"bogus"`, 1))
		}, []finding{{"audit-corrupt", "audit/2026-11/100-2-work.jsonl"}, {"run-without-audit", "100"}}, "checked"},
		{"wrong audit identity", func(f *fixture) {
			name := f.audit("2026-11", "123", "1", "check", "job", nil)
			f.store.audits["audit/2026-11/100-2-work.jsonl"] = f.store.audits[name]
		}, []finding{{"audit-corrupt", "audit/2026-11/100-2-work.jsonl"}, {"run-without-audit", "100"}}, "checked"},
		{"invalid object name", func(f *fixture) {
			f.audit("2026-11", "100", "2", "work", "job", nil)
			f.store.audits["audit/2026-12/unexpected.jsonl"] = []byte(privateText)
		}, []finding{{"audit-corrupt", "audit/2026-12/unexpected.jsonl"}}, "checked"},
		{"filter", func(f *fixture) {
			f.writeRuns(runJSON(999, 1, workFile, nowRun, "completed", `"failure"`),
				runJSON(8, 1, workFile, "2026-11-29T23:59:59Z", "completed", `"failure"`),
				runJSON(9, 1, "other.yml", nowRun, "completed", `"failure"`),
				runJSON(10, 1, workFile, nowRun, "in_progress", `null`))
		}, nil, "checked"},
		{"outside audited months", func(f *fixture) {
			p := filepath.Join(f.dir, "policy.yaml")
			write(f.t, p, strings.Replace(read(f.t, p), cutoffRun, "2026-10-01T00:00:00Z", 1))
			f.writeRuns(runJSON(99, 1, workFile, "2026-10-31T23:59:59Z", "completed", `null`))
		}, nil, "not_checked"},
		{"reconcile run without audit", func(f *fixture) {
			f.writeRuns(runJSON(101, 1, reconcileFile, nowRun, "completed", `"failure"`))
		}, nil, "checked"},
		{"not run", func(f *fixture) {
			f.writeRuns(runJSON(102, 1, workFile, nowRun, "completed", `"cancelled"`),
				runJSON(103, 1, workFile, nowRun, "completed", `"skipped"`),
				runJSON(104, 1, workFile, nowRun, "completed", `"startup_failure"`))
		}, nil, "partial"},
		{"not started", func(f *fixture) {
			f.writeRuns(runJSON(103, 1, workFile, nowRun, "completed", `"skipped"`),
				runJSON(104, 1, workFile, nowRun, "completed", `"startup_failure"`))
		}, nil, "checked"},
		{"truncated listing", func(f *fixture) {
			f.audit("2026-11", "100", "2", "work", "job", nil)
			f.runsTotal = "2"
		}, nil, "partial"},
		{"listing total reached", func(f *fixture) {
			f.audit("2026-11", "100", "2", "work", "job", nil)
			f.runsTotal = "1"
		}, nil, "checked"},
		{"other events and branches", func(f *fixture) {
			push, branch := work, work
			push.Event = "push"
			branch.ID, branch.HeadBranch = 105, privateText
			f.writeRuns(push, branch)
		}, nil, "checked"},
		{"listing starts after cutoff", func(f *fixture) { f.runsFrom = "2026-11-30T00:00:01Z" }, []finding{{"run-without-audit", "100"}}, "partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.writeRuns(work)
			tc.change(f)
			got, _, err := f.run("skip")
			if err != nil || got.Checks["runs"] != tc.state || !slices.Equal(f.store.months, []string{"2026-11", "2026-12"}) {
				t.Fatalf("unexpected result %+v, months %v, error %v", got, f.store.months, err)
			}
			requireFindings(t, got, tc.want...)
			if tc.name == "reconcile run without audit" && got.Counts["reconcile_runs_without_audit"] != 1 ||
				tc.name == "not run" && got.Counts["runs_unrecorded_not_run"] != 3 ||
				tc.name == "not started" && got.Counts["runs_unrecorded_not_run"] != 2 {
				t.Fatalf("unexpected counts %v", got.Counts)
			}
			if tc.name == "other events and branches" && got.Counts["runs"] != 0 {
				t.Fatal("runs outside the factory triggers or default branch were compared")
			}
		})
	}
}

func TestConsecutiveFailures(t *testing.T) {
	for _, tc := range []struct{ name, latest, want string }{
		{"three failures", `"failure"`, "110"},
		{"intervening success", `"success"`, ""},
		{"null conclusion", `null`, ""},
		{"cancelled", `"cancelled"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.writeRuns(
				runJSON(102, 1, workFile, cutoffRun, "completed", `"failure"`),
				runJSON(120, 1, reconcileFile, "2026-12-01T00:05:00Z", "completed", `"success"`),
				runJSON(108, 1, workFile, "2026-12-01T00:03:00Z", "completed", `"failure"`),
				runJSON(110, 1, workFile, nowRun, "completed", tc.latest),
			)
			for _, id := range []string{"102", "108", "110"} {
				f.audit("2026-12", id, "1", "work", "job", nil)
			}
			f.audit("2026-12", "120", "1", "reconcile", "job", nil)
			got, _, err := f.run("skip")
			if err != nil || got.Checks["failures"] != "checked" {
				t.Fatalf("could not check failures: %v", err)
			}
			if tc.want == "" {
				requireFindings(t, got)
			} else {
				requireFindings(t, got, finding{"failures-in-a-row", tc.want})
			}
		})
	}
}

func TestConsecutiveFailuresUseStageMapping(t *testing.T) {
	f := newFixture(t)
	p := filepath.Join(f.dir, "policy.yaml")
	write(t, p, strings.Replace(read(t, p), reconcileFile+": reconcile", "nightly-reconcile.yml: reconcile", 1))
	f.writeRuns(
		runJSON(102, 1, workFile, cutoffRun, "completed", `"failure"`),
		runJSON(108, 1, workFile, "2026-12-01T00:03:00Z", "completed", `"failure"`),
		runJSON(120, 1, "nightly-reconcile.yml", "2026-12-01T00:03:30Z", "completed", `"success"`),
		runJSON(110, 1, workFile, nowRun, "completed", `"failure"`),
	)
	for _, id := range []string{"102", "108", "110"} {
		f.audit("2026-12", id, "1", "work", "job", nil)
	}
	f.audit("2026-12", "120", "1", "reconcile", "job", nil)
	got, _, err := f.run("skip")
	if err != nil || got.Checks["failures"] != "checked" {
		t.Fatalf("could not check failures: %v", err)
	}
	requireFindings(t, got, finding{"failures-in-a-row", "110"})
}

func TestConsecutiveFailuresExternalBudgetSkip(t *testing.T) {
	const externalFile = "factory-p0-external.yml"
	for _, tc := range []struct {
		name, externalResult, want string
		attempt                    int
		reserved, newerFailure     bool
	}{
		{"budget skip", "success", "", 1, false, false},
		{"budget skip within streak", "success", "112", 1, false, true},
		{"external failure", "failure", "110", 1, false, false},
		{"reservation present", "success", "110", 1, true, false},
		{"skip on earlier attempt", "success", "110", 2, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			runs := []workflowRun{
				runJSON(102, 1, workFile, cutoffRun, "completed", `"failure"`),
				runJSON(108, 1, workFile, "2026-12-01T00:03:00Z", "completed", `"failure"`),
				runJSON(110, tc.attempt, externalFile, nowRun, "completed", `"failure"`),
			}
			if tc.newerFailure {
				runs = append(runs, runJSON(112, 1, workFile, "2026-12-01T00:05:00Z", "completed", `"failure"`))
				f.audit("2026-12", "112", "1", "work", "job", nil)
			}
			f.writeRuns(runs...)
			for _, id := range []string{"102", "108"} {
				f.audit("2026-12", id, "1", "work", "job", nil)
			}
			b, err := auditlog.New("external", "110", "1", "", f.auditAt)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Append("job", map[string]any{"results": map[string]string{"external": tc.externalResult}}); err != nil {
				t.Fatal(err)
			}
			if tc.reserved {
				err = b.Append("external", map[string]any{"reserved": map[string]int{"sm-read": 500}})
			} else {
				err = b.Append("missing", map[string]any{"file": "reservation"})
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := b.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			f.store.audits["audit/2026-12/110-1-external.jsonl"] = data

			got, mismatch, err := f.run("skip")
			wantStop := tc.want != ""
			if err != nil || mismatch != wantStop || got.StopSet != wantStop || (f.store.stopCalls != 0) != wantStop {
				t.Fatalf("mismatch = %t, stop = %t, stop calls = %d, findings = %+v, error = %v",
					mismatch, got.StopSet, f.store.stopCalls, got.Findings, err)
			}
			if wantStop {
				requireFindings(t, got, finding{"failures-in-a-row", tc.want})
			} else {
				requireFindings(t, got)
			}
		})
	}
}

func TestSessionReconciliation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*fixture)
		want       string
		notChecked string
	}{
		{"recorded by audit", func(f *fixture) {
			f.store.current = nil
			f.audit("2026-11", "1", "1", "work", "session_started", map[string]any{"session_id": "sesn_1", "metadata": privateText})
		}, "", ""},
		{"recorded by active session ID", func(*fixture) {}, "", ""},
		{"recorded during grace", func(f *fixture) { f.store.current.SessionID = "" }, "", ""},
		{"unknown session", func(f *fixture) { f.store.current = nil }, "session-without-record", ""},
		{"grace ended", func(f *fixture) {
			f.store.current.SessionID = ""
			f.store.current.StartedAt = testNow.Add(-10 * time.Minute)
		}, "session-without-record", ""},
		{"grace does not cover equal creation time", func(f *fixture) {
			f.store.current.SessionID = ""
			f.store.current.StartedAt = f.claude.listed[0].CreatedAt
		}, "session-without-record", ""},
		{"grace does not cover older session", func(f *fixture) {
			f.store.current.SessionID = ""
			f.store.current.StartedAt = f.claude.listed[0].CreatedAt.Add(time.Second)
		}, "session-without-record", ""},
		{"grace does not apply to different named session", func(f *fixture) {
			f.store.current.SessionID = "sesn_other"
		}, "session-without-record", "active_session_not_listed"},
		{"old session not collected", func(f *fixture) {
			f.claude.listed[0].CreatedAt = testNow.Add(-40*time.Minute - time.Second)
		}, "session-not-collected", ""},
		{"age exactly at limit with grace", func(f *fixture) {
			f.claude.listed[0].CreatedAt = testNow.Add(-40 * time.Minute)
		}, "", ""},
		{"older than the seven day window", func(f *fixture) {
			f.store.current = nil
			f.claude.listed[0].CreatedAt = testNow.AddDate(0, 0, -8)
		}, "", ""},
		{"different model", func(f *fixture) { f.claude.listed[0].Agent.Model = privateText }, "session-definition-mismatch", ""},
		{"different system prompt", func(f *fixture) { f.claude.listed[0].Agent.System = new("different") }, "session-definition-mismatch", ""},
		{"different tool default", func(f *fixture) { f.claude.listed[0].Agent.Tools[0].DefaultConfig.Enabled = new(true) }, "session-definition-mismatch", ""},
		{"different tool config", func(f *fixture) { f.claude.listed[0].Agent.Tools[0].Configs[0].Enabled = false }, "session-definition-mismatch", ""},
		{"different networking mode", func(f *fixture) { f.claude.env.Config.Networking.Type = "unrestricted" }, "session-definition-mismatch", ""},
		{"different allowed hosts", func(f *fixture) {
			f.claude.env.Config.Networking.AllowedHosts = []string{"extra.invalid"}
		}, "session-definition-mismatch", ""},
		{"allowed host set", func(f *fixture) {
			f.claude.env.Config.Networking.AllowedHosts = []string{"sum.golang.org", "proxy.golang.org", "sum.golang.org"}
		}, "", ""},
		{"environment absent", func(f *fixture) {
			f.claude.envErr = &claude.HTTPError{StatusCode: 404, Body: privateText}
		}, "", "environment"},
		{"missing snapshot field", func(f *fixture) { f.claude.listed[0].Agent.System = nil }, "", "system_prompt"},
		{"missing definition", func(f *fixture) { f.store.current.Role = "obsolete" }, "", "role_definition"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			role := f.policy.Roles["fixer"]
			f.store.current = &factorystate.InProgress{Role: "fixer", SessionID: "sesn_1", MinutesLimit: 30, StartedAt: testNow.Add(-3 * time.Minute)}
			f.claude.listed = []claude.ListedSession{{ID: "sesn_1", CreatedAt: testNow.Add(-2 * time.Minute), EnvironmentID: "env_1",
				Agent: claude.ManagedAgent(role.Model, privateText)}}
			f.claude.env = claude.Environment{ID: "env_1", Config: claude.ManagedEnvironment(f.policy.ManagedAllowedHosts(role))}
			tc.change(f)
			got, _, err := f.run("check")
			reads := 1
			if tc.want == "session-without-record" {
				reads = 2
			}
			if err != nil || f.store.currentReads != reads ||
				(got.Checks["sessions"] == "not_checked") != (tc.notChecked != "") ||
				tc.notChecked != "" && !slices.Equal(got.SessionNotChecked, []string{tc.notChecked}) {
				t.Fatalf("session result %+v, error %v", got, err)
			}
			if tc.want == "" {
				requireFindings(t, got)
			} else {
				requireFindings(t, got, finding{tc.want, "sesn_1"})
			}
		})
	}
}

func TestFindingCaps(t *testing.T) {
	f := newFixture(t)
	for i := range 201 {
		f.store.audits[fmt.Sprintf("audit/2026-12/unknown-%d", i)] = nil
	}
	got, _, err := f.run("skip")
	if err != nil || len(got.Findings) != 200 || got.Counts["findings"] != 201 {
		t.Fatalf("result cap is wrong: %d of %d, error %v", len(got.Findings), got.Counts["findings"], err)
	}
	lines, err := auditlog.Verify(f.store.putData)
	if err != nil {
		t.Fatal(err)
	}
	var summary report
	if err := json.Unmarshal(lines[1].Data, &summary); err != nil || len(summary.Findings) != 50 || summary.Counts["findings"] != 201 {
		t.Fatalf("audit finding cap is wrong: %d of %d, error %v", len(summary.Findings), summary.Counts["findings"], err)
	}
}

func TestSettleTime(t *testing.T) {
	factoryMessage := privateText + "\n\nFactory-Work-Id: unit-1\nFactory-Patch-Sha256: " + testPatch
	for _, tc := range []struct {
		name     string
		age      time.Duration
		record   bool
		runs     []workflowRun
		deferred bool
	}{
		{"young commit", 14 * time.Minute, false, nil, true},
		{"settled commit", 15 * time.Minute, false, nil, false},
		{"future commit", -5 * time.Minute, false, nil, false},
		{"far future commit", -16 * time.Minute, false, nil, false},
		{"young record", 14 * time.Minute, true, nil, true},
		{"settled record", 15 * time.Minute, true, nil, false},
		{"record slightly ahead", -time.Minute, true, nil, true},
		{"record far ahead", -16 * time.Minute, true, nil, false},
		{"commit during a work run", 59 * time.Minute, false, []workflowRun{runJSON(5, 1, workFile, nowRun, "in_progress", `null`)}, true},
		{"record during a work run", 59 * time.Minute, true, []workflowRun{runJSON(5, 1, workFile, nowRun, "queued", `null`)}, true},
		{"old commit during a work run", 60 * time.Minute, false, []workflowRun{runJSON(5, 1, workFile, nowRun, "in_progress", `null`)}, false},
		{"commit during a check run", 30 * time.Minute, false, []workflowRun{runJSON(5, 1, "factory-p0-check.yml", nowRun, "in_progress", `null`)}, false},
		{"commit after a completed work run", 30 * time.Minute, false, []workflowRun{runJSON(5, 1, workFile, nowRun, "completed", `"success"`)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			kind, id := "commit-without-record", ""
			if tc.record {
				kind, id = "record-without-commit", strings.Repeat("b", 40)
				f.auditAt = testNow.Add(-tc.age)
				f.audit("2026-12", "1", "1", "reflect", "reflected", map[string]any{"commit": id, "target_ref": mainTarget, "pushed": true})
			} else {
				f.commitAt(testNow.Add(-tc.age))
				id = f.commit(factoryPath, factoryMessage)
			}
			if tc.runs != nil {
				f.writeRuns(tc.runs...)
				f.audit("2026-12", "5", "1", f.policy.Reconcile.Workflows[path.Base(tc.runs[0].Path)], "job", nil)
				if tc.record {
					// The record's run is the listed work run.
					delete(f.store.audits, "audit/2026-12/1-1-reflect.jsonl")
					f.audit("2026-12", "5", "1", "reflect", "reflected", map[string]any{"commit": id, "target_ref": mainTarget, "pushed": true})
				}
			}
			got, mismatch, err := f.run("check")
			if err != nil || mismatch == tc.deferred || got.Checks["commits"] != "checked" || got.Complete == tc.deferred {
				t.Fatalf("mismatch = %t, complete = %t, checks %v, error = %v", mismatch, got.Complete, got.Checks, err)
			}
			if tc.deferred {
				requireFindings(t, got)
				if !slices.Equal(got.Deferred, []finding{{kind, id}}) || got.Counts["deferred"] != 1 || got.StopPresent || f.store.stopCalls != 0 ||
					!slices.Equal(f.store.heartbeats, []string{"partial"}) || !slices.Equal(f.mon, []string{"partial"}) {
					t.Fatalf("deferred = %+v, counts %v, stop %t, heartbeats %v", got.Deferred, got.Counts, got.StopPresent, f.store.heartbeats)
				}
			} else {
				requireFindings(t, got, finding{kind, id})
				if len(got.Deferred) != 0 || !got.StopSet || !slices.Equal(f.store.heartbeats, []string{"mismatch"}) {
					t.Fatal("settled disagreement was deferred or did not set the stop flag")
				}
			}
		})
	}
}

func TestCommitHashCase(t *testing.T) {
	f := newFixture(t)
	hash := f.commit(factoryPath, privateText+"\n\nFactory-Work-Id: unit-1\nFactory-Patch-Sha256: "+testPatch)
	f.audit("2026-12", "1", "1", "reflect", "reflected", map[string]any{"commit": strings.ToUpper(hash), "patch_sha256": testPatch,
		"target_ref": mainTarget, "parent": strings.ToUpper(f.anchor), "pushed": true})
	got, mismatch, err := f.run("skip")
	if err != nil || mismatch || got.Checks["commits"] != "checked" {
		t.Fatalf("mismatch = %t, checks %v, error = %v", mismatch, got.Checks, err)
	}
	requireFindings(t, got)
}

func TestCommitsOutsideAuditWindow(t *testing.T) {
	factoryMessage := privateText + "\n\nFactory-Work-Id: unit-1\nFactory-Patch-Sha256: " + testPatch
	october := time.Date(2026, 10, 31, 23, 59, 59, 0, time.UTC)
	t.Run("backdated commit without record", func(t *testing.T) {
		f := newFixture(t)
		f.commitAt(october)
		hash := f.commit(factoryPath, factoryMessage)
		got, mismatch, err := f.run("skip")
		if err != nil || !mismatch || got.Checks["commits"] != "checked" || !got.StopSet ||
			!slices.Equal(f.store.months, []string{"2026-11", "2026-12", "2026-10"}) || !slices.Equal(f.store.heartbeats, []string{"mismatch"}) {
			t.Fatalf("unexpected result %+v, months %v, heartbeats %v, error %v", got, f.store.months, f.store.heartbeats, err)
		}
		requireFindings(t, got, finding{"commit-without-record", hash})
	})
	t.Run("record in the commit's own month", func(t *testing.T) {
		f := newFixture(t)
		f.commitAt(october)
		hash := f.commit(factoryPath, factoryMessage)
		f.auditAt = october
		f.audit("2026-10", "1", "1", "reflect", "reflected",
			map[string]any{"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true})
		got, mismatch, err := f.run("skip")
		if err != nil || mismatch || got.Checks["commits"] != "checked" || got.Counts["audit_objects"] != 1 {
			t.Fatalf("unexpected result %+v, error %v", got, err)
		}
		requireFindings(t, got)
	})
	t.Run("record in the month after an adjacent commit", func(t *testing.T) {
		// The newer commit claims the earlier month, so its months are loaded first.
		f := newFixture(t)
		f.commitAt(time.Date(2026, 9, 30, 23, 59, 0, 0, time.UTC))
		first := f.commit(factoryPath, factoryMessage)
		f.auditAt = time.Date(2026, 10, 1, 0, 1, 0, 0, time.UTC)
		f.audit("2026-10", "1", "1", "reflect", "reflected",
			map[string]any{"commit": first, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true})
		august := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)
		f.commitAt(august)
		second := f.commit("services/example/other.go", factoryMessage)
		f.auditAt = august
		f.audit("2026-08", "2", "1", "reflect", "reflected",
			map[string]any{"commit": second, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": first, "pushed": true})
		got, mismatch, err := f.run("skip")
		if err != nil || mismatch || !slices.Equal(f.store.months, []string{"2026-11", "2026-12", "2026-08", "2026-09", "2026-10"}) {
			t.Fatalf("unexpected result %+v, months %v, error %v", got, f.store.months, err)
		}
		requireFindings(t, got)
	})
	t.Run("forged object in an old month", func(t *testing.T) {
		f := newFixture(t)
		f.commitAt(october)
		hash := f.commit(factoryPath, factoryMessage)
		name := f.audit("2026-10", "1", "1", "reflect", "reflected",
			map[string]any{"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true})
		f.store.created[name] = testNow.Add(-time.Minute)
		got, _, err := f.run("skip")
		if err != nil {
			t.Fatal(err)
		}
		requireFindings(t, got, finding{"audit-from-unlisted-run", name}, finding{"commit-without-record", hash})
	})
	t.Run("object at the edge of the listing window", func(t *testing.T) {
		f := newFixture(t)
		hash := f.commit(factoryPath, factoryMessage)
		name := f.audit("2026-11", "1", "1", "reflect", "reflected",
			map[string]any{"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true})
		f.store.created[name] = time.Date(2026, 11, 18, 1, 0, 0, 0, time.UTC)
		got, mismatch, err := f.run("skip")
		if err != nil || mismatch {
			t.Fatalf("unexpected result %+v, error %v", got, err)
		}
		requireFindings(t, got)
	})
	t.Run("extra month limit", func(t *testing.T) {
		f := newFixture(t)
		var hashes []string
		for i := range 7 {
			at := time.Date(2025, time.Month(1+2*i), 15, 0, 0, 0, 0, time.UTC)
			f.commitAt(at)
			hash := f.commit(fmt.Sprintf("services/example/handler%d.go", i), factoryMessage)
			f.auditAt = at
			f.audit(at.Format(monthLayout), fmt.Sprint(i+1), "1", "reflect", "reflected",
				map[string]any{"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.git("rev-parse", hash+"^"), "pushed": true})
			hashes = append(hashes, hash)
		}
		got, _, err := f.run("skip")
		if err != nil || len(f.store.months) != 2+maxExtraMonths {
			t.Fatalf("months %v, error %v", f.store.months, err)
		}
		// Commits are checked newest first, so the oldest one exceeds the limit.
		requireFindings(t, got, finding{"commit-without-record", hashes[0]})
	})
	t.Run("invalid claimed month", func(t *testing.T) {
		f := newFixture(t)
		t.Setenv("GIT_COMMITTER_DATE", "@0 +0000")
		f.git("commit", "--allow-empty", "-m", factoryMessage)
		t.Setenv("GIT_COMMITTER_DATE", "@253402300800 +0000")
		f.git("commit", "--allow-empty", "-m", factoryMessage)
		hash := f.git("rev-parse", "HEAD")
		if stamp := f.git("show", "-s", "--format=%ct", "HEAD"); stamp != "253402300800" {
			t.Fatalf("committer time %s", stamp)
		}
		got, _, err := f.run("skip")
		if err != nil || !slices.Equal(f.store.months, []string{"2026-11", "2026-12", "1970-01", "1970-02"}) {
			t.Fatalf("months %v, error %v", f.store.months, err)
		}
		requireFindings(t, got, finding{"commit-without-record", hash}, finding{"commit-without-record", f.git("rev-parse", "HEAD^")})
	})
}

func TestUnlistedRunAudit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		created time.Time
		runID   string
		total   string
		want    bool
	}{
		{"created before the listing", time.Date(2026, 11, 17, 23, 59, 59, 0, time.UTC), "5", "0", false},
		{"created inside the first day of the listing", time.Date(2026, 11, 18, 23, 59, 59, 0, time.UTC), "5", "0", false},
		{"created a day after the listing start", time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC), "5", "0", true},
		{"current run", testNow, "999", "0", false},
		{"listing truncated", testNow, "5", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.claude.listed = []claude.ListedSession{{ID: "sesn_1", CreatedAt: testNow.Add(-2 * time.Hour)}}
			name := f.audit("2026-12", tc.runID, "1", "work", "session_started", map[string]any{"session_id": "sesn_1"})
			f.store.created[name] = tc.created
			f.runsTotal = tc.total
			got, _, err := f.run("check")
			if err != nil {
				t.Fatal(err)
			}
			if tc.want {
				requireFindings(t, got, finding{"session-without-record", "sesn_1"}, finding{"audit-from-unlisted-run", name})
			} else {
				requireFindings(t, got)
			}
		})
	}
}

func TestAuditWorkflowBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
		want   []finding
	}{
		{"start event from another stage", func(f *fixture) {
			f.audit("2026-12", "1", "1", "check", "session_started", map[string]any{"session_id": "sesn_1"})
		}, []finding{{"session-without-record", "sesn_1"}}},
		{"start event from a listed work run", func(f *fixture) {
			f.writeRuns(runJSON(1, 1, workFile, nowRun, "in_progress", `null`))
			f.audit("2026-12", "1", "1", "work", "session_started", map[string]any{"session_id": "sesn_1"})
		}, nil},
		{"start event from a run of another workflow", func(f *fixture) {
			f.writeRuns(runJSON(1, 1, "factory-p0-check.yml", nowRun, "in_progress", `null`))
			f.audit("2026-12", "1", "1", "work", "session_started", map[string]any{"session_id": "sesn_1"})
		}, []finding{{"session-without-record", "sesn_1"}, {"audit-from-wrong-workflow", "audit/2026-12/1-1-work.jsonl"}}},
		{"start event from an unconfigured workflow", func(f *fixture) {
			f.writeRuns(runJSON(1, 1, "other.yml", nowRun, "completed", `"success"`))
			f.audit("2026-12", "1", "1", "work", "session_started", map[string]any{"session_id": "sesn_1"})
		}, []finding{{"session-without-record", "sesn_1"}, {"audit-from-wrong-workflow", "audit/2026-12/1-1-work.jsonl"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.claude.listed = []claude.ListedSession{{ID: "sesn_1", CreatedAt: testNow.Add(-2 * time.Hour)}}
			tc.change(f)
			got, _, err := f.run("check")
			if err != nil {
				t.Fatal(err)
			}
			requireFindings(t, got, tc.want...)
		})
	}
	for _, workflow := range []string{workFile, "factory-p0-check.yml"} {
		f := newFixture(t)
		hash := f.commit(factoryPath, privateText+"\n\nFactory-Work-Id: unit-1\nFactory-Patch-Sha256: "+testPatch)
		f.writeRuns(runJSON(7, 1, workflow, nowRun, "in_progress", `null`))
		f.audit("2026-12", "7", "1", "reflect", "reflected",
			map[string]any{"commit": hash, "patch_sha256": testPatch, "target_ref": mainTarget, "parent": f.anchor, "pushed": true})
		got, _, err := f.run("skip")
		if err != nil {
			t.Fatal(err)
		}
		if workflow == workFile {
			requireFindings(t, got)
		} else {
			requireFindings(t, got, finding{"commit-without-record", hash}, finding{"audit-from-wrong-workflow", "audit/2026-12/7-1-reflect.jsonl"})
		}
	}
}

func TestSessionStartedDuringListing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reread *factorystate.InProgress
		want   []finding
	}{
		{"record names the session", &factorystate.InProgress{Role: "fixer", SessionID: "sesn_1", StartedAt: testNow.Add(-3 * time.Minute)}, nil},
		{"record in grace", &factorystate.InProgress{Role: "fixer", StartedAt: testNow.Add(-3 * time.Minute)}, nil},
		{"record still absent", nil, []finding{{"session-without-record", "sesn_1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.store.reread = tc.reread
			f.claude.listed = []claude.ListedSession{{ID: "sesn_1", CreatedAt: testNow.Add(-2 * time.Minute)}}
			got, _, err := f.run("check")
			if err != nil || f.store.currentReads != 2 {
				t.Fatalf("reads %d, error %v", f.store.currentReads, err)
			}
			requireFindings(t, got, tc.want...)
			if tc.want == nil && (!got.Complete || !slices.Equal(f.store.heartbeats, []string{"match"}) || !slices.Equal(f.mon, []string{"match"})) {
				t.Fatalf("complete run did not report match: %+v, heartbeats %v", got, f.store.heartbeats)
			}
		})
	}
}
