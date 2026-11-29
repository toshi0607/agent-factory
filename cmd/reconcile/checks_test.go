package main

import (
	"encoding/json"
	"fmt"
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
	return workflowRun{id, attempt, ".github/workflows/" + workflow, privateText, status, json.RawMessage(conclusion), stamp}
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
		{"wrong attempt", func(f *fixture) { f.audit("2026-11", "100", "1", "work", "job", nil) }, []finding{{"run-without-audit", "100"}}, "checked"},
		{"wrong stage", func(f *fixture) { f.audit("2026-11", "100", "2", "check", "job", nil) }, []finding{{"run-without-audit", "100"}}, "checked"},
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
		{"older reconcile runs checked", func(f *fixture) {
			f.writeRuns(runJSON(101, 1, reconcileFile, nowRun, "completed", `"success"`))
		}, []finding{{"run-without-audit", "101"}}, "checked"},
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
			if err != nil || f.store.currentReads != 1 ||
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
