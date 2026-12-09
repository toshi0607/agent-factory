package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/poc/record"
)

const (
	ticketTask     = "ticket:fixture-issue.md"
	ticketKey      = "widgets|GetWidget|OK->UNIMPLEMENTED|"
	openIssue      = "issues/open/fixture-issue.md"
	closedIssue    = "issues/closed/fixture-issue.md"
	priorIssue     = "issues/closed/fixture-prior.md"
	otherOpen      = "issues/open/fixture-other.md"
	ticketDocument = "---\nkey: \"widgets|GetWidget|OK->UNIMPLEMENTED|\"\n---\nfixture\n"
	priorMetrics   = "{\"work_id\":\"fixture-prior\"}\n"
	// nextMetrics is replaced with a line naming the work under test.
	nextMetrics = "{next}\n"
)

func gateLine(workID, base, key string) string {
	data, err := json.Marshal(map[string]string{"work_id": workID, "base_commit": base, "ticket_key": key})
	if err != nil {
		panic(err)
	}
	return string(data)
}

func writeTicketFixture(t *testing.T, dir string) {
	t.Helper()
	put(t, filepath.Join(dir, openIssue), ticketDocument)
	put(t, filepath.Join(dir, priorIssue), ticketDocument)
}

func fixtureDelta(t *testing.T, dir string, updates map[string]string) (string, string) {
	t.Helper()
	base := testGit(t, dir, "write-tree")
	for name, content := range updates {
		name = filepath.Join(dir, name)
		if content == "" {
			if err := os.Remove(name); err != nil {
				t.Fatal("cannot remove fixture file")
			}
		} else {
			put(t, name, content)
		}
	}
	testGit(t, dir, "add", "-A")
	tree := testGit(t, dir, "write-tree")
	diff, err := patchcheck.Git(dir, nil, "diff", "--binary", "--no-renames", base, tree, "--")
	if err != nil || len(diff) == 0 {
		t.Fatal("cannot create fixture patch")
	}
	return string(diff), tree
}

func TestVerifyGatePatch(t *testing.T) {
	for _, tc := range []struct {
		name, priorLog, afterLog, reason  string
		baseClosed, line                  string
		changes                           map[string]string
		noPatch, noMetrics, p0, wrongTree bool
		amend                             func(*record.CheckResult)
	}{
		{name: "close with identical copy", changes: map[string]string{openIssue: "", closedIssue: ticketDocument}},
		{name: "rewrite and add open tickets", priorLog: priorMetrics, changes: map[string]string{
			otherOpen: "updated\n", "issues/open/fixture-next.md": ticketDocument, openIssue: "", closedIssue: ticketDocument,
		}},
		{name: "append after unterminated line", priorLog: strings.TrimSuffix(priorMetrics, "\n"), afterLog: priorMetrics + nextMetrics,
			changes: map[string]string{openIssue: "", closedIssue: ticketDocument}},
		{name: "reclose replaces an earlier closure", baseClosed: "earlier closure\n",
			changes: map[string]string{openIssue: "", closedIssue: ticketDocument}},
		{name: "reclose keeps an identical closure", baseClosed: ticketDocument, changes: map[string]string{openIssue: ""}},
		{name: "ticket not closed", changes: map[string]string{otherOpen: "updated\n"}, reason: "must close the task's ticket"},
		{name: "metrics line names another work", changes: map[string]string{openIssue: "", closedIssue: ticketDocument},
			line: gateLine("p0-20261127T012345Z-ffffffff", "{base}", ticketKey), reason: "metrics line does not match"},
		{name: "metrics line names another ticket", changes: map[string]string{openIssue: "", closedIssue: ticketDocument},
			line: gateLine(testWorkID, "{base}", "widgets|GetWidget|OK->INTERNAL|"), reason: "metrics line does not match"},
		{name: "metrics line names another base", changes: map[string]string{openIssue: "", closedIssue: ticketDocument},
			line: gateLine(testWorkID, strings.Repeat("0", 40), ticketKey), reason: "metrics line does not match"},
		{name: "wrong hash", reason: "judge gate patch hash mismatch", amend: func(r *record.CheckResult) {
			r.GatePatchSHA256 = strings.Repeat("a", 64)
		}},
		{name: "failed verdict", reason: "passing gate verdict", amend: func(r *record.CheckResult) {
			r.GateVerdict = json.RawMessage(`{"pass":false}`)
		}},
		{name: "missing verdict", reason: "passing gate verdict", amend: func(r *record.CheckResult) {
			r.GateVerdict = nil
		}},
		{name: "extra path", reason: "path outside gate outputs", changes: map[string]string{"docs/fixture.md": "fixture\n"}},
		{name: "nested issue path", reason: "path outside gate outputs", changes: map[string]string{"issues/open/sub/fixture.md": ticketDocument}},
		{name: "metrics rewritten", priorLog: priorMetrics, afterLog: nextMetrics, changes: map[string]string{openIssue: "", closedIssue: ticketDocument}, reason: "must append one line"},
		{name: "two metrics lines", priorLog: priorMetrics, afterLog: priorMetrics + nextMetrics + nextMetrics, changes: map[string]string{openIssue: "", closedIssue: ticketDocument}, reason: "must append one line"},
		{name: "no metrics append", noMetrics: true, changes: map[string]string{openIssue: "", closedIssue: ticketDocument}, reason: "must append one line"},
		{name: "closed modified", changes: map[string]string{openIssue: "", closedIssue: ticketDocument, priorIssue: ticketDocument + "updated\n"},
			reason: "closed ticket change requires an identical open deletion"},
		{name: "closed deleted", changes: map[string]string{openIssue: "", closedIssue: ticketDocument, priorIssue: ""}, reason: "closed ticket cannot be deleted"},
		{name: "closed added alone", changes: map[string]string{closedIssue: ticketDocument}, reason: "closed ticket change requires"},
		{name: "reopened closure edited without a move", baseClosed: "earlier closure\n",
			changes: map[string]string{otherOpen: "", "issues/closed/fixture-other.md": "fixture other\n", closedIssue: "edited\n"},
			reason:  "closed ticket change requires"},
		{name: "open deleted alone", changes: map[string]string{openIssue: ""}, reason: "open ticket deletion requires"},
		{name: "open deleted with different base closure", baseClosed: "earlier closure\n", changes: map[string]string{openIssue: ""},
			reason: "open ticket deletion requires"},
		{name: "open deleted with different copy", changes: map[string]string{openIssue: "", closedIssue: ticketDocument + "updated\n"}, reason: "requires an identical"},
		{name: "open deleted with different filename", changes: map[string]string{openIssue: "", "issues/closed/fixture-other.md": ticketDocument}, reason: "requires an identical"},
		{name: "P0 with gate patch", p0: true, reason: "P0 work must not include a gate patch"},
		{name: "ticket without gate patch", noPatch: true, reason: "requires a gate patch"},
		{name: "rejected ticket without gate patch", noPatch: true, reason: "judge failed check: check_passed",
			amend: func(r *record.CheckResult) {
				r.CheckPassed, r.GatePatchSHA256, r.GateVerdict = false, "", json.RawMessage(`{"pass":false}`)
				r.Failures = []record.Failure{{Name: "regression", Message: "ticket gate rejected the patch"}}
			}},
		{name: "judge tree incorrectly includes gate", wrongTree: true, reason: "judged tree mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(t *testing.T, dir string) {
				writeTicketFixture(t, dir)
				put(t, filepath.Join(dir, otherOpen), "fixture other\n")
				if tc.baseClosed != "" {
					put(t, filepath.Join(dir, closedIssue), tc.baseClosed)
				}
				if tc.priorLog != "" {
					put(t, filepath.Join(dir, gateMetrics), tc.priorLog)
				}
			})
			line := strings.ReplaceAll(cmp.Or(tc.line, gateLine(testWorkID, "{base}", ticketKey)), "{base}", f.base)
			role := edit(otherStateFile)
			if tc.p0 {
				role = edit(stateFile)
			}
			dir := judgeCheckout(t, f, role)
			judged := testGit(t, dir, "write-tree")
			updates := map[string]string{}
			maps.Copy(updates, tc.changes)
			if !tc.noMetrics {
				updates[gateMetrics] = strings.ReplaceAll(cmp.Or(tc.afterLog, tc.priorLog+nextMetrics), "{next}", line)
			}
			gate, final := fixtureDelta(t, dir, updates)
			if tc.wrongTree {
				judged = final
			}
			stageInputs(t, f, role, "", judged, func(r *record.CheckResult) string {
				if !tc.p0 {
					r.Task, r.GatePatchSHA256, r.GateVerdict = ticketTask, digest([]byte(gate)), json.RawMessage(`{"pass":true}`)
				}
				if tc.amend != nil {
					tc.amend(r)
				}
				return ""
			})
			args := verifyArgs(f, false)
			if !tc.p0 {
				setFlag(args, "-task", ticketTask)
			}
			if !tc.noPatch {
				gateFile := filepath.Join(filepath.Dir(f.patch), "gate-patch.diff")
				put(t, gateFile, gate)
				args = append(args, "-gate-patch", gateFile)
			}
			if tc.reason != "" {
				runExpect(t, args, 1, tc.reason)
				if loadJSON[decision](t, f.decision).Accepted {
					t.Fatal("rejected work produced an accepted decision")
				}
				return
			}
			runExpect(t, args, 0, "")
			d := loadJSON[decision](t, f.decision)
			if !d.Accepted || d.TreeSHA != final || d.JudgedTree == nil || *d.JudgedTree != judged ||
				d.GatePatchSHA256 != digest([]byte(gate)) || d.TicketKey != ticketKey {
				t.Fatal("decision did not bind the gate patch and both trees")
			}
		})
	}
}

func TestCommitTicket(t *testing.T) {
	f := setup(t, writeTicketFixture)
	role := deleteFile(stateFile)
	// The role patch must remove the file before generation can create its child.
	nestedOutput := stateFile + "/fixture.gen.go"
	config, err := os.ReadFile(f.policy)
	if err != nil {
		t.Fatal("cannot read fixture policy")
	}
	put(t, f.policy, strings.Replace(string(config), "  gate_outputs:", "    - "+nestedOutput+"\n  gate_outputs:", 1))
	dir := judgeCheckout(t, f, role)
	gen, judged := fixtureDelta(t, dir, map[string]string{nestedOutput: "generated\n"})
	gate, final := fixtureDelta(t, dir, map[string]string{
		openIssue: "", closedIssue: ticketDocument, gateMetrics: gateLine(testWorkID, f.base, ticketKey) + "\n",
	})
	gateFile := filepath.Join(filepath.Dir(f.patch), "gate-patch.diff")
	put(t, gateFile, gate)
	gateHash := digest([]byte(gate))
	stageInputs(t, f, role, gen, judged, func(r *record.CheckResult) string {
		r.Task, r.GatePatchSHA256, r.GateVerdict = ticketTask, gateHash, json.RawMessage(`{"pass":true}`)
		r.GenChangedPaths = []string{nestedOutput}
		return ""
	})
	verify := append(verifyArgs(f, true), "-gate-patch", gateFile)
	setFlag(verify, "-task", ticketTask)
	runExpect(t, verify, 0, "")
	d := loadJSON[decision](t, f.decision)
	args := commitArgs(f, true)
	runExpect(t, args, 1, "requires a gate patch")
	args = append(args, "-gate-patch", gateFile)
	put(t, gateFile, gate+"\n")
	runExpect(t, args, 1, "decision gate patch hash mismatch")
	put(t, gateFile, gate)
	runExpect(t, args, 0, "")
	result := loadJSON[commitResult](t, f.result)
	if result.Tree != final || result.Parent != f.base || testGit(t, f.product, "rev-list", "--parents", "-1", "HEAD") != result.Commit+" "+f.base ||
		testGit(t, f.product, "rev-parse", "HEAD^{tree}") != final {
		t.Fatal("reflected commit did not contain the three patches in one commit")
	}
	raw, err := patchcheck.Git(f.product, nil, "cat-file", "commit", "HEAD")
	if err != nil {
		t.Fatal("cannot read reflected commit")
	}
	_, message, _ := strings.Cut(string(raw), "\n\n")
	want := fmt.Sprintf("factory(fixer): fixture-issue\n\n"+
		"Factory-Work-Id: %s\nFactory-Role: fixer\nFactory-Task: ticket:fixture-issue.md\n"+
		"Factory-Base-Commit: %s\nFactory-Patch-Sha256: %s\nFactory-Gen-Patch-Sha256: %s\n"+
		"Factory-Policy-Sha256: %s\nFactory-Commit: %s\nTicket-Key: widgets|GetWidget|OK->UNIMPLEMENTED|\nGate-Patch-Sha256: %s\n",
		testWorkID, f.base, digest([]byte(role)), digest([]byte(gen)), d.PolicySHA256, factoryID, gateHash)
	if message != want {
		t.Fatal("ticket commit message differs from expected bytes")
	}
}
