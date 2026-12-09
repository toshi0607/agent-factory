package main

import (
	"bytes"
	"path"
	"strings"
	"unicode"

	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/work"
)

const (
	openTickets   = "issues/open/"
	closedTickets = "issues/closed/"
	gateMetrics   = "metrics/loop.jsonl"
)

func inspectGate(dir string, p policy.Policy, ticket string, patch []byte, d *decision) *failure {
	_, key, err := work.ReadTicket(dir, d.BaseCommit, ticket)
	if err != nil {
		return reject(err.Error())
	}
	if strings.TrimSpace(key) != key || strings.ContainsFunc(key, func(r rune) bool {
		return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
	}) {
		return reject("ticket key must be a single trailer value")
	}
	paths, problem := inspectPatch(dir, d.TreeSHA, patch, func(name string) string {
		if !p.GateOutput(name) {
			return "path outside gate outputs"
		}
		return ""
	})
	if problem != nil {
		return problem
	}
	tree, changes, problem := applyPatch(dir, d.TreeSHA, "gate", patch, paths)
	if problem != nil {
		return problem
	}
	if problem := checkGateChanges(dir, changes); problem != nil {
		return problem
	}
	d.TreeSHA, d.TicketKey = tree, key
	return nil
}

func checkGateChanges(dir string, changes []treeChange) *failure {
	byPath := make(map[string]treeChange, len(changes))
	for _, change := range changes {
		byPath[change.path] = change
	}
	for _, change := range changes {
		switch {
		case policy.MatchPath(openTickets+"*.md", change.path):
			if change.newMode == absentMode {
				closed := byPath[closedTickets+path.Base(change.path)]
				if closed.oldMode != absentMode || closed.newBlob != change.oldBlob {
					return rejectPath("open ticket deletion requires an identical closed addition", change.path)
				}
			}
		case policy.MatchPath(closedTickets+"*.md", change.path):
			if change.oldMode != absentMode {
				return rejectPath("closed ticket cannot be modified or deleted", change.path)
			}
			open := byPath[openTickets+path.Base(change.path)]
			if open.newMode != absentMode || open.oldBlob != change.newBlob {
				return rejectPath("closed ticket addition requires an identical open deletion", change.path)
			}
		case change.path == gateMetrics:
		default:
			return rejectPath("unsupported gate output", change.path)
		}
	}
	return checkGateMetrics(dir, byPath[gateMetrics])
}

func checkGateMetrics(dir string, change treeChange) *failure {
	if change.path == "" || change.newMode == absentMode {
		return reject("gate patch must append one line to " + gateMetrics)
	}
	var before []byte
	if change.oldMode != absentMode {
		var err error
		before, err = patchcheck.Git(dir, nil, "cat-file", "blob", change.oldBlob)
		if err != nil {
			return failed("cannot read previous gate metrics")
		}
	}
	after, err := patchcheck.Git(dir, nil, "cat-file", "blob", change.newBlob)
	if err != nil {
		return failed("cannot read updated gate metrics")
	}
	appended, ok := bytes.CutPrefix(after, before)
	if len(before) != 0 && before[len(before)-1] != '\n' {
		// Gate terminates the previous line before appending a new record.
		appended, ok = bytes.CutPrefix(appended, []byte{'\n'})
	}
	if !ok || len(appended) < 2 || bytes.IndexByte(appended, '\n') != len(appended)-1 {
		return reject("gate patch must append one line to " + gateMetrics)
	}
	return nil
}
