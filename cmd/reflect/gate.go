package main

import (
	"bytes"
	"encoding/json"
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
	if problem := checkGateChanges(dir, d.TreeSHA, ticket, changes); problem != nil {
		return problem
	}
	if problem := checkGateMetrics(dir, changes, *d, key); problem != nil {
		return problem
	}
	d.TreeSHA, d.TicketKey = tree, key
	return nil
}

// checkGateChanges accepts open ticket rewrites and additions, and moves of
// open tickets to closed. A move may add a closed copy, replace an earlier
// closure, or rely on an identical closed copy already in the base tree.
func checkGateChanges(dir, base, ticket string, changes []treeChange) *failure {
	byPath := make(map[string]treeChange, len(changes))
	for _, change := range changes {
		byPath[change.path] = change
	}
	for _, change := range changes {
		switch {
		case policy.MatchPath(openTickets+"*.md", change.path):
			if change.newMode != absentMode {
				continue
			}
			closedPath := closedTickets + path.Base(change.path)
			if closed, ok := byPath[closedPath]; ok {
				if closed.newMode == absentMode || closed.newBlob != change.oldBlob {
					return rejectPath("open ticket deletion requires an identical closed copy", change.path)
				}
				continue
			}
			blob, problem := regularBlob(dir, base, closedPath)
			if problem != nil {
				return problem
			}
			if blob != change.oldBlob {
				return rejectPath("open ticket deletion requires an identical closed copy", change.path)
			}
		case policy.MatchPath(closedTickets+"*.md", change.path):
			if change.newMode == absentMode {
				return rejectPath("closed ticket cannot be deleted", change.path)
			}
			open := byPath[openTickets+path.Base(change.path)]
			if open.path == "" || open.newMode != absentMode || open.oldBlob != change.newBlob {
				return rejectPath("closed ticket change requires an identical open deletion", change.path)
			}
		case change.path == gateMetrics:
		default:
			return rejectPath("unsupported gate output", change.path)
		}
	}
	if moved := byPath[openTickets+ticket]; moved.path == "" || moved.newMode != absentMode {
		return reject("gate patch must close the task's ticket")
	}
	return nil
}

// regularBlob returns the blob of a regular file in tree, or "" if absent.
func regularBlob(dir, tree, name string) (string, *failure) {
	entry, err := patchcheck.Git(dir, nil, "ls-tree", "-z", tree, "--", name)
	if err != nil {
		return "", failed("cannot read closed ticket")
	}
	if len(entry) == 0 {
		return "", nil
	}
	fields := strings.Fields(strings.SplitN(string(entry), "\t", 2)[0])
	if len(fields) != 3 || !regularOrAbsent(fields[0]) || fields[1] != "blob" {
		return "", rejectPath("closed ticket is not a regular file", name)
	}
	return fields[2], nil
}

// checkGateMetrics requires one appended line that names this work.
func checkGateMetrics(dir string, changes []treeChange, d decision, key string) *failure {
	var change treeChange
	for _, c := range changes {
		if c.path == gateMetrics {
			change = c
		}
	}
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
	var line struct {
		WorkID     string `json:"work_id"`
		BaseCommit string `json:"base_commit"`
		TicketKey  string `json:"ticket_key"`
	}
	if json.Unmarshal(appended, &line) != nil || line.WorkID != d.WorkID ||
		line.BaseCommit != d.BaseCommit || line.TicketKey != key {
		return reject("gate metrics line does not match the work")
	}
	return nil
}
