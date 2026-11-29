package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const monthLayout = "2006-01"

type auditIndex struct {
	valid     map[string]bool
	attempts  map[string][]int
	corrupt   []string
	wrong     []string
	reflected []reflection
	sessions  map[string]bool
}

type reflection struct {
	Commit      string `json:"commit"`
	Pushed      bool   `json:"pushed"`
	TargetRef   string `json:"target_ref"`
	Parent      string `json:"parent"`
	PatchSHA256 string `json:"patch_sha256"`
	object      string
	at          time.Time
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// owns reports whether a workflow mapped to workflowStage may write logs of logStage.
func owns(workflowStage, logStage string) bool {
	return workflowStage == logStage || workflowStage == "work" && logStage == "reflect"
}

// loadAudits indexes verified logs. owners maps every listed run ID to the
// stage of its workflow ("" when the workflow is not configured).
func loadAudits(ctx context.Context, store stateStore, now time.Time, owners map[string]string) (auditIndex, int, error) {
	index := auditIndex{valid: make(map[string]bool), attempts: make(map[string][]int), sessions: make(map[string]bool)}
	var objects []factorystate.AuditObject
	for _, offset := range []int{-1, 0} {
		month := monthStart(now).AddDate(0, offset, 0).Format(monthLayout)
		listed, err := store.ListAudits(ctx, month)
		if err != nil {
			return index, len(objects), errors.New("could not list audit objects")
		}
		objects = append(objects, listed...)
	}
	if len(objects) > factorystate.MaxAuditObjects {
		return index, len(objects), errors.New("audit listing exceeds 5000 objects across both months")
	}
	slices.SortFunc(objects, func(a, b factorystate.AuditObject) int { return cmp.Compare(a.Name, b.Name) })
	for _, object := range objects {
		if !auditlog.ValidObjectName(object.Name) {
			index.corrupt = append(index.corrupt, object.Name)
			continue
		}
		data, err := store.ReadAudit(ctx, object)
		if err != nil {
			return index, len(objects), errors.New("could not read an audit object")
		}
		lines, err := auditlog.Verify(data)
		if err != nil || !objectMatchesLog(object.Name, lines[0]) {
			index.corrupt = append(index.corrupt, object.Name)
			continue
		}
		index.valid[object.Name] = true
		first := lines[0]
		if attempt, err := strconv.Atoi(first.RunAttempt); err == nil {
			key := strings.SplitN(object.Name, "/", 3)[1] + "/" + first.RunID + "/" + first.Stage
			index.attempts[key] = append(index.attempts[key], attempt)
		}
		if owner, listed := owners[first.RunID]; listed && !owns(owner, first.Stage) {
			index.wrong = append(index.wrong, object.Name)
			continue
		}
		for _, line := range lines {
			index.addEvent(object.Name, line)
		}
	}
	return index, len(objects), nil
}

func objectMatchesLog(name string, line auditlog.Line) bool {
	month := strings.SplitN(name, "/", 3)[1]
	want, err := auditlog.ObjectName(month, line.RunID, line.RunAttempt, line.Stage)
	return err == nil && want == name
}

func (i *auditIndex) addEvent(object string, line auditlog.Line) {
	switch {
	case line.Event == "reflected" && line.Stage == "reflect":
		rec := reflection{object: object}
		rec.at, _ = time.Parse(time.RFC3339, line.Time) // validated by auditlog.Verify
		// Decode other fields even if an individual field has an invalid type.
		// In particular, a pushed record with an invalid commit still needs
		// the reverse check.
		_ = json.Unmarshal(line.Data, &rec)
		if rec.Pushed && rec.TargetRef == mainTarget {
			i.reflected = append(i.reflected, rec)
		}
	case line.Event == "session_started" && line.Stage == "work":
		var rec struct {
			ID string `json:"session_id"`
		}
		if json.Unmarshal(line.Data, &rec) == nil && sessionID.MatchString(rec.ID) {
			i.sessions[rec.ID] = true
		}
	}
}

type workflowRun struct {
	ID         int64           `json:"id"`
	Attempt    int             `json:"run_attempt"`
	Path       string          `json:"path"`
	Event      string          `json:"event"`
	HeadBranch string          `json:"head_branch"`
	Status     string          `json:"status"`
	Conclusion json.RawMessage `json:"conclusion"`
	CreatedAt  time.Time       `json:"created_at"`
}

// readRuns returns the completed factory runs to compare and the stage of the
// workflow for every listed run ID.
func readRuns(filename string, cfg policy.Reconcile, currentRun, branch string) ([]workflowRun, map[string]string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, nil, errors.New("could not open workflow runs JSON")
	}
	defer f.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, nil, errors.New("could not read workflow runs JSON within the 4 MiB limit")
	}
	var runs []workflowRun
	if json.Unmarshal(data, &runs) != nil || runs == nil {
		return nil, nil, errors.New("workflow runs input must be a JSON array")
	}
	since, _ := time.Parse(time.RFC3339, cfg.RunsSince) // validated by policy.Load
	for _, run := range runs {
		var conclusion *string
		if run.ID <= 0 || run.Attempt <= 0 || run.Path == "" || run.Status == "" || run.Event == "" ||
			run.CreatedAt.IsZero() || json.Unmarshal(run.Conclusion, &conclusion) != nil {
			return nil, nil, errors.New("workflow runs input contains an invalid run")
		}
	}
	owners := make(map[string]string)
	for _, run := range runs {
		owners[strconv.FormatInt(run.ID, 10)] = cfg.Workflows[path.Base(run.Path)]
	}
	runs = slices.DeleteFunc(runs, func(run workflowRun) bool {
		return run.Status != "completed" || run.CreatedAt.Before(since) || strconv.FormatInt(run.ID, 10) == currentRun ||
			cfg.Workflows[path.Base(run.Path)] == "" || run.Event != "workflow_dispatch" && run.Event != "schedule" ||
			run.HeadBranch != branch
	})
	slices.SortFunc(runs, func(a, b workflowRun) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID), cmp.Compare(b.Attempt, a.Attempt))
	})
	return runs, owners, nil
}

func (r *report) addAuditFindings(index auditIndex) {
	for _, object := range index.corrupt {
		r.add("audit-corrupt", object)
	}
	for _, object := range index.wrong {
		r.add("audit-from-wrong-workflow", object)
	}
}

func (r *report) checkRuns(runs []workflowRun, index auditIndex, cfg policy.Reconcile, now time.Time) {
	r.addAuditFindings(index)
	r.Checks["runs"] = "checked"
	for _, run := range runs {
		id := strconv.FormatInt(run.ID, 10)
		runStage := cfg.Workflows[path.Base(run.Path)]
		created := monthStart(run.CreatedAt)
		found := false
		for _, offset := range []int{0, 1} {
			month := created.AddDate(0, offset, 0).Format(monthLayout)
			for _, attempt := range index.attempts[month+"/"+id+"/"+runStage] {
				found = found || attempt >= 1 && attempt <= run.Attempt
			}
		}
		if found {
			continue
		}
		var conclusion string
		_ = json.Unmarshal(run.Conclusion, &conclusion)
		if runStage == "reconcile" {
			r.Counts["reconcile_runs_without_audit"]++
			continue
		}
		if conclusion == "cancelled" || conclusion == "skipped" || conclusion == "startup_failure" {
			r.Counts["runs_unrecorded_not_run"]++
			continue
		}
		if created.Before(monthStart(now).AddDate(0, -1, 0)) || created.After(monthStart(now)) {
			r.Checks["runs"] = "not_checked"
			r.Counts["runs_outside_audit_window"]++
			continue
		}
		r.add("run-without-audit", id)
	}
}

func (r *report) checkFailures(runs []workflowRun, threshold int) {
	r.Checks["failures"] = "checked"
	var latest int64
	failures := 0
	for _, run := range runs {
		if path.Base(run.Path) == "factory-reconcile.yml" {
			continue
		}
		var conclusion string
		_ = json.Unmarshal(run.Conclusion, &conclusion)
		if conclusion != "failure" {
			return
		}
		if failures == 0 {
			latest = run.ID
		}
		failures++
		if failures == threshold {
			r.add("failures-in-a-row", strconv.FormatInt(latest, 10))
			return
		}
	}
}

func (c command) compare(ctx context.Context, store stateStore, p policy.Policy, opt options, runID string, now time.Time, r *report) error {
	runs, owners, runsErr := readRuns(opt.runs, *p.Reconcile, runID, opt.branch)
	r.Counts["runs"] = len(runs)
	index, objectCount, auditErr := loadAudits(ctx, store, now, owners)
	r.Counts["audit_objects"] = objectCount
	var commitsErr, sessionsErr error
	if auditErr == nil {
		commitsErr = r.checkCommits(ctx, opt, *p.Reconcile, index.reflected, now)
		if opt.sessions == "check" {
			sessionsErr = r.checkSessions(ctx, store, c.sessions, p, opt.factory, index.sessions, c.now)
		}
	}
	if runsErr == nil && auditErr == nil {
		r.checkRuns(runs, index, *p.Reconcile, now)
		if since, _ := time.Parse(time.RFC3339, p.Reconcile.RunsSince); since.Before(opt.listedFrom) {
			r.degrade("runs", "partial")
		}
	} else {
		r.addAuditFindings(index)
	}
	if runsErr == nil {
		r.checkFailures(runs, int(p.Reconcile.ConsecutiveFailures))
	}
	return errors.Join(runsErr, auditErr, commitsErr, sessionsErr)
}
