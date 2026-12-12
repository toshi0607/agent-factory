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
	valid       map[string]bool
	attempts    map[string][]int
	budgetSkips map[string]bool
	corrupt     []string
	wrong       []string
	unlisted    []string
	reflected   []reflection
	sessions    map[string]bool
}

// auditSource reads audit objects and decides which logs may be used.
type auditSource struct {
	store  stateStore
	owners map[string]string
	// checkListed is true when the run listing is readable and complete, so an
	// absent run ID is known to be absent.
	checkListed bool
	listedFrom  time.Time
	currentRun  string
}

func newAuditIndex() auditIndex {
	return auditIndex{
		valid: make(map[string]bool), attempts: make(map[string][]int),
		budgetSkips: make(map[string]bool), sessions: make(map[string]bool),
	}
}

type reflection struct {
	Commit          string `json:"commit"`
	Pushed          bool   `json:"pushed"`
	TargetRef       string `json:"target_ref"`
	Parent          string `json:"parent"`
	PatchSHA256     string `json:"patch_sha256"`
	GatePatchSHA256 string `json:"gate_patch_sha256"`
	object          string
	at              time.Time
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// owns reports whether a workflow mapped to workflowStage may write logs of logStage.
func owns(workflowStage, logStage string) bool {
	return workflowStage == logStage || workflowStage == "work" && logStage == "reflect"
}

// loadAudits indexes verified logs of the previous and current months.
// src.owners maps every listed run ID to the stage of its workflow ("" when
// the workflow is not configured).
func loadAudits(ctx context.Context, src auditSource, now time.Time) (auditIndex, int, error) {
	index := newAuditIndex()
	var objects []factorystate.AuditObject
	for _, offset := range []int{-1, 0} {
		month := monthStart(now).AddDate(0, offset, 0).Format(monthLayout)
		listed, err := src.store.ListAudits(ctx, month)
		if err != nil {
			return index, len(objects), errors.New("could not list audit objects")
		}
		objects = append(objects, listed...)
	}
	if len(objects) > factorystate.MaxAuditObjects {
		return index, len(objects), errors.New("audit listing exceeds 5000 objects across both months")
	}
	err := index.add(ctx, src, objects)
	return index, len(objects), err
}

func (index *auditIndex) add(ctx context.Context, src auditSource, objects []factorystate.AuditObject) error {
	slices.SortFunc(objects, func(a, b factorystate.AuditObject) int { return cmp.Compare(a.Name, b.Name) })
	for _, object := range objects {
		if !auditlog.ValidObjectName(object.Name) {
			index.corrupt = append(index.corrupt, object.Name)
			continue
		}
		data, err := src.store.ReadAudit(ctx, object)
		if err != nil {
			return errors.New("could not read an audit object")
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
		owner, listed := src.owners[first.RunID]
		if listed && !owns(owner, first.Stage) {
			index.wrong = append(index.wrong, object.Name)
			continue
		}
		// A run created just before the listing starts can upload its log just
		// after it, so the first day of the window is not judged. An object from
		// an unlisted run was already inside the judged part of every earlier
		// window since it was created.
		if !listed && src.checkListed && first.RunID != src.currentRun && !object.Created.Before(src.listedFrom.Add(unlistedMargin)) {
			index.unlisted = append(index.unlisted, object.Name)
			continue
		}
		if first.Stage == "external" && isBudgetSkip(lines) {
			index.budgetSkips[object.Name] = true
		}
		for _, line := range lines {
			index.addEvent(object.Name, line)
		}
	}
	return nil
}

// unlistedMargin is longer than any run of the factory lasts.
const unlistedMargin = 24 * time.Hour

func objectMatchesLog(name string, line auditlog.Line) bool {
	month := strings.SplitN(name, "/", 3)[1]
	want, err := auditlog.ObjectName(month, line.RunID, line.RunAttempt, line.Stage)
	return err == nil && want == name
}

// A budget skip leaves a successful external job and no external artifact.
func isBudgetSkip(lines []auditlog.Line) bool {
	var job struct {
		Results map[string]string `json:"results"`
	}
	if lines[0].Event != "job" || json.Unmarshal(lines[0].Data, &job) != nil || job.Results["external"] != "success" {
		return false
	}
	missingReservation := false
	for _, line := range lines[1 : len(lines)-1] {
		var artifact struct {
			File string `json:"file"`
		}
		if line.Event != "missing" || json.Unmarshal(line.Data, &artifact) != nil {
			return false
		}
		missingReservation = missingReservation || artifact.File == "reservation"
	}
	return missingReservation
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

type runListing struct {
	// compared holds the completed factory runs to compare.
	compared []workflowRun
	// owners maps every listed run ID to the stage of its workflow.
	owners map[string]string
	listed int
	// workActive is true when a run of a workflow mapped to work, which
	// owns the reflect stage, has not completed.
	workActive bool
}

// readRuns reads the workflow run listing.
func readRuns(filename string, cfg policy.Reconcile, currentRun, branch string) (runListing, error) {
	var listing runListing
	f, err := os.Open(filename)
	if err != nil {
		return listing, errors.New("could not open workflow runs JSON")
	}
	defer f.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return listing, errors.New("could not read workflow runs JSON within the 4 MiB limit")
	}
	var runs []workflowRun
	if json.Unmarshal(data, &runs) != nil || runs == nil {
		return listing, errors.New("workflow runs input must be a JSON array")
	}
	since, _ := time.Parse(time.RFC3339, cfg.RunsSince) // validated by policy.Load
	for _, run := range runs {
		var conclusion *string
		if run.ID <= 0 || run.Attempt <= 0 || run.Path == "" || run.Status == "" || run.Event == "" ||
			run.CreatedAt.IsZero() || json.Unmarshal(run.Conclusion, &conclusion) != nil {
			return listing, errors.New("workflow runs input contains an invalid run")
		}
	}
	listing.listed = len(runs)
	listing.owners = make(map[string]string)
	for _, run := range runs {
		workflowStage := cfg.Workflows[path.Base(run.Path)]
		listing.owners[strconv.FormatInt(run.ID, 10)] = workflowStage
		listing.workActive = listing.workActive || workflowStage == "work" && run.Status != "completed"
	}
	runs = slices.DeleteFunc(runs, func(run workflowRun) bool {
		return run.Status != "completed" || run.CreatedAt.Before(since) || strconv.FormatInt(run.ID, 10) == currentRun ||
			cfg.Workflows[path.Base(run.Path)] == "" || run.Event != "workflow_dispatch" && run.Event != "schedule" ||
			run.HeadBranch != branch
	})
	slices.SortFunc(runs, func(a, b workflowRun) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID), cmp.Compare(b.Attempt, a.Attempt))
	})
	listing.compared = runs
	return listing, nil
}

func (r *report) addAuditFindings(index auditIndex) {
	for _, object := range index.corrupt {
		r.add("audit-corrupt", object)
	}
	for _, object := range index.wrong {
		r.add("audit-from-wrong-workflow", object)
	}
	for _, object := range index.unlisted {
		r.add("audit-from-unlisted-run", object)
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
			// A run cancelled after it started may have done work without
			// publishing its audit.
			if conclusion == "cancelled" {
				r.degrade("runs", "partial")
			}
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

func (i auditIndex) skippedExternalBudget(run workflowRun) bool {
	created := monthStart(run.CreatedAt)
	id, attempt := strconv.FormatInt(run.ID, 10), strconv.Itoa(run.Attempt)
	for _, offset := range []int{0, 1} {
		name, err := auditlog.ObjectName(created.AddDate(0, offset, 0).Format(monthLayout), id, attempt, "external")
		if err == nil && i.budgetSkips[name] {
			return true
		}
	}
	return false
}

func (r *report) checkFailures(runs []workflowRun, index auditIndex, cfg policy.Reconcile) {
	r.Checks["failures"] = "checked"
	threshold := int(cfg.ConsecutiveFailures)
	var latest int64
	failures := 0
	for _, run := range runs {
		runStage := cfg.Workflows[path.Base(run.Path)]
		if runStage == "reconcile" {
			continue
		}
		var conclusion string
		_ = json.Unmarshal(run.Conclusion, &conclusion)
		if conclusion != "failure" {
			return
		}
		if runStage == "external" && index.skippedExternalBudget(run) {
			continue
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
	listing, runsErr := readRuns(opt.runs, *p.Reconcile, runID, opt.branch)
	r.Counts["runs"] = len(listing.compared)
	truncated := runsErr == nil && listing.listed < opt.runsTotal
	src := auditSource{store: store, owners: listing.owners, checkListed: runsErr == nil && !truncated,
		listedFrom: opt.listedFrom, currentRun: runID}
	index, objectCount, auditErr := loadAudits(ctx, src, now)
	r.Counts["audit_objects"] = objectCount
	var commitsErr, sessionsErr error
	if auditErr == nil {
		scan := commitScan{now: now, records: index.reflected, src: src,
			// Without a complete listing, a reflect run may still be in flight.
			reflectActive: runsErr != nil || truncated || listing.workActive,
			loaded:        map[string]bool{monthStart(now).AddDate(0, -1, 0).Format(monthLayout): true, monthStart(now).Format(monthLayout): true}}
		commitsErr = r.checkCommits(ctx, opt, *p.Reconcile, &scan)
		if opt.sessions == "check" {
			sessionsErr = r.checkSessions(ctx, store, c.sessions, p, opt.factory, index.sessions, c.now)
		}
	}
	if runsErr == nil && auditErr == nil {
		r.checkRuns(listing.compared, index, *p.Reconcile, now)
		if since, _ := time.Parse(time.RFC3339, p.Reconcile.RunsSince); since.Before(opt.listedFrom) || truncated {
			r.degrade("runs", "partial")
		}
		if truncated {
			// Records from unlisted runs were accepted without the owner check.
			r.degrade("commits", "partial")
		}
	} else {
		r.addAuditFindings(index)
	}
	if runsErr == nil {
		r.checkFailures(listing.compared, index, *p.Reconcile)
	}
	return errors.Join(runsErr, auditErr, commitsErr, sessionsErr)
}
