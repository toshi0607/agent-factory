package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
	"github.com/toshi0607/agent-factory/internal/claude"
	"github.com/toshi0607/agent-factory/internal/claudeauth"
	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/gcprest"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const stage = "reconcile"

type stateStore interface {
	ListAudits(context.Context, string) ([]factorystate.AuditObject, error)
	ReadAudit(context.Context, factorystate.AuditObject) ([]byte, error)
	Current(context.Context) (*factorystate.InProgress, int64, error)
	Stopped(context.Context) (*factorystate.StopFlag, error)
	Stop(context.Context, string, string, string) (alreadyStopped bool, err error)
	PutAudit(context.Context, string, []byte) (bool, error)
	ProbeAuditOverwrite(context.Context, string, []byte) (bool, error)
	PutReconcileHeartbeat(context.Context, time.Time, string, string) error
}

type sessionsAPI interface {
	ListSessions(context.Context, time.Time) ([]claude.ListedSession, error)
	GetEnvironment(context.Context, string) (claude.Environment, error)
}

type command struct {
	getenv    func(string) string
	now       func() time.Time
	openStore func() (stateStore, error)
	sessions  sessionsAPI
	monitor   func(context.Context, string, string, time.Time) error
}

type options struct {
	policy, product, ref, runs, runsFrom, branch, factory, sessions, project, out string
	runsTotal                                                                     int
	listedFrom                                                                    time.Time
}

type finding struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type report struct {
	Status                    string            `json:"status"`
	Complete                  bool              `json:"complete"`
	Checks                    map[string]string `json:"checks"`
	Counts                    map[string]int    `json:"counts"`
	Findings                  []finding         `json:"findings"`
	Deferred                  []finding         `json:"deferred"`
	StopPresent               bool              `json:"stop_present"`
	StopSet                   bool              `json:"stop_set_by_this_run"`
	ImmutableCheck            string            `json:"immutable_check"`
	SessionDefinitionExcluded []string          `json:"session_definition_excluded"`
	SessionNotChecked         []string          `json:"session_not_checked,omitempty"`
	stopReason, stopSetBy     string
}

func newReport() report {
	return report{
		Status: "match", ImmutableCheck: "not_checked",
		Checks:   map[string]string{"commits": "not_checked", "sessions": "not_checked", "runs": "not_checked", "failures": "not_checked"},
		Counts:   map[string]int{"commits": 0, "sessions": 0, "runs": 0, "audit_objects": 0, "findings": 0, "deferred": 0},
		Findings: []finding{}, Deferred: []finding{},
		SessionDefinitionExcluded: []string{
			"original_factory_revision", "agent_and_environment_ids", "session_resources", "initial_user_message",
		},
	}
}

func (r *report) add(kind, id string) {
	r.Status = "mismatch"
	r.Counts["findings"]++
	if len(r.Findings) < 200 {
		r.Findings = append(r.Findings, finding{kind, id})
	}
}

// deferFinding records a disagreement that may still be settling. It does not
// change the status or set the stop flag.
func (r *report) deferFinding(kind, id string) {
	r.Counts["deferred"]++
	if len(r.Deferred) < 200 {
		r.Deferred = append(r.Deferred, finding{kind, id})
	}
}

var checkRank = map[string]int{"checked": 0, "partial": 1, "not_checked": 2}

// degrade lowers a check state and never raises it.
func (r *report) degrade(check, state string) {
	if checkRank[state] > checkRank[r.Checks[check]] {
		r.Checks[check] = state
	}
}

// complete reports whether every check finished and nothing was deferred.
func (r *report) complete() bool {
	if r.Counts["deferred"] > 0 {
		return false
	}
	for _, state := range r.Checks {
		if state != "checked" {
			return false
		}
	}
	return true
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	client := http.DefaultClient
	auth := claudeauth.NewFederation(claude.DefaultBaseURL, client, claudeauth.ConfigFromEnv())
	cmd := command{
		getenv: os.Getenv, now: time.Now,
		openStore: func() (stateStore, error) {
			store, err := factorystate.FromEnv(client)
			if store == nil {
				return nil, err
			}
			return store, err
		},
		sessions: claude.New(claude.DefaultBaseURL, client, auth),
		monitor: func(ctx context.Context, project, status string, now time.Time) error {
			tokens, err := factorystate.NewTokenSource(os.Getenv(factorystate.EnvProvider), os.Getenv(factorystate.EnvServiceAccount),
				factorystate.CloudPlatformScope, client, claudeauth.ConfigFromEnv())
			if err != nil {
				return errors.New("could not configure Cloud Monitoring credentials")
			}
			if err := gcprest.New(client, tokens).WriteReconcilePoint(ctx, project, status, now); err != nil {
				return errors.New("could not write Cloud Monitoring point")
			}
			return nil
		},
	}
	mismatch, err := cmd.run(ctx, os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "reconcile:", err)
		os.Exit(2)
	}
	if mismatch {
		os.Exit(1)
	}
}

func (c command) run(ctx context.Context, args []string) (mismatch bool, runErr error) {
	if len(args) == 0 || args[0] != "run" {
		return false, errors.New("expected reconcile run")
	}
	var opt options
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opt.policy, "policy", "", "policy file")
	flags.StringVar(&opt.product, "product", "", "product Git directory")
	flags.StringVar(&opt.ref, "ref", "refs/remotes/origin/main", "product ref")
	flags.StringVar(&opt.runs, "runs", "", "workflow runs JSON file")
	flags.StringVar(&opt.runsFrom, "runs-from", "", "RFC3339 start time of the workflow run listing")
	flags.IntVar(&opt.runsTotal, "runs-total", -1, "lower bound for the run count: total_count of GitHub's created-filtered listing")
	flags.StringVar(&opt.branch, "branch", "main", "product default branch name")
	flags.StringVar(&opt.factory, "factory", "", "factory checkout directory")
	flags.StringVar(&opt.sessions, "sessions", "check", "check or skip Claude sessions")
	flags.StringVar(&opt.project, "monitoring-project", "", "Cloud Monitoring project")
	flags.StringVar(&opt.out, "out", "", "output directory")
	err := flags.Parse(args[1:])
	result := newReport()
	if opt.out != "" {
		if err := os.MkdirAll(opt.out, 0o700); err != nil {
			return false, errors.New("could not create result directory")
		}
		defer func() {
			for _, secret := range []string{c.getenv(factorystate.EnvProvider), c.getenv(factorystate.EnvServiceAccount),
				c.getenv(factorystate.EnvBucket), opt.project, c.getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")} {
				if secret != "" {
					result.stopReason = strings.ReplaceAll(result.stopReason, secret, "")
					result.stopSetBy = strings.ReplaceAll(result.stopSetBy, secret, "")
				}
			}
			runErr = errors.Join(runErr, result.writeOutputs(c.getenv("GITHUB_OUTPUT")))
			if runErr != nil {
				result.Status = "error"
			}
			runErr = errors.Join(runErr, result.write(opt.out))
		}()
	}
	listedFrom, fromErr := time.Parse(time.RFC3339, opt.runsFrom)
	if err != nil || fromErr != nil || opt.runsTotal < 0 || flags.NArg() != 0 || opt.policy == "" || opt.product == "" || opt.runs == "" || opt.out == "" ||
		opt.factory == "" || opt.branch == "" || !strings.HasPrefix(opt.ref, "refs/") || (opt.sessions != "check" && opt.sessions != "skip") {
		return false, errors.New("invalid reconcile run arguments")
	}
	opt.listedFrom = listedFrom

	cfg, err := policy.Load(opt.policy)
	if err != nil {
		return false, errors.New("could not load reconciliation policy")
	}
	if cfg.Reconcile == nil {
		return false, errors.New("policy requires a reconcile block")
	}
	if cfg.Reconcile.AnchorCommit == strings.Repeat("0", 40) {
		return false, errors.New("reconcile.anchor_commit is the zero placeholder; set it to the product main baseline")
	}

	store, err := c.openStore()
	if err != nil {
		return false, errors.New("could not configure factory state")
	}
	if store == nil {
		return false, errors.New("factory state is required")
	}
	now := c.now().UTC()
	runID, attempt := c.getenv("GITHUB_RUN_ID"), c.getenv("GITHUB_RUN_ATTEMPT")
	name, err := auditlog.ObjectName(now.Format(monthLayout), runID, attempt, stage)
	if err != nil {
		return false, err
	}
	result.readStop(ctx, store, &runErr)
	checkErr := c.compare(ctx, store, cfg, opt, runID, now, &result)
	result.Complete = result.complete()
	if result.Status == "mismatch" {
		runErr = errors.Join(runErr, result.setStop(ctx, store, "reconcile: "+result.Findings[0].Kind))
	}
	auditErr := result.publishAudit(ctx, store, name, runID, attempt, now)
	if result.ImmutableCheck == "allowed" {
		runErr = errors.Join(runErr, result.setStop(ctx, store, "reconcile: audit objects replaceable"))
	}
	runErr = errors.Join(runErr, checkErr, auditErr)
	if runErr == nil {
		status := result.Status
		if status == "match" && !result.Complete {
			status = "partial"
		}
		finished := c.now().UTC()
		if err := store.PutReconcileHeartbeat(ctx, finished, status, runID); err != nil {
			runErr = errors.New("could not write reconciliation heartbeat")
		}
		if opt.project != "" {
			runErr = errors.Join(runErr, c.monitor(ctx, opt.project, status, finished))
		}
	}
	return result.Status == "mismatch", runErr
}

func (r *report) readStop(ctx context.Context, store stateStore, runErr *error) {
	stop, err := store.Stopped(ctx)
	if err != nil {
		*runErr = errors.Join(*runErr, errors.New("could not read the stop flag"))
	}
	if stop != nil {
		r.StopPresent, r.stopReason, r.stopSetBy = true, stop.Reason, stop.SetBy
	}
}

func (r *report) setStop(ctx context.Context, store stateStore, reason string) error {
	if r.StopPresent {
		return nil
	}
	alreadyStopped, err := store.Stop(ctx, reason, stage, "")
	if err != nil {
		return errors.New("could not set the stop flag")
	}
	r.StopPresent, r.StopSet, r.stopReason, r.stopSetBy = true, !alreadyStopped, reason, stage
	if alreadyStopped {
		r.readStop(ctx, store, &err)
	}
	return err
}

func (r *report) publishAudit(ctx context.Context, store stateStore, name, runID, attempt string, now time.Time) error {
	log, err := auditlog.New(stage, runID, attempt, "", now)
	if err != nil {
		return err
	}
	if err := log.Append("job", map[string]any{"workflow_stage": stage}); err != nil {
		return err
	}
	findings := r.Findings[:min(len(r.Findings), 50)]
	// Malformed object names can expand when JSON-escaped.
	for {
		err = log.Append("reconciled", map[string]any{
			"status": r.Status, "checks": r.Checks, "counts": r.Counts, "findings": findings,
			"session_not_checked": r.SessionNotChecked,
		})
		if err == nil {
			break
		}
		if len(findings) == 0 {
			return err
		}
		findings = findings[:len(findings)-1]
	}
	data, err := log.Bytes()
	if err != nil {
		return err
	}
	created, err := store.PutAudit(ctx, name, data)
	if err != nil {
		return errors.New("could not publish reconciliation audit")
	}
	if !created {
		return errors.New("audit object already exists for this run attempt")
	}
	denied, err := store.ProbeAuditOverwrite(ctx, name, data)
	if err != nil {
		return errors.New("could not check audit immutability")
	}
	if denied {
		r.ImmutableCheck = "denied"
		return nil
	}
	r.ImmutableCheck = "allowed"
	return errors.New("audit objects are replaceable by this stage")
}

func (r report) write(out string) error {
	if err := delivery.WriteAtomic(filepath.Join(out, "result.json"), func(w io.Writer) error {
		return json.NewEncoder(w).Encode(r)
	}); err != nil {
		return errors.New("could not write result.json")
	}
	return nil
}

func (r report) writeOutputs(path string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("could not open GitHub outputs")
	}
	setBy := stage
	if !r.StopSet && auditlog.SafeOutput(r.stopSetBy) != "" {
		setBy = auditlog.SafeOutput(r.stopSetBy)
	}
	_, err = fmt.Fprintf(f, "stop_set=%t\nstop_present=%t\nstop_set_by=%s\nstop_reason=%s\n",
		r.StopSet, r.StopPresent, setBy, auditlog.SafeOutput(r.stopReason))
	if errors.Join(err, f.Close()) != nil {
		return errors.New("could not write GitHub outputs")
	}
	return nil
}
