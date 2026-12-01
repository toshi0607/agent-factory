package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/factorystate"
)

var (
	auditString = regexp.MustCompile(`^[A-Za-z0-9._:/@+=-]{0,200}$`)
)

type auditStore interface {
	Stopped(context.Context) (*factorystate.StopFlag, error)
	PutAudit(context.Context, string, []byte) (bool, error)
	ProbeAuditOverwrite(context.Context, string, []byte) (bool, error)
}

type command struct {
	getenv    func(string) string
	now       func() time.Time
	openStore func() (auditStore, error)
	stderr    io.Writer
}

type receipt struct {
	ImmutableCheck string `json:"immutable_check"`
	Object         string `json:"object"`
	SHA256         string `json:"sha256"`
	Uploaded       bool   `json:"uploaded"`
	StopSet        bool   `json:"stop_set_by_this_run"`
	StopPresent    bool   `json:"stop_present"`
	StopSetBy      string `json:"stop_set_by"`
	StopReason     string `json:"stop_reason"`
}

func main() {
	cmd := command{getenv: os.Getenv, now: time.Now, stderr: os.Stderr, openStore: func() (auditStore, error) {
		store, err := factorystate.FromEnv(http.DefaultClient)
		if store == nil {
			return nil, err
		}
		return store, err
	}}
	if err := cmd.run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "audit:", err)
		os.Exit(2)
	}
}

func (c command) run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "record" {
		return errors.New("expected audit record")
	}
	flags := flag.NewFlagSet("record", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stage := flags.String("stage", "", "workflow stage")
	in := flags.String("in", "", "artifact directory")
	out := flags.String("out", "", "output directory")
	mode := flags.String("mode", "", "external stage mode")
	scenarioSet := flags.String("scenario-set", "", "external recording scenario set")
	pass := flags.String("pass", "", "external recording pass")
	results := make(map[string]string)
	flags.Func("result", "job name and result", func(arg string) error {
		name, value, ok := strings.Cut(arg, "=")
		if !ok || name == "" || !auditString.MatchString(name) {
			return errors.New("invalid job name")
		}
		switch value {
		case "success", "failure", "cancelled", "skipped":
			results[name] = value
			return nil
		default:
			return errors.New("invalid job result")
		}
	})
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *in == "" || *out == "" {
		return errors.New("invalid record arguments")
	}

	now := c.now().UTC()
	runID, attempt := c.getenv("GITHUB_RUN_ID"), c.getenv("GITHUB_RUN_ATTEMPT")
	name, err := auditlog.ObjectName(now.Format("2006-01"), runID, attempt, *stage)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(*in)
	if err != nil {
		return errors.New("could not open artifact directory")
	}
	defer root.Close()
	files := inputs{root: root, externalRun: externalRun{mode: *mode, scenarioSet: *scenarioSet, pass: *pass}}
	workID, events := files.stageEvents(*stage)
	log, err := auditlog.New(*stage, runID, attempt, workID, now)
	if err != nil {
		return err
	}
	job := map[string]any{
		"workflow_stage": *stage, "event_name": safeString(c.getenv("GITHUB_EVENT_NAME")),
		"repository_id": safeString(c.getenv("GITHUB_REPOSITORY_ID")), "sha": safeString(c.getenv("GITHUB_SHA")),
		"results": results,
	}
	if commit := c.getenv("FACTORY_COMMIT"); commit != "" {
		job["factory_commit"] = safeString(commit)
	}
	if err := log.Append("job", job); err != nil {
		return err
	}
	for _, event := range events {
		if err := log.Append(event.name, event.data); err != nil {
			return err
		}
	}
	rec := receipt{ImmutableCheck: "not_checked", Object: name}
	store, storeErr := c.openStore()
	var stopErr error
	if storeErr == nil {
		if store == nil {
			fmt.Fprintln(c.stderr, "::notice::Factory state is not configured; audit upload and stop notification were skipped.")
		} else {
			stopErr = recordStop(ctx, store, &rec, log, runID, attempt)
		}
	}
	data, err := log.Bytes()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return errors.New("could not create audit output directory")
	}
	if err := delivery.WriteAtomic(filepath.Join(*out, "audit.jsonl"), func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}); err != nil {
		return errors.New("could not write audit.jsonl")
	}

	rec.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	if storeErr == nil && store != nil {
		storeErr = publish(ctx, store, &rec, data)
	}
	recordErr := delivery.WriteAtomic(filepath.Join(*out, "record.json"), func(w io.Writer) error {
		return json.NewEncoder(w).Encode(rec)
	})
	if recordErr != nil {
		recordErr = errors.New("could not write record.json")
	}
	return errors.Join(files.err, stopErr, storeErr, recordErr, writeOutputs(c.getenv("GITHUB_OUTPUT"), rec))
}

func recordStop(ctx context.Context, store auditStore, rec *receipt, log *auditlog.Builder, runID, attempt string) error {
	stop, err := store.Stopped(ctx)
	if stop == nil {
		return err
	}
	rec.StopPresent = true
	rec.StopSet = stop.RunID == runID && (stop.RunAttempt == "" || stop.RunAttempt == attempt)
	rec.StopSetBy, rec.StopReason = auditlog.SafeOutput(stop.SetBy), auditlog.SafeOutput(stop.Reason)
	if rec.StopSetBy == "" {
		rec.StopSetBy = "unknown"
	}
	if rec.StopSet {
		err = errors.Join(err, log.Append("stopped", map[string]any{"set_by": rec.StopSetBy, "reason": rec.StopReason}))
	}
	return err
}

func publish(ctx context.Context, store auditStore, rec *receipt, data []byte) error {
	uploaded, err := store.PutAudit(ctx, rec.Object, data)
	rec.Uploaded = uploaded
	if err == nil && !rec.Uploaded {
		err = errors.New("audit object already exists for this run attempt")
	}
	if err == nil {
		denied, probeErr := store.ProbeAuditOverwrite(ctx, rec.Object, data)
		switch {
		case probeErr != nil:
			err = errors.New("could not check audit immutability")
		case denied:
			rec.ImmutableCheck = "denied"
		default:
			rec.ImmutableCheck = "allowed"
			err = errors.New("audit objects are replaceable by this stage")
		}
	}
	return err
}

func writeOutputs(path string, rec receipt) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("could not open GitHub outputs")
	}
	_, err = fmt.Fprintf(f, "stop_set=%t\nstop_present=%t\nstop_set_by=%s\nstop_reason=%s\n", rec.StopSet, rec.StopPresent, rec.StopSetBy, rec.StopReason)
	if errors.Join(err, f.Close()) != nil {
		return errors.New("could not write GitHub outputs")
	}
	return nil
}

func safeString(value string) string {
	if !auditString.MatchString(value) {
		return "invalid"
	}
	return value
}
