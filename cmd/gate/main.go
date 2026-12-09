package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/ticket"
)

const usage = "usage: gate -ticket-key <key> -before-steps <file> -after-steps <file> -after-metrics <file> -issues <dir> -scenarios <dir> -handlers <dir> -metrics-file <file> -work-id <id> -base-commit <sha> -now <RFC3339> -out <verdict.json>"

type options struct {
	key, before, after, afterMetrics, issues, scenarios, handlers, metrics, workID, base, now, out string
}

type verdict struct {
	Pass           bool         `json:"pass"`
	Reasons        []string     `json:"reasons"`
	Regressed      []stepID     `json:"regressed"`
	CorpusText     []sourceLine `json:"corpus_text"`
	MatchingBefore int          `json:"matching_before"`
	MatchingAfter  int          `json:"matching_after"`
	Steps          int          `json:"steps"`
	Closed         []string     `json:"closed"`
	Opened         []string     `json:"opened"`
}

type metricsLine struct {
	Time              string   `json:"time"`
	WorkID            string   `json:"work_id"`
	BaseCommit        string   `json:"base_commit"`
	TicketKey         string   `json:"ticket_key"`
	Steps             int      `json:"steps"`
	MatchingBefore    int      `json:"matching_before"`
	MatchingAfter     int      `json:"matching_after"`
	PendingAfter      int      `json:"pending_after"`
	TicketsOpenBefore int      `json:"tickets_open_before"`
	TicketsOpenAfter  int      `json:"tickets_open_after"`
	TicketsClosed     []string `json:"tickets_closed"`
	TicketsOpened     []string `json:"tickets_opened"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, _ io.Writer, stderr io.Writer) int {
	opts, ok := parseOptions(args)
	if !ok {
		fmt.Fprintln(stderr, usage)
		return 1
	}
	code, err := evaluate(opts)
	if err != nil {
		fmt.Fprintln(stderr, "gate: tool error")
		return 2
	}
	if code == 1 {
		fmt.Fprintln(stderr, "gate: ticket key was not open before replay")
	}
	return code
}

func parseOptions(args []string) (options, bool) {
	var opts options
	flags := flag.NewFlagSet("gate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.key, "ticket-key", "", "target ticket key")
	flags.StringVar(&opts.before, "before-steps", "", "before step results")
	flags.StringVar(&opts.after, "after-steps", "", "after step results")
	flags.StringVar(&opts.afterMetrics, "after-metrics", "", "after training metrics")
	flags.StringVar(&opts.issues, "issues", "", "issue directory")
	flags.StringVar(&opts.scenarios, "scenarios", "", "training scenario directory")
	flags.StringVar(&opts.handlers, "handlers", "", "handler source directory")
	flags.StringVar(&opts.metrics, "metrics-file", "", "metrics JSONL file")
	flags.StringVar(&opts.workID, "work-id", "", "work identifier")
	flags.StringVar(&opts.base, "base-commit", "", "base commit SHA")
	flags.StringVar(&opts.now, "now", "", "RFC3339 time")
	flags.StringVar(&opts.out, "out", "", "verdict JSON file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return opts, false
	}
	valid := true
	flags.VisitAll(func(f *flag.Flag) {
		valid = valid && strings.TrimSpace(f.Value.String()) != ""
	})
	_, err := time.Parse(time.RFC3339, opts.now)
	return opts, valid && err == nil && distinctOutputs(opts)
}

func distinctOutputs(opts options) bool {
	out, err := filepath.Abs(opts.out)
	if err != nil {
		return false
	}
	for _, file := range []string{opts.before, opts.after, opts.afterMetrics, opts.metrics} {
		abs, err := filepath.Abs(file)
		if err != nil || abs == out {
			return false
		}
	}
	issues, err := filepath.Abs(opts.issues)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(issues, out)
	return err == nil && strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func evaluate(opts options) (int, error) {
	before, err := readSteps(opts.before)
	if err != nil {
		return 2, err
	}
	after, err := readSteps(opts.after)
	if err != nil {
		return 2, err
	}
	report, err := readMetrics(opts.afterMetrics)
	if err != nil {
		return 2, err
	}
	open, err := ticket.OpenKeys(opts.issues)
	if err != nil {
		return 2, err
	}
	if !slices.Contains(open, opts.key) || slices.Contains(report.Tickets.Opened, opts.key) {
		return 1, nil
	}
	if len(report.ToolErrors) == 0 && !report.matchesOpen(open) {
		return 2, errors.New("ticket metrics disagree with open tickets")
	}
	hits, err := scanHandlers(opts.scenarios, opts.handlers)
	if err != nil {
		return 2, err
	}
	v, pending := compareRuns(before, after, report, opts.key, hits)
	if v.Pass {
		v.Closed = report.Tickets.Stale
	}
	staged, err := stageOutput(opts.out, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(v)
	})
	if err != nil {
		return 2, err
	}
	defer os.Remove(staged)
	if !v.Pass {
		return 3, os.Rename(staged, opts.out)
	}

	line := metricsLine{
		Time: opts.now, WorkID: opts.workID, BaseCommit: opts.base, TicketKey: opts.key,
		Steps: v.Steps, MatchingBefore: v.MatchingBefore, MatchingAfter: v.MatchingAfter, PendingAfter: pending,
		TicketsOpenBefore: len(open) - len(v.Opened), TicketsOpenAfter: *report.Tickets.Open,
		TicketsClosed: v.Closed, TicketsOpened: v.Opened,
	}
	if err := appendMetricsAndClose(opts, line); err != nil {
		return 2, err
	}
	return 0, os.Rename(staged, opts.out)
}

func compareRuns(before, after stepResults, report afterMetrics, key string, hits []sourceLine) (verdict, int) {
	v := verdict{
		Reasons: []string{}, Regressed: []stepID{}, CorpusText: hits, Steps: len(after),
		Closed: []string{}, Opened: append([]string{}, report.Tickets.Opened...),
	}
	if len(report.ToolErrors) != 0 {
		v.Reasons = append(v.Reasons, "tool-errors")
	}
	if !before.sameSet(after) {
		v.Reasons = append(v.Reasons, "step-set-changed")
	}
	if !slices.Contains(report.Tickets.Stale, key) {
		v.Reasons = append(v.Reasons, "ticket-still-open")
	}
	for id, result := range before {
		if result == "match" {
			v.MatchingBefore++
			if after[id] != "match" {
				v.Regressed = append(v.Regressed, id)
			}
		}
	}
	if len(v.Regressed) != 0 {
		v.Reasons = append(v.Reasons, "regression")
		slices.SortFunc(v.Regressed, compareStepIDs)
		v.Regressed = v.Regressed[:min(len(v.Regressed), 50)]
	}
	if len(hits) != 0 {
		v.Reasons = append(v.Reasons, "corpus-text")
	}
	pending := 0
	for _, result := range after {
		switch result {
		case "match":
			v.MatchingAfter++
		case "pending":
			pending++
		}
	}
	v.Pass = len(v.Reasons) == 0
	return v, pending
}
