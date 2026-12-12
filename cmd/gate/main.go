package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/coverreport"
	"github.com/toshi0607/agent-factory/internal/gatemsg"
	"github.com/toshi0607/agent-factory/internal/ticket"
)

// recordingDiff is the origin of tickets that replay writes and gate may close.
const recordingDiff = "recording-diff"

type options struct {
	key, before, after, afterMetrics, issues, beforeIssues, baseIssues             string
	scenarios, handlers, baseHandlers, unrecorded, metrics, workID, base, now, out string
}

// fixedError is a tool error whose message gate prints verbatim.
type fixedError string

func (e fixedError) Error() string { return string(e) }

const (
	errNotReproduced = fixedError(gatemsg.NotReproduced)
	errBaseDisagrees = fixedError(gatemsg.BaseDisagrees)
)

type verdict struct {
	Pass           bool                    `json:"pass"`
	Reasons        []string                `json:"reasons"`
	Regressed      []stepID                `json:"regressed"`
	Unrecorded     []coverreport.Violation `json:"unrecorded"`
	CorpusText     []sourceLine            `json:"corpus_text"`
	MatchingBefore int                     `json:"matching_before"`
	MatchingAfter  int                     `json:"matching_after"`
	Steps          int                     `json:"steps"`
	Closed         []string                `json:"closed"`
	Reclosed       []string                `json:"reclosed"`
	Opened         []string                `json:"opened"`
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
		fmt.Fprintln(stderr, gatemsg.Usage)
		return 1
	}
	code, err := evaluate(opts)
	if fixed, ok := errors.AsType[fixedError](err); ok {
		fmt.Fprintln(stderr, fixed)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, gatemsg.ToolError)
		return 2
	}
	if code == 1 {
		fmt.Fprintln(stderr, gatemsg.NotOpen)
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
	flags.StringVar(&opts.beforeIssues, "before-issues", "", "issue directory written by the before replay")
	flags.StringVar(&opts.baseIssues, "base-issues", "", "committed issue directory of the base tree")
	flags.StringVar(&opts.scenarios, "scenarios", "", "training scenario directory")
	flags.StringVar(&opts.handlers, "handlers", "", "handler source directory")
	flags.StringVar(&opts.baseHandlers, "base-handlers", "", "handler source directory of the base tree")
	flags.StringVar(&opts.unrecorded, "unrecorded", "", "coverage check result")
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
	metrics, err := filepath.Abs(opts.metrics)
	if err != nil || metrics == out {
		return false
	}
	unrecorded, err := filepath.Abs(opts.unrecorded)
	if err != nil || unrecorded == out || unrecorded == metrics {
		return false
	}
	for _, file := range []string{opts.before, opts.after, opts.afterMetrics} {
		abs, err := filepath.Abs(file)
		if err != nil || abs == out {
			return false
		}
	}
	for _, dir := range []string{opts.issues, opts.beforeIssues, opts.baseIssues} {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return false
		}
		rel, err := filepath.Rel(abs, out)
		if err != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return false
		}
	}
	return true
}

func evaluate(opts options) (int, error) {
	before, _, err := readSteps(opts.before)
	if err != nil {
		return 2, err
	}
	after, outcomes, err := readSteps(opts.after)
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
	targetSteps, err := checkBaseRun(opts)
	if err != nil {
		return 2, err
	}
	afterInfo, err := ticket.ReadOpen(opts.issues)
	if err != nil {
		return 2, err
	}
	hits, err := scanHandlers(opts.scenarios, opts.handlers, opts.baseHandlers)
	if err != nil {
		return 2, err
	}
	coverage, err := readUnrecorded(opts.unrecorded)
	if err != nil {
		return 2, err
	}
	v, pending := compareRuns(before, after, report, opts.key, hits)
	if !ticketStepsSame(targetSteps, after, outcomes) {
		v.Reasons = insertReason(v.Reasons, "ticket-step-outcome")
	}
	v.Unrecorded = coverage.Violations[:min(len(coverage.Violations), 50)]
	if !*coverage.Complete {
		v.Reasons = insertReason(v.Reasons, "coverage-missing")
	}
	if len(v.Unrecorded) != 0 {
		v.Reasons = insertReason(v.Reasons, "unrecorded-branch")
	}
	v.Pass = len(v.Reasons) == 0
	if v.Pass {
		v.Closed, v.Reclosed, err = closable(opts.issues, afterInfo, report.Tickets.Stale)
		if err != nil {
			return 2, err
		}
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
		Closed: []string{}, Reclosed: []string{}, Opened: append([]string{}, report.Tickets.Opened...),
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

// checkBaseRun requires the before replay to reproduce exactly the committed
// recording-diff tickets, including the target, and returns the target's steps.
func checkBaseRun(opts options) ([]stepID, error) {
	before, err := ticket.ReadOpen(opts.beforeIssues)
	if err != nil {
		return nil, err
	}
	committed, err := ticket.ReadOpen(opts.baseIssues)
	if err != nil {
		return nil, err
	}
	var steps []stepID
	produced := map[string]bool{}
	for _, info := range before {
		if info.Origin != recordingDiff {
			continue
		}
		produced[info.Key] = true
		if info.Key == opts.key {
			for _, occ := range info.Scenarios {
				steps = append(steps, stepID{occ.Name, occ.Step})
			}
		}
	}
	if !produced[opts.key] || len(steps) == 0 {
		return nil, errNotReproduced
	}
	expected := map[string]bool{}
	for _, info := range committed {
		if info.Origin == recordingDiff {
			expected[info.Key] = true
		}
	}
	if !maps.Equal(produced, expected) {
		return nil, errBaseDisagrees
	}
	return steps, nil
}

// ticketStepsSame reports whether the after emulator returns the recorded
// result code at every step listed in the target ticket.
func ticketStepsSame(steps []stepID, after stepResults, outcomes map[stepID]string) bool {
	for _, id := range steps {
		switch after[id] {
		case "match":
		case "mismatch":
			if outcomes[id] != "same" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// insertReason keeps reason codes in the documented order.
func insertReason(reasons []string, reason string) []string {
	order := []string{"tool-errors", "step-set-changed", "ticket-still-open", "ticket-step-outcome", "regression", "coverage-missing", "unrecorded-branch", "corpus-text"}
	reasons = append(reasons, reason)
	slices.SortStableFunc(reasons, func(a, b string) int {
		return slices.Index(order, a) - slices.Index(order, b)
	})
	return reasons
}

// closable returns the stale recording-diff keys and the file names whose
// closed copy already exists, so closing them replaces an earlier closure.
func closable(issues string, open []ticket.Info, stale []string) (keys, reclosed []string, err error) {
	keys, reclosed = []string{}, []string{}
	origin := map[string]bool{}
	for _, info := range open {
		if info.Origin == recordingDiff && slices.Contains(stale, info.Key) {
			origin[info.Key] = true
			_, err := os.Lstat(filepath.Join(issues, "closed", info.Name))
			switch {
			case err == nil:
				reclosed = append(reclosed, info.Name)
			case !errors.Is(err, os.ErrNotExist):
				return nil, nil, err
			}
		}
	}
	for _, key := range stale {
		if origin[key] {
			keys = append(keys, key)
		}
	}
	slices.Sort(reclosed)
	return keys, reclosed, nil
}
