package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/gateway"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

type budgetState interface {
	gateway.StopStore
	Reserve(context.Context, string, string, map[string]int, map[string]int, factorystate.ReservationMeta) error
	Settle(context.Context, string, string, map[string]int) (bool, error)
}

type reservation struct {
	Month    string         `json:"month"`
	WorkID   string         `json:"work_id"`
	Reserved map[string]int `json:"reserved"`
}

func readReservation(path string) (reservation, error) {
	var res reservation
	data, err := os.ReadFile(path)
	if err != nil {
		return res, errors.New("could not read -reservation")
	}
	invalid := errors.New("invalid -reservation")
	if json.Unmarshal(data, &res) != nil || !factorystate.ValidLedgerMonth(res.Month) ||
		!factorystate.ValidWorkID(res.WorkID) || res.Reserved == nil {
		return res, invalid
	}
	for category, count := range res.Reserved {
		if category == "" || count <= 0 {
			return res, invalid
		}
	}
	return res, nil
}

func (c commands) reserve(ctx context.Context, args []string) (int, error) {
	flags := flag.NewFlagSet("reserve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	policyPath := flags.String("policy", "", "policy file")
	workID := flags.String("work-id", "", "work ID to reserve for")
	out := flags.String("out", "", "new reservation JSON file")
	jobBudget := flags.String("job-budget", "job_calls", "per-job budget to reserve")
	scenarios := flags.String("scenarios", "", "scenario directory selecting categories from record_job_calls")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid reserve flags")
	}
	if (*jobBudget != "job_calls" && *jobBudget != "record_job_calls") || (*scenarios != "" && *jobBudget != "record_job_calls") {
		return 2, errors.New("invalid -job-budget")
	}
	if !factorystate.ValidWorkID(*workID) {
		return 2, errors.New("a valid -work-id is required")
	}
	if strings.TrimSpace(*policyPath) == "" || strings.TrimSpace(*out) == "" {
		return 2, errors.New("-policy and -out are required")
	}
	store, err := c.openState()
	if err != nil {
		return 2, err
	}
	stop, err := store.Stopped(ctx)
	if err != nil {
		return 2, fmt.Errorf("check the factory stop flag: %w", err)
	}
	if stop != nil {
		fmt.Fprintln(c.stderr, "Factory stop flag was set.")
		return 3, nil
	}
	p, err := policy.Load(*policyPath)
	if err != nil {
		return 2, errors.New("could not load -policy")
	}
	res := reservation{Month: c.now().UTC().Format(factorystate.LedgerMonthLayout), WorkID: *workID, Reserved: make(map[string]int)}
	var monthly policy.CallLimits
	if p.External != nil && p.External.Budgets.JobCalls != nil {
		res.Reserved = p.External.Budgets.JobCalls
		monthly = p.External.Budgets.MonthlyCalls
	}
	if *jobBudget == "record_job_calls" {
		if p.External == nil || len(p.External.Budgets.RecordJobCalls) == 0 {
			return 2, errors.New("the policy has no record_job_calls budget")
		}
		res.Reserved = p.External.Budgets.RecordJobCalls
		if *scenarios != "" {
			res.Reserved, err = recordLimits(*scenarios, p.External)
			if err != nil {
				return 2, err
			}
		}
	}
	if _, err := os.Lstat(*out); !errors.Is(err, os.ErrNotExist) {
		return 2, errors.New("-out must be a new file")
	}
	meta := factorystate.ReservationMeta{RunID: c.getenv("GITHUB_RUN_ID"), RunAttempt: c.getenv("GITHUB_RUN_ATTEMPT")}
	var reserveErr error
	var reserved bool
	err = delivery.WriteNew(*out, func(w io.Writer) error {
		if err := json.NewEncoder(w).Encode(res); err != nil {
			return err
		}
		reserveErr = store.Reserve(ctx, res.Month, res.WorkID, res.Reserved, monthly, meta)
		reserved = reserveErr == nil
		return reserveErr
	})
	if over, ok := errors.AsType[*factorystate.ErrOverBudget](reserveErr); ok {
		fmt.Fprintf(c.stderr, "monthly budget exhausted for %s\n", over.Category)
		return 5, nil
	}
	if reserveErr != nil {
		return 2, reserveErr
	}
	if err != nil {
		if reserved {
			return 2, errors.New("could not publish -out after recording the reservation")
		}
		return 2, errors.New("could not prepare -out")
	}
	return 0, nil
}

// recordLimits selects the policy categories for all services in the scenario set.
func recordLimits(dir string, external *policy.External) (policy.CallLimits, error) {
	scenarios, violations, err := scenario.Load(dir)
	if err != nil || len(violations) != 0 || len(scenarios) == 0 {
		return nil, errors.New("could not load a valid nonempty scenario set")
	}
	limits := make(policy.CallLimits)
	seen := make(map[string]bool)
	for _, s := range scenarios {
		service := s.Service().Proto
		if seen[service] {
			continue
		}
		seen[service] = true
		methods := external.Services[service].Methods
		if len(methods) == 0 {
			return nil, errors.New("a scenario service has no external policy methods")
		}
		for _, method := range methods {
			count := external.Budgets.RecordJobCalls[method.Category]
			if count <= 0 {
				return nil, errors.New("a scenario service category has no record_job_calls budget")
			}
			limits[method.Category] = count
		}
	}
	return limits, nil
}

func (c commands) settle(ctx context.Context, args []string) (int, error) {
	flags := flag.NewFlagSet("settle", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	reservationPath := flags.String("reservation", "", "reservation JSON file")
	summaryPath := flags.String("summary", "", "gateway summary JSON file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid settle flags")
	}
	if strings.TrimSpace(*reservationPath) == "" || strings.TrimSpace(*summaryPath) == "" {
		return 2, errors.New("-reservation and -summary are required")
	}
	res, err := readReservation(*reservationPath)
	if err != nil {
		return 2, err
	}
	used, note, err := settlementUsage(*summaryPath, res)
	if err != nil {
		return 2, err
	}
	store, err := c.openState()
	if err != nil {
		return 2, err
	}
	found, err := store.Settle(ctx, res.Month, res.WorkID, used)
	if err != nil {
		return 2, err
	}
	if !found {
		return 2, errors.New("reservation was not found in the monthly ledger")
	}
	if note != "" {
		fmt.Fprintln(c.stderr, note)
	}
	return 0, nil
}

func settlementUsage(path string, res reservation) (used map[string]int, note string, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return res.Reserved, "Gateway summary is missing. Counting the full reservation.", nil
	}
	if err != nil {
		return nil, "", errors.New("could not read -summary")
	}
	var summary gateway.Summary
	if json.Unmarshal(data, &summary) != nil {
		return nil, "", errors.New("invalid -summary")
	}
	if summary.WorkID != res.WorkID || summary.Month != res.Month {
		return nil, "", errors.New("-summary work_id and month must match -reservation")
	}
	if !summary.CleanShutdown {
		return res.Reserved, "Gateway did not shut down cleanly. Counting the full reservation.", nil
	}
	if summary.Categories == nil {
		return nil, "", errors.New("invalid -summary: missing categories")
	}
	used = make(map[string]int)
	for category, counts := range summary.Categories {
		if counts.Forwarded > math.MaxInt || (category == "" && counts.Forwarded != 0) {
			return nil, "", errors.New("invalid -summary: invalid forwarded count")
		}
		if counts.Forwarded > 0 {
			used[category] = int(counts.Forwarded)
		}
	}
	return used, "", nil
}
