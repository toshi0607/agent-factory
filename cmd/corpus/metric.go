package main

import (
	"errors"
	"flag"
	"io"

	"github.com/toshi0607/agent-factory/internal/factorystate"
)

func metricCommand(command string, flags *flag.FlagSet, args []string) error {
	flags.SetOutput(io.Discard)
	if command == "check-holdout-metric" {
		file := flags.String("file", "", "holdout metric file")
		if parse(flags, args, file) != nil {
			return errors.New("invalid holdout metric")
		}
		return factorystate.CheckHoldoutMetric(*file)
	}
	summary := flags.String("summary", "", "holdout replay summary JSON file")
	commit := flags.String("product-commit", "", "product commit SHA")
	baseline := flags.String("baseline", "", "baseline date (YYYY-MM-DD)")
	stamp := flags.String("time", "", "measurement time (RFC3339 UTC)")
	out := flags.String("out", "", "holdout metric output file")
	if parse(flags, args, summary, commit, baseline, stamp, out) != nil {
		return errors.New("invalid holdout metric flags")
	}
	return factorystate.WriteHoldoutMetric(*summary, *commit, *baseline, *stamp, *out)
}
