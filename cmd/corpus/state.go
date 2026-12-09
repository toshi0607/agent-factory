package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/toshi0607/agent-factory/internal/factorystate"
)

func stateCommand(command string, flags *flag.FlagSet, args []string, stdout io.Writer) error {
	name := flags.String("corpus-name", "", "corpus name in the state bucket")
	var dir, set, pass, reportPath, auditPath, reconcilePath, baseline, metricPath, run *string
	required := []*string{name}
	switch command {
	case "fetch-holdout", "fetch-holdout-baseline", "publish-recordings", "fetch-recordings", "publish-baseline":
		dir = flags.String("dir", "", "local scenario or recording directory")
		required = append(required, dir)
	}
	switch command {
	case "publish-recordings", "publish-evidence":
		set = flags.String("scenario-set", "", "training or holdout")
		pass = flags.String("pass", "", "recording pass")
		auditPath = flags.String("gateway-audit", "", "original gateway audit file")
		required = append(required, set, pass, auditPath)
	}
	switch command {
	case "fetch-recordings":
		set = flags.String("scenario-set", "", "training or holdout")
		pass = flags.String("pass", "", "recording pass")
		run = flags.String("run", "", "run ID and attempt (<id>-<attempt>)")
		required = append(required, set, pass, run)
	case "fetch-holdout-baseline", "publish-baseline":
		baseline = flags.String("baseline", "", "baseline date (YYYY-MM-DD)")
		required = append(required, baseline)
	case "publish-holdout-metric":
		metricPath = flags.String("file", "", "holdout metric file")
		required = append(required, metricPath)
	case "publish-recordings":
		reportPath = flags.String("report", "", "recorder report JSON file")
		required = append(required, reportPath)
	case "publish-evidence":
		reconcilePath = flags.String("reconcile", "", "full reconcile result JSON file")
		required = append(required, reconcilePath)
	}
	flags.SetOutput(io.Discard)
	if err := parse(flags, args, required...); err != nil {
		return errors.New("invalid state command flags")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	store, err := factorystate.FromEnv(&http.Client{Transport: transport})
	if err != nil || store == nil {
		return errors.New("could not configure factory state")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var n int
	switch command {
	case "fetch-holdout":
		return store.DownloadHoldout(ctx, *name, *dir)
	case "fetch-holdout-baseline":
		return store.DownloadHoldoutBaseline(ctx, *name, *baseline, *dir)
	case "fetch-recordings":
		return store.DownloadRecordings(ctx, *name, *set, *pass, *run, *dir)
	case "publish-baseline":
		return store.PublishBaseline(ctx, *name, *baseline, *dir)
	case "publish-holdout-metric":
		return store.PublishHoldoutMetric(ctx, *name, *metricPath)
	case "publish-evidence":
		n, err = store.PublishEvidence(ctx, *name, *set, *pass, *auditPath, *reconcilePath)
	default:
		var report []byte
		if report, err = readReport(*reportPath); err != nil {
			return err
		}
		n, err = store.PublishRecordings(ctx, *name, *set, *pass, *dir, *auditPath, report)
	}
	_, printErr := fmt.Fprintln(stdout, n)
	return errors.Join(err, printErr)
}

func readReport(path string) ([]byte, error) {
	invalid := errors.New("could not read a recorder report of at most 1 MiB")
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, factorystate.MaxReportSize+1))
	if err != nil || len(data) > factorystate.MaxReportSize {
		return nil, invalid
	}
	return data, nil
}
