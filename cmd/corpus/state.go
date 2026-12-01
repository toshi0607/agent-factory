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
	dir := flags.String("dir", "", "local scenario or recording directory")
	var set, pass, reportPath, auditPath *string
	required := []*string{name, dir}
	if command == "publish-recordings" {
		set = flags.String("scenario-set", "", "training or holdout")
		pass = flags.String("pass", "", "recording pass")
		reportPath = flags.String("report", "", "recorder report JSON file")
		auditPath = flags.String("gateway-audit", "", "original gateway audit file")
		required = append(required, set, pass, reportPath, auditPath)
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
	if command == "fetch-holdout" {
		return store.DownloadHoldout(ctx, *name, *dir)
	}
	report, err := readReport(*reportPath)
	if err != nil {
		return err
	}
	n, err := store.PublishRecordings(ctx, *name, *set, *pass, *dir, *auditPath, report)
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
