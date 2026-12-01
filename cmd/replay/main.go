package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc/grpclog"

	"github.com/toshi0607/agent-factory/internal/ticket"
)

type options struct {
	scenarios, recordings, policy, emulator, mode, issues, corpusCommit, out string
}

type summary struct {
	Mode          string  `json:"mode"`
	Scenarios     int     `json:"scenarios"`
	Steps         int     `json:"steps"`
	MatchingSteps int     `json:"matching_steps"`
	MatchRate     float64 `json:"match_rate"`
}

type rpcMetrics struct {
	Steps         int `json:"steps"`
	MatchingSteps int `json:"matching_steps"`
}

type trainingMetrics struct {
	summary
	PendingSteps int                   `json:"pending_steps"`
	PerRPC       map[string]rpcMetrics `json:"per_rpc"`
	Tickets      ticket.Metrics        `json:"tickets"`
	ToolErrors   []string              `json:"tool_errors"`
}

func main() {
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, io.Discard))
	// On SIGINT or SIGTERM, replay stops the current emulator before exiting.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:], os.Stdout, os.Stderr, startEmulator)
	stop()
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithStarter(args, stdout, stderr, startEmulator)
}

func runWithStarter(args []string, stdout, stderr io.Writer, start emulatorStarter) int {
	return runContext(context.Background(), args, stdout, stderr, start)
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer, start emulatorStarter) int {
	var opts options
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.scenarios, "scenarios", "", "scenario directory")
	flags.StringVar(&opts.recordings, "recordings", "", "recording directory")
	flags.StringVar(&opts.policy, "policy", "", "policy file")
	flags.StringVar(&opts.emulator, "emulator", "", "emulator binary")
	flags.StringVar(&opts.mode, "mode", "", "training or holdout")
	flags.StringVar(&opts.issues, "issues", "", "training issue directory")
	flags.StringVar(&opts.corpusCommit, "corpus-commit", "unknown", "corpus commit SHA")
	flags.StringVar(&opts.out, "out", "", "metrics JSON file")

	parseErr := flags.Parse(args)
	issuesSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "issues" {
			issuesSet = true
		}
	})
	if parseErr != nil || flags.NArg() != 0 || opts.scenarios == "" || opts.recordings == "" ||
		opts.policy == "" || opts.emulator == "" || (opts.mode != "training" && opts.mode != "holdout") ||
		(issuesSet && (opts.mode == "holdout" || opts.issues == "")) {
		fmt.Fprintln(stderr, "usage: replay -scenarios <dir> -recordings <dir> -policy <file> -emulator <binary> -mode training|holdout [-issues <dir>] [-corpus-commit <sha>] [-out <metrics.json>]")
		return 1
	}

	report := replay(ctx, opts, start)
	var output any = report
	if opts.mode == "holdout" {
		output = report.summary
	}
	data, err := json.Marshal(output)
	if err == nil {
		data = append(data, '\n')
		if opts.out != "" {
			err = os.WriteFile(opts.out, data, 0o644)
		} else {
			var written int
			written, err = stdout.Write(data)
			if err == nil && written != len(data) {
				err = io.ErrShortWrite
			}
		}
	}
	count := len(report.ToolErrors)
	if err != nil {
		count++
		if opts.mode == "training" {
			fmt.Fprintf(stderr, "replay: write metrics: %v\n", err)
		}
	}
	if count != 0 {
		if opts.mode == "holdout" {
			fmt.Fprintf(stderr, "tool errors: %d\n", count)
		}
		return 2
	}
	return 0
}
