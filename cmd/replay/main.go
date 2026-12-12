package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"google.golang.org/grpc/grpclog"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/ticket"
)

type options struct {
	scenarios, recordings, policy, emulator, mode, issues, corpusCommit, out, stepsOut, socketDir, coverDir string
	emulatorArgs                                                                                            []string
	regenerate                                                                                              bool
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
	stepResults  []stepResult
	regeneration ticketRegeneration
}

type ticketRegeneration struct {
	Steps         int `json:"steps"`
	MatchingSteps int `json:"matching_steps"`
	PendingSteps  int `json:"pending_steps"`
	TicketsOpen   int `json:"tickets_open"`
	Opened        int `json:"opened"`
	Closed        int `json:"closed"`
}

type stepResult struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
	RPC      string `json:"rpc"`
	Result   string `json:"result"`
	Outcome  string `json:"outcome,omitempty"`
}

func main() {
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, io.Discard))
	// On SIGINT or SIGTERM, replay stops the current emulator before exiting.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithStarter(args, stdout, stderr, nil)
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
	flags.Func("emulator-arg", "append an emulator argument", func(arg string) error {
		opts.emulatorArgs = append(opts.emulatorArgs, arg)
		return nil
	})
	flags.StringVar(&opts.mode, "mode", "", "training or holdout")
	flags.StringVar(&opts.issues, "issues", "", "training issue directory")
	flags.BoolVar(&opts.regenerate, "regenerate-tickets", false, "replace the training open ticket set with current replay keys")
	flags.StringVar(&opts.corpusCommit, "corpus-commit", "unknown", "corpus commit SHA")
	flags.StringVar(&opts.out, "out", "", "metrics JSON file")
	flags.StringVar(&opts.stepsOut, "steps-out", "", "training step results JSON file")
	flags.StringVar(&opts.coverDir, "emulator-cover-dir", "", "absolute Go coverage directory for the emulator")
	flags.StringVar(&opts.socketDir, "emulator-socket-dir", "", "directory that must contain the announced Unix socket")

	parseErr := flags.Parse(args)
	invalidFlag := false
	flags.Visit(func(f *flag.Flag) {
		if (f.Name == "issues" || f.Name == "steps-out") && (opts.mode == "holdout" || f.Value.String() == "") {
			invalidFlag = true
		}
		if f.Name == "emulator-cover-dir" && (opts.mode == "holdout" || !filepath.IsAbs(f.Value.String())) {
			invalidFlag = true
		}
		if f.Name == "emulator-socket-dir" && !filepath.IsAbs(f.Value.String()) {
			invalidFlag = true
		}
	})
	if parseErr != nil || flags.NArg() != 0 || opts.scenarios == "" || opts.recordings == "" ||
		opts.policy == "" || opts.emulator == "" || (opts.mode != "training" && opts.mode != "holdout") ||
		(opts.regenerate && (opts.mode != "training" || opts.issues == "")) || invalidFlag {
		fmt.Fprintln(stderr, "usage: replay -scenarios <dir> -recordings <dir> -policy <file> -emulator <binary> -mode training|holdout [-emulator-arg <arg>]... [-issues <dir>] [-regenerate-tickets] [-corpus-commit <sha>] [-out <metrics.json>] [-steps-out <steps.json>] [-emulator-socket-dir <dir>] [-emulator-cover-dir <dir>]")
		return 1
	}

	if start == nil {
		start = emulatorStarterFor(opts.socketDir, opts.coverDir)
	}
	report := replay(ctx, opts, start)
	var output any = report
	if opts.mode == "holdout" {
		output = report.summary
	} else if opts.regenerate {
		if len(report.ToolErrors) != 0 {
			fmt.Fprintln(stderr, "replay: ticket regeneration failed")
			for _, detail := range report.ToolErrors {
				fmt.Fprintln(stderr, detail)
			}
			return 2
		}
		output = report.regeneration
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
	if opts.stepsOut != "" {
		err := delivery.WriteAtomic(opts.stepsOut, func(w io.Writer) error {
			return json.NewEncoder(w).Encode(report.stepResults)
		})
		if err != nil {
			count++
			fmt.Fprintln(stderr, "replay: write step results failed")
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
