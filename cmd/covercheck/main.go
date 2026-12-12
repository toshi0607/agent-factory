// Command covercheck checks added handler lines in blocks missed by training replay.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/toshi0607/agent-factory/internal/coverreport"
	"github.com/toshi0607/agent-factory/internal/delivery"
)

type options struct {
	base, after, beforeCover, afterCover, out string
	starts                                    int
}

var (
	errInput    = errors.New("invalid input")
	errBase     = errors.New("cannot read base tree")
	errRejected = errors.New("coverage check rejected the patch")
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	if err := check(args); errors.Is(err, errRejected) {
		return 3
	} else if err != nil {
		fmt.Fprintln(stderr, "covercheck: tool error")
		return 2
	}
	return 0
}

func check(args []string) error {
	var opts options
	flags := flag.NewFlagSet("covercheck", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.base, "base", "", "base product tree")
	flags.StringVar(&opts.after, "after", "", "patched product tree")
	flags.StringVar(&opts.beforeCover, "before-coverdir", "", "base coverage directory")
	flags.StringVar(&opts.afterCover, "after-coverdir", "", "patched coverage directory")
	flags.StringVar(&opts.out, "out", "", "result JSON")
	flags.IntVar(&opts.starts, "starts", -1, "expected emulator starts per replay")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		opts.base == "" || opts.after == "" || opts.beforeCover == "" || opts.afterCover == "" ||
		opts.out == "" || opts.starts < 0 {
		return errInput
	}
	result, err := evaluate(opts)
	if err != nil {
		return err
	}
	if err := delivery.WriteAtomic(opts.out, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(result)
	}); err != nil {
		return err
	}
	if !result.Complete || len(result.Violations) != 0 {
		return errRejected
	}
	return nil
}

func evaluate(opts options) (coverreport.Result, error) {
	incomplete := coverreport.Result{Violations: []coverreport.Violation{}}
	base, err := os.OpenRoot(opts.base)
	if err != nil {
		return incomplete, err
	}
	defer base.Close()
	baseModule, err := readModule(base)
	if err != nil {
		return incomplete, err
	}
	// Use host scratch space independently of the invocation directory and TMPDIR.
	scratch, err := os.MkdirTemp("/tmp", "covercheck-")
	if err != nil {
		return incomplete, err
	}
	defer os.RemoveAll(scratch)
	beforeCover := filepath.Join(scratch, "before")
	complete, err := stageCoverage(opts.beforeCover, beforeCover, opts.starts)
	if err != nil || !complete {
		return incomplete, errInput
	}
	before, err := readProfile(scratch, beforeCover, baseModule)
	if err != nil {
		return incomplete, err
	}
	for _, blocks := range before {
		for _, b := range blocks {
			if !b.valid() {
				return incomplete, errInput
			}
		}
	}
	after, err := os.OpenRoot(opts.after)
	if err != nil {
		return incomplete, nil
	}
	defer after.Close()
	module, err := readModule(after)
	if err != nil {
		return incomplete, nil
	}
	afterCover := filepath.Join(scratch, "after")
	complete, err = stageCoverage(opts.afterCover, afterCover, opts.starts)
	if err != nil || !complete {
		return incomplete, nil
	}
	profile, err := readProfile(scratch, afterCover, module)
	if err != nil && !errors.Is(err, errProfileText) {
		return incomplete, nil
	}
	// A valid block line directive can insert a newline into a profile
	// filename. Let the source check report that directive at its physical line.
	result := coverreport.Result{Complete: true, CheckedBlocks: new(0), Violations: []coverreport.Violation{}}
	if err := checkSources(scratch, base, after, module, profile, &result); err != nil {
		if errors.Is(err, errBase) {
			return incomplete, err
		}
		return incomplete, nil
	}
	return result, nil
}
