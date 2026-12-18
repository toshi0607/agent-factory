package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/toshi0607/agent-factory/internal/coverreport"
)

type position struct{ line, column int }
type blockRange struct{ start, end position }
type block struct {
	blockRange
	count uint64
}

func comparePosition(a, b position) int {
	return cmp.Or(cmp.Compare(a.line, b.line), cmp.Compare(a.column, b.column))
}

func (b blockRange) valid() bool {
	return b.start.line > 0 && b.start.column > 0 && b.end.line > 0 && b.end.column > 0 &&
		comparePosition(b.start, b.end) <= 0
}

type coverageCounts struct{ meta, counters, starts int }

func (c coverageCounts) complete() bool { return c.meta > 0 && c.counters >= c.starts }

func (c coverageCounts) String() string {
	return fmt.Sprintf("(meta=%d counters=%d starts=%d)", c.meta, c.counters, c.starts)
}

func stageCoverage(source, dest string, starts int) (coverageCounts, error) {
	counts := coverageCounts{starts: starts}
	root, err := os.OpenRoot(source)
	if err != nil {
		return counts, err
	}
	defer root.Close()
	names, err := dirNames(root, ".")
	if err != nil {
		return counts, err
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return counts, err
	}
	remaining := int64(coverreport.MaxBytes)
	for _, name := range names {
		if !coverreport.IsCoverageFile(name) {
			continue
		}
		if counter, ok := strings.CutPrefix(name, "covcounters."); ok {
			hash, rest, _ := strings.Cut(counter, ".")
			pid, _, _ := strings.Cut(rest, ".")
			// covdata skips an out-of-range PID or a counter with no metadata.
			_, hasMeta := slices.BinarySearch(names, "covmeta."+hash)
			if _, err := strconv.Atoi(pid); err != nil || !hasMeta {
				return counts, errInput
			}
			counts.counters++
		} else {
			counts.meta++
		}
		info, err := root.Lstat(name)
		if err != nil {
			return counts, err
		}
		if !info.Mode().IsRegular() || info.Size() > min(remaining, coverreport.MaxFileBytes) {
			return counts, errInput
		}
		if err := stageCoverageFile(root, name, dest, info.Size()); err != nil {
			return counts, err
		}
		remaining -= info.Size()
	}
	return counts, nil
}

func stageCoverageFile(root *os.Root, name, dest string, size int64) error {
	in, err := root.Open(name)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dest, name))
	if err != nil {
		return err
	}
	_, err = io.CopyN(out, in, size)
	return errors.Join(err, out.Close())
}

func dirNames(root *os.Root, name string) ([]string, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(coverreport.MaxEntries + 1)
	if len(names) > coverreport.MaxEntries {
		return nil, errInput
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

const (
	maxProfileSize    = 64 << 20
	conversionTimeout = 5 * time.Minute // A cold Go cache may need to build covdata.
)

var errProfileText = errors.New("invalid coverage profile text")

// Some malformed data makes covdata emit a warning and produce partial output.
// Record only the presence of diagnostics, without retaining untrusted text.
type conversionDiagnostics struct{ seen bool }

func (d *conversionDiagnostics) Write(data []byte) (int, error) {
	d.seen = d.seen || len(data) != 0
	return len(data), nil
}

func readProfile(scratch, dir, module string) (map[string][]block, error) {
	profile := filepath.Join(scratch, "profile")
	if err := os.Remove(profile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), conversionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "tool", "covdata", "textfmt", "-i="+dir, "-o="+profile)
	cmd.Dir = scratch
	// A timeout must also stop covdata and any compiler children of go.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	// GOCACHE comes from the host. Do not read Go configuration or workspaces
	// from either tree, even when the caller runs covercheck from one of them.
	cmd.Env = append(cmd.Environ(), "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOFLAGS=", "GOPROXY=off", "TMPDIR="+scratch)
	var diagnostics conversionDiagnostics
	cmd.Stderr = &diagnostics
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if diagnostics.seen {
		return nil, errInput
	}
	f, err := os.Open(profile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() > maxProfileSize {
		return nil, errInput
	}
	blocks, err := parseProfile(f, module)
	if err != nil {
		return nil, errors.Join(errProfileText, err)
	}
	return blocks, nil
}

var profileRow = regexp.MustCompile(`^(.+):([0-9]+)\.([0-9]+),([0-9]+)\.([0-9]+) [0-9]+ ([0-9]+)$`)

func parseProfile(r io.Reader, module string) (map[string][]block, error) {
	rows := make(map[string]map[blockRange]uint64)
	scan := bufio.NewScanner(r)
	if !scan.Scan() || !slices.Contains([]string{"mode: set", "mode: count", "mode: atomic"}, scan.Text()) {
		return nil, errInput
	}
	for scan.Scan() {
		match := profileRow.FindStringSubmatch(scan.Text())
		if match == nil {
			return nil, errInput
		}
		file, ok := strings.CutPrefix(match[1], module+"/")
		if !ok || !serviceFile(file) {
			continue
		}
		var coords [4]int
		for i := range coords {
			value, err := strconv.Atoi(match[i+2])
			if err != nil {
				return nil, errInput
			}
			coords[i] = value
		}
		b := blockRange{position{coords[0], coords[1]}, position{coords[2], coords[3]}}
		count, err := strconv.ParseUint(match[6], 10, 64)
		if err != nil {
			return nil, errInput
		}
		if rows[file] == nil {
			rows[file] = make(map[blockRange]uint64)
		}
		if count > math.MaxUint64-rows[file][b] {
			return nil, errInput
		}
		rows[file][b] += count
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	files := make(map[string][]block, len(rows))
	for name, ranges := range rows {
		blocks := make([]block, 0, len(ranges))
		for b, count := range ranges {
			blocks = append(blocks, block{b, count})
		}
		slices.SortFunc(blocks, func(a, b block) int {
			return cmp.Or(comparePosition(a.start, b.start), comparePosition(a.end, b.end))
		})
		files[name] = blocks
	}
	return files, nil
}

func serviceFile(name string) bool {
	return strings.HasPrefix(name, "services/") && strings.Count(name, "/") == 2 &&
		path.Clean(name) == name && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}
