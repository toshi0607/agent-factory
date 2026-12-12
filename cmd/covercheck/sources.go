package main

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/toshi0607/agent-factory/internal/coverreport"
	"github.com/toshi0607/agent-factory/internal/handlers"
	"github.com/toshi0607/agent-factory/internal/patchcheck"
)

const (
	maxSourceSize  = 2 << 20
	maxSourcesSize = 64 << 20
)

func readSource(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSourceSize || info.Mode().Perm()&0o444 == 0 {
		return nil, errInput
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSourceSize+1))
	if len(data) > maxSourceSize {
		return nil, errInput
	}
	return data, err
}

func readModule(root *os.Root) (string, error) {
	data, err := readSource(root, "go.mod")
	if err != nil {
		return "", err
	}
	// The module directive is one line and may use Go string quoting.
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		key, value, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
		if key != "module" {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) || strings.HasPrefix(value, "`") {
			value, err = strconv.QuotedPrefix(value)
			if err != nil {
				return "", err
			}
			value, err = strconv.Unquote(value)
			if err != nil {
				return "", err
			}
		} else if fields := strings.Fields(value); len(fields) != 0 {
			value = fields[0]
		}
		if value != "" && path.Clean(value) == value && !strings.HasPrefix(value, "/") {
			return value, nil
		}
		break
	}
	return "", errInput
}

func checkSources(scratch string, base, after *os.Root, module string, profile map[string][]block, result *coverreport.Result) error {
	services, err := dirNames(after, "services")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// The slash participates in file name ordering for prefix directories.
	slices.SortFunc(services, func(a, b string) int { return cmp.Compare(a+"/", b+"/") })
	remaining, entries := maxSourcesSize, coverreport.MaxEntries
	for _, service := range services {
		dir := path.Join("services", service)
		info, err := after.Lstat(dir)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return errInput
		}
		if !info.IsDir() {
			continue
		}
		names, err := dirNames(after, dir)
		if err != nil {
			return err
		}
		entries -= len(names)
		if entries < 0 {
			return errInput
		}
		pkg := newSourcePackage()
		for _, name := range names {
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file := path.Join(dir, name)
			info, err := after.Lstat(file)
			if err != nil {
				return err
			}
			if info.IsDir() {
				continue
			}
			data, err := readSource(after, file)
			if err != nil {
				return err
			}
			remaining -= len(data)
			if remaining < 0 {
				return errInput
			}
			pkg.sources = append(pkg.sources, sourceFile{name: file, data: data})
		}
		if err := pkg.check(scratch, base, module+"/"+dir, profile, result); err != nil {
			return err
		}
	}
	return nil
}

type lineRange struct{ start, end int }

var addedHunk = regexp.MustCompile(`^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@`)

func addedLines(scratch string, previous, data []byte) ([]lineRange, error) {
	if bytes.Equal(previous, data) {
		return nil, nil
	}
	if len(previous) == 0 {
		return []lineRange{{1, bytes.Count(data, []byte("\n")) + 2}}, nil
	}
	// Give Git bounded copies and keep it outside either input repository.
	for _, file := range []struct {
		name string
		data []byte
	}{{"old.go", previous}, {"new.go", data}} {
		if err := os.WriteFile(filepath.Join(scratch, file.name), file.data, 0o600); err != nil {
			return nil, err
		}
	}
	diff, err := patchcheck.Git(scratch, nil, "diff", "--no-index", "--no-ext-diff", "--no-textconv",
		"--no-color", "--text", "-U0", "--", "old.go", "new.go")
	if exit, ok := errors.AsType[*exec.ExitError](err); err != nil && (!ok || exit.ExitCode() != 1) {
		return nil, err
	}
	var added []lineRange
	for line := range bytes.SplitSeq(diff, []byte("\n")) {
		match := addedHunk.FindSubmatch(line)
		if match == nil {
			continue
		}
		start, err := strconv.Atoi(string(match[1]))
		if err != nil {
			return nil, err
		}
		count := 1
		if match[2] != nil {
			count, err = strconv.Atoi(string(match[2]))
			if err != nil {
				return nil, err
			}
		}
		if count != 0 {
			added = append(added, lineRange{start, start + count})
		}
	}
	return added, nil
}

func (p *sourcePackage) check(scratch string, base *os.Root, importPath string, profile map[string][]block, result *coverreport.Result) error {
	for _, file := range p.sources {
		if !handlers.IsSource(file.name) {
			continue
		}
		previous, err := readSource(base, file.name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		blocks := profile[file.name]
		if bytes.Equal(previous, file.data) || len(blocks) == 0 {
			continue
		}
		added, err := addedLines(scratch, previous, file.data)
		if err != nil {
			return err
		}
		if len(added) == 0 {
			continue
		}
		if err := p.parse(); err != nil {
			return err
		}
		source := p.parsed[file.name]
		changed := source.addedCode(added)
		for _, b := range blocks {
			if b.count != 0 {
				continue
			}
			start, end, ok := source.bounds(b.blockRange)
			if !ok {
				return errInput
			}
			if !source.overlapsCode(changed, start, end) {
				continue
			}
			(*result.CheckedBlocks)++
			if source.allowed(p, importPath, profile, changed, start, end) {
				continue
			}
			if len(result.Violations) == coverreport.MaxViolations {
				result.Truncated = true
				continue
			}
			result.Violations = append(result.Violations, coverreport.Violation{
				File: file.name, StartLine: b.start.line, EndLine: b.end.line,
			})
		}
	}
	return nil
}
