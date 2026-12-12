package main

import (
	"bytes"
	"cmp"
	"errors"
	"go/ast"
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
	"syscall"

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

func missingBasePath(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

func readBaseSource(base *os.Root, name string) ([]byte, error) {
	info, err := base.Lstat(name)
	if missingBasePath(err) || (err == nil && !info.Mode().IsRegular()) {
		// A patch can turn a path with no base Go source into a source file.
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(errBase, err)
	}
	data, err := readSource(base, name)
	if err != nil {
		return nil, errors.Join(errBase, err)
	}
	return data, nil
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
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// The slash participates in file name ordering for prefix directories.
	slices.SortFunc(services, func(a, b string) int { return cmp.Compare(a+"/", b+"/") })
	remaining, entries := maxSourcesSize, coverreport.MaxEntries
	mapped := make(map[string]bool, len(profile))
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
		pkg.module = module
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
		if err := pkg.check(scratch, base, dir, module+"/"+dir, profile, mapped, result); err != nil {
			return err
		}
		if result.Truncated {
			// The result is already a failure.
			return nil
		}
	}
	if profile == nil {
		// A newline in a filename from a directive breaks the line-based
		// profile format. Report the directive that caused it.
		for file := range mapped {
			if strings.ContainsRune(file, '\n') {
				return nil
			}
		}
		return errInput
	}
	for file := range profile {
		if !mapped[file] {
			return errInput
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

func (p *sourcePackage) check(scratch string, base *os.Root, dir, importPath string, profile map[string][]block, mapped map[string]bool, result *coverreport.Result) error {
	if err := p.parse(); err != nil {
		return err
	}
	changed := make(map[string][]byte)
	directives := make(map[string][]int)
	remapped := make(map[string]bool)
	for _, file := range p.sources {
		if !handlers.IsSource(file.name) {
			continue
		}
		previous, err := readBaseSource(base, file.name)
		if err != nil {
			return err
		}
		if bytes.Equal(previous, file.data) {
			continue
		}
		changed[file.name] = previous
		source := p.parsed[file.name]
		lines := source.lineDirectives()
		if len(lines) == 0 {
			continue
		}
		directives[file.name] = lines
		// cmd/cover names rows by the function's adjusted filename, using
		// its basename in the same package. These rows have no physical
		// coordinates we can validate. Report the directive instead.
		remapped[file.name] = true
		for node := range ast.Preorder(source.tree) {
			switch node.(type) {
			case *ast.FuncDecl, *ast.FuncLit:
				alias := path.Join(dir, path.Base(source.pos.Position(node.Pos()).Filename))
				remapped[alias] = true
				mapped[alias] = true
			}
		}
	}
	if profile != nil && len(changed) != 0 {
		if err := p.findUnchangedUnimplemented(base, dir); err != nil {
			return err
		}
	}
	for _, file := range p.sources {
		if result.Truncated {
			return nil
		}
		source := p.parsed[file.name]
		blocks := profile[file.name]
		if len(blocks) != 0 {
			mapped[file.name] = true
		}
		for _, line := range directives[file.name] {
			addViolation(result, file.name, line, line)
		}
		if profile == nil || remapped[file.name] {
			continue
		}
		for _, b := range blocks {
			if _, _, ok := source.bounds(b.blockRange); !ok {
				return errInput
			}
		}
		previous, ok := changed[file.name]
		if !ok {
			continue
		}
		if len(blocks) == 0 {
			for _, decl := range source.tree.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					addViolation(result, file.name, 1, 1)
					break
				}
			}
			continue
		}
		added, err := addedLines(scratch, previous, file.data)
		if err != nil {
			return err
		}
		changed := source.addedCode(added)
		for _, b := range blocks {
			if result.Truncated {
				return nil
			}
			if b.count != 0 {
				continue
			}
			start, end, _ := source.bounds(b.blockRange)
			if !source.overlapsCode(changed, start, end) {
				continue
			}
			(*result.CheckedBlocks)++
			if source.allowed(p, importPath, profile, changed, start, end) {
				continue
			}
			addViolation(result, file.name, b.start.line, b.end.line)
		}
	}
	return nil
}

func (s parsedSource) lineDirectives() []int {
	var lines []int
	for _, group := range s.tree.Comments {
		for _, comment := range group.List {
			pos := s.pos.PositionFor(comment.Slash, false)
			data := s.data[pos.Offset:]
			var directive []byte
			switch {
			case pos.Column == 1 && bytes.HasPrefix(data, []byte("//line ")):
				directive, _, _ = bytes.Cut(data, []byte("\n"))
			case bytes.HasPrefix(data, []byte("/*line ")):
				directive, _, _ = bytes.Cut(data, []byte("*/"))
			}
			// With no colon the scanner treats the comment as ordinary text.
			// Parsing has already checked the numbers in directive comments.
			if bytes.ContainsRune(directive, ':') {
				lines = append(lines, pos.Line)
			}
		}
	}
	return lines
}

func addViolation(result *coverreport.Result, file string, start, end int) {
	if len(result.Violations) == coverreport.MaxViolations {
		result.Truncated = true
		return
	}
	result.Violations = append(result.Violations, coverreport.Violation{File: file, StartLine: start, EndLine: end})
}
