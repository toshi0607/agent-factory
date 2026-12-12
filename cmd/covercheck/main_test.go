package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/coverreport"
)

const fixtureModule = "example.test/emulator"

func TestCovercheckReplay(t *testing.T) {
	cases := []struct {
		name, code string
		violation  bool
	}{
		{"allowed_call", "return Unimplemented()", false},
		{"allowed_code", "return codes.Unimplemented", false},
		{"allowed_helper", "return helper(\n p,\n )", false},
		{"allowed_method", "return p.answer(p.value)", false},
		{"allowed_unlock", "p.mu.Unlock()\n p.mu.RUnlock()\n return nil", false},
		{"allowed_values", "return &result{}", false},
		{"allowed_comment", "// only a comment\n /* still just a comment */\n  return fmt.Errorf(\"unchanged\")", false},
		{"guess", "return fmt.Errorf(\"guess\")", true},
		{"nonempty_literal", "return &result{value: 1}", true},
		{"partial_helper", "return partial(false)", true},
		{"unused_helper", "return unused()", true},
		{"bad_argument", "return helper(&handler{value: 1})", true},
		{"ambiguous_method", "return p.duplicate()", true},
		{"shadowed_function", "return helper(p)", true},
		{"unrelated_method", "return e.answer(p.value)", true},
		{"assignment", "p.value = 0\n return p.value", true},
	}
	base, after := t.TempDir(), t.TempDir()
	var calls strings.Builder
	for _, tc := range cases {
		calls.WriteString(" _ = " + tc.name + "(b, p, nil, helper)\n")
	}
	for _, tree := range []string{base, after} {
		writeFile(t, tree, "go.mod", "module "+fixtureModule+"\n\ngo 1.26.0\n")
		writeFile(t, tree, "main.go", `package main
import "example.test/emulator/services/fixture"
func main() { fixture.Replay(false) }
`)
		writeFile(t, tree, "services/fixture/helper.go", `package fixture
import "sync"
type handler struct { value int; mu sync.RWMutex }
type other struct{}
type result struct {value int}
type external interface {answer(int) int}
var codes = struct{ Unimplemented int }{}
func Unimplemented() int { return 0 }
func helper(p *handler) int { return p.value }
func (p *handler) answer(v int) int { return v }
func (p *handler) duplicate() int { return p.value }
func (p *other) duplicate() int { return 0 }
func unused() int { return 0 }
func partial(b bool) int {
 if b { return 1 }
 return 0
}
func Replay(b bool) {
 p := &handler{}
 _ = helper(p)
 _ = p.answer(0)
 _ = p.duplicate()
 _ = partial(false)
`+calls.String()+"}\n")
		for _, tc := range cases {
			code := tc.code
			if tree == base {
				code = "return fmt.Errorf(\"unchanged\")"
			}
			writeFile(t, tree, "services/fixture/"+tc.name+".go", `package fixture
import "fmt"
var _ = fmt.Errorf
func `+tc.name+`(b bool, p *handler, e external, helper func(*handler) int) any {
 if b {
  `+code+`
 }
 return nil
}
`)
		}
		// A call to a package-level helper remains eligible across files.
		file := "services/fixture/allowed_helper.go"
		data, err := os.ReadFile(filepath.Join(tree, file))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, tree, file, strings.Replace(string(data), "helper func", "callback func", 1))
	}
	beforeCover, afterCover := buildCoverage(t, base, 2), buildCoverage(t, after, 2)
	runCheck := func(t *testing.T, before, afterData string, starts string, want int) coverreport.Result {
		t.Helper()
		out := filepath.Join(t.TempDir(), "result.json")
		var stderr bytes.Buffer
		code := run([]string{"-base", base, "-after", after, "-before-coverdir", before,
			"-after-coverdir", afterData, "-starts", starts, "-out", out}, &stderr)
		if code != want {
			t.Fatalf("status %d, want %d, stderr %q", code, want, &stderr)
		}
		raw, err := os.ReadFile(out)
		if want == 2 {
			if !os.IsNotExist(err) || stderr.String() != "covercheck: tool error\n" {
				t.Fatalf("tool failure wrote result or leaked output: %v, %q", err, &stderr)
			}
			return coverreport.Result{}
		}
		var got coverreport.Result
		if err != nil || json.Unmarshal(raw, &got) != nil || stderr.Len() != 0 {
			t.Fatalf("result %q, error %v, stderr %q", raw, err, &stderr)
		}
		return got
	}
	t.Run("rules", func(t *testing.T) {
		got := runCheck(t, beforeCover, afterCover, "2", 3)
		var want []string
		for _, tc := range cases {
			if tc.violation {
				want = append(want, "services/fixture/"+tc.name+".go")
			}
		}
		slices.Sort(want)
		var actual []string
		for _, v := range got.Violations {
			if v.StartLine != 5 || v.EndLine < v.StartLine {
				t.Errorf("wrong block location: %+v", v)
			}
			actual = append(actual, v.File)
		}
		if !got.Complete || got.CheckedBlocks == nil || *got.CheckedBlocks != len(cases)-1 ||
			!slices.Equal(actual, want) || got.Truncated {
			t.Fatalf("result %+v, violations %v, want files %v", got, actual, want)
		}
	})
	t.Run("incomplete after", func(t *testing.T) {
		got := runCheck(t, beforeCover, t.TempDir(), "2", 3)
		if got.Complete || got.CheckedBlocks != nil || got.Violations == nil || len(got.Violations) != 0 {
			t.Fatalf("incomplete result %+v", got)
		}
	})
	t.Run("incomplete before", func(t *testing.T) {
		runCheck(t, beforeCover, afterCover, "3", 2)
	})
	t.Run("unreadable coverage", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink(afterCover, filepath.Join(dir, "covmeta."+strings.Repeat("0", 32))); err != nil {
			t.Fatal(err)
		}
		runCheck(t, beforeCover, dir, "2", 2)
	})
	t.Run("malformed coverage", func(t *testing.T) {
		dir := t.TempDir()
		hash := strings.Repeat("0", 32)
		writeFile(t, dir, "covmeta."+hash, "private coverage metadata")
		writeFile(t, dir, "covcounters."+hash+".1.2", "private coverage counters")
		runCheck(t, beforeCover, dir, "1", 2)
	})
	t.Run("unchanged tree", func(t *testing.T) {
		entries, err := os.ReadDir(filepath.Join(after, "services/fixture"))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			file := "services/fixture/" + entry.Name()
			data, err := os.ReadFile(filepath.Join(base, file))
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, after, file, string(data))
		}
		got := runCheck(t, beforeCover, beforeCover, "2", 0)
		if !got.Complete || got.CheckedBlocks == nil || *got.CheckedBlocks != 0 || got.Violations == nil {
			t.Fatalf("unexpected result %+v", got)
		}
	})
}

func writeFile(t *testing.T, root, name, data string) {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildCoverage(t *testing.T, tree string, starts int) string {
	t.Helper()
	scratch, coverage := t.TempDir(), t.TempDir()
	binary := filepath.Join(scratch, "emulator")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-cover", "-coverpkg=./...", "-o", binary, ".")
	cmd.Dir = tree
	cmd.Env = append(cmd.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, output)
	}
	for range starts {
		cmd := exec.CommandContext(t.Context(), binary)
		cmd.Env = append(cmd.Environ(), "GOCOVERDIR="+coverage)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("run fixture: %v\n%s", err, output)
		}
	}
	return coverage
}

func TestProfileAndBlockColumns(t *testing.T) {
	const file = "services/x/y.go"
	rows := "mode: count\n" + fixtureModule + "/" + file + ":2.3,4.4 1 2\n" +
		fixtureModule + "/" + file + ":2.3,4.4 1 5\n"
	profile, err := parseProfile(strings.NewReader(rows), fixtureModule)
	if err != nil || len(profile[file]) != 1 || profile[file][0].count != 7 {
		t.Fatalf("profile = %v, error %v", profile, err)
	}
	pkg := newSourcePackage()
	pkg.sources = []sourceFile{{file, []byte("package fixture\nfunc f(b bool) {\n if b &&\n  true { return }\n}\n")}}
	if err := pkg.parse(); err != nil {
		t.Fatal(err)
	}
	source := pkg.parsed[file]
	added := source.addedCode([]lineRange{{4, 5}})
	start, end, ok := source.bounds(blockRange{position{4, 3}, position{4, 7}})
	if !ok || !source.overlapsCode(added, start, end) || source.allowed(pkg, fixtureModule, nil, added, start, end) {
		t.Fatal("an added expression inside a block with no statement start must be rejected")
	}
	if source.overlapsCode(added, end, end+1) || source.overlapsCode(added, token.Pos(1), start) {
		t.Fatal("added text outside the block's columns was counted")
	}
}

func TestNewHandlerFilesAndTruncation(t *testing.T) {
	baseDir, afterDir := t.TempDir(), t.TempDir()
	base, err := os.OpenRoot(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	after, err := os.OpenRoot(afterDir)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()

	profile := make(map[string][]block)
	var source strings.Builder
	source.WriteString("package x\n")
	for i := range coverreport.MaxViolations + 1 {
		fmt.Fprintf(&source, "func cold%d() int { return 7 }\n", i)
	}
	for _, name := range []string{"services/x/handler.go", "services/x/handler.gen.go", "services/x/handler_test.go"} {
		writeFile(t, afterDir, name, source.String())
		for i, line := range strings.Split(strings.TrimSuffix(source.String(), "\n"), "\n")[1:] {
			start := strings.IndexByte(line, '{') + 1
			profile[name] = append(profile[name], block{blockRange{position{i + 2, start}, position{i + 2, len(line) + 1}}, 0})
		}
	}
	result := coverreport.Result{Complete: true, CheckedBlocks: new(0)}
	if err := checkSources(t.TempDir(), base, after, fixtureModule, profile, &result); err != nil {
		t.Fatal(err)
	}
	if *result.CheckedBlocks != coverreport.MaxViolations+1 || !result.Truncated ||
		len(result.Violations) != coverreport.MaxViolations {
		t.Fatalf("checked %d, truncated %t, violations %d", *result.CheckedBlocks, result.Truncated, len(result.Violations))
	}
	for i, v := range result.Violations {
		if v != (coverreport.Violation{File: "services/x/handler.go", StartLine: i + 2, EndLine: i + 2}) {
			t.Fatalf("violation %d = %+v", i, v)
		}
	}
}
