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

const fixtureModule = "google.golang.org/grpc"

func TestCovercheckReplay(t *testing.T) {
	cases := []struct {
		name, code string
		violation  bool
	}{
		{"allowed_call", "return emu.Unimplemented(\"GetSecret\")", false},
		{"allowed_base_call", "return Unimplemented(\"GetSecret\")", false},
		{"service_unimplemented", "return emu.Unimplemented(\"GetSecret\")", true},
		{"services_root_unimplemented", "return emu.Unimplemented(\"GetSecret\")", true},
		{"bad_base_argument", "return Unimplemented(fmt.Sprint(p.answer(0)))", true},
		{"allowed_status_error", "return status.Error(grpcCodes.Unimplemented, \"not implemented\")", false},
		{"allowed_status_errorf", "return status.Errorf(grpcCodes.Unimplemented, \"not implemented\")", false},
		{"allowed_status_new", "return status.New(grpcCodes.Unimplemented, \"not implemented\").Err()", false},
		{"allowed_status_unlock", "p.mu.Unlock()\n return status.Error(grpcCodes.Unimplemented, \"not implemented\")", false},
		{"allowed_helper", "return helper(\n p,\n )", false},
		{"allowed_method", "return p.answer(p.value)", false},
		{"allowed_unlock", "p.mu.Unlock()\n p.mu.RUnlock()\n return nil", false},
		{"unlock_argument", "p.Unlock(p.answer(0))\n return nil", true},
		{"runlock_argument", "p.RUnlock(p.answer(0))\n return emu.Unimplemented(\"GetSecret\")", true},
		{"allowed_paren_unlock", "(s.mu).RUnlock()\n return nil", false},
		{"unlock_call_receiver", "p.locker(fmt.Sprint(p.cold(7))).Unlock()\n return nil", true},
		{"allowed_values", "return &result{}", false},
		{"allowed_comment", "// only a comment\n /* still just a comment */\n  return fmt.Errorf(\"unchanged\")", false},
		{"guess", "return fmt.Errorf(\"guess\")", true},
		{"invalid_argument", "return status.Errorf(grpcCodes.InvalidArgument, \"guess\")", true},
		{"local_codes", "return status.Error(codes.Unimplemented, \"guess\")", true},
		{"local_function", "return Unimplemented()", true},
		{"local_method", "return p.Unimplemented()", true},
		{"shadowed_codes", "return status.Error(grpcCodes.Unimplemented, \"guess\")", true},
		{"shadowed_import", "return emu.Unimplemented()", true},
		{"discarded_status", "status.Error(grpcCodes.Unimplemented, \"unused\")\n return fmt.Errorf(\"guess\")", true},
		{"side_effect", "p.value = 1\n return emu.Unimplemented()", true},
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
		writeFixtureModule(t, tree)
		// Present in both trees so only the handler's import changes.
		writeFile(t, tree, "services/b/b.go", "package b\nfunc Unimplemented(string) int { return 7 }\n")
		writeFile(t, tree, "services/root.go", "package services\nfunc Unimplemented(string) int { return 7 }\n")
		writeFile(t, tree, "main.go", `package main
import "google.golang.org/grpc/services/fixture"
func main() { fixture.Replay(false) }
`)
		writeFile(t, tree, "services/fixture/helper.go", `package fixture
import ("sync"; "google.golang.org/grpc/internal/emu")
type handler struct { value int; mu sync.RWMutex }
type other struct{}
type result struct {value int}
type external interface {answer(int) int}
var codes = struct{ Unimplemented int }{}
func Unimplemented(...string) error { return emu.Unimplemented("base") }
func (p *handler) Unimplemented() error { return nil }
func (p *handler) Unlock(v int) { p.value = v }
func (p *handler) RUnlock(v int) { p.value = v }
func (p *handler) locker(string) *sync.RWMutex { return &p.mu }
func (p *handler) cold(v int) int { return v }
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
			condition := "b"
			emuImport := fixtureModule + "/internal/emu"
			switch tc.name {
			case "service_unimplemented":
				if tree == after {
					emuImport = fixtureModule + "/services/b"
				}
			case "services_root_unimplemented":
				if tree == after {
					emuImport = fixtureModule + "/services"
				}
			case "local_function":
				condition = "Unimplemented := p.Unimplemented; b"
				if tree == base {
					code = "_ = Unimplemented; " + code
				}
			case "shadowed_codes":
				condition = "grpcCodes := codes; b"
				if tree == base {
					code = "_ = grpcCodes; " + code
				}
			case "allowed_paren_unlock":
				condition = "s := p; b"
				if tree == base {
					code = "_ = s; " + code
				}
			case "shadowed_import":
				condition = "emu := p; b"
				if tree == base {
					code = "_ = emu; " + code
				}
			}
			writeFile(t, tree, "services/fixture/"+tc.name+".go", `package fixture
import ("fmt"; emu `+fmt.Sprintf("%q", emuImport)+`; "google.golang.org/grpc/status"; grpcCodes "google.golang.org/grpc/codes")
var _, _, _, _ = fmt.Errorf, emu.Unimplemented, status.Error, grpcCodes.Unimplemented
func `+tc.name+`(b bool, p *handler, e external, helper func(*handler) int) any {
 if `+condition+` {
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
	runCheck := func(t *testing.T, before, afterData string, starts string, want int, diagnostic ...string) coverreport.Result {
		t.Helper()
		return runFixtureCheck(t, base, after, before, afterData, starts, want, diagnostic...)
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
		got := runCheck(t, beforeCover, t.TempDir(), "2", 3,
			"covercheck: after coverage incomplete (meta=0 counters=0 starts=2)\n")
		requireIncomplete(t, got)
	})
	t.Run("incomplete before", func(t *testing.T) {
		runCheck(t, beforeCover, afterCover, "3", 2,
			"covercheck: tool error: before coverage incomplete (meta=1 counters=2 starts=3)\n")
	})
	t.Run("unreadable coverage", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink(afterCover, filepath.Join(dir, "covmeta."+strings.Repeat("0", 32))); err != nil {
			t.Fatal(err)
		}
		requireIncomplete(t, runCheck(t, beforeCover, dir, "2", 3))
	})
	t.Run("malformed coverage", func(t *testing.T) {
		dir := t.TempDir()
		hash := strings.Repeat("0", 32)
		writeFile(t, dir, "covmeta."+hash, "private coverage metadata")
		writeFile(t, dir, "covcounters."+hash+".1.2", "private coverage counters")
		t.Run("after", func(t *testing.T) {
			requireIncomplete(t, runCheck(t, beforeCover, dir, "1", 3))
		})
		t.Run("before", func(t *testing.T) {
			runCheck(t, dir, afterCover, "1", 2, "covercheck: tool error: before profile unreadable\n")
		})
	})
	t.Run("orphaned counters", func(t *testing.T) {
		dir := t.TempDir()
		names, err := os.ReadDir(afterCover)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range names {
			if strings.HasPrefix(entry.Name(), "covmeta.") {
				data, err := os.ReadFile(filepath.Join(afterCover, entry.Name()))
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, dir, entry.Name(), string(data))
			}
		}
		writeFile(t, dir, "covcounters."+strings.Repeat("0", 32)+".1.2", "orphaned counter")
		requireIncomplete(t, runCheck(t, beforeCover, dir, "1", 3))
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

func TestUnlock(t *testing.T) {
	const file = "services/fixture/handler.go"
	for _, tc := range []struct {
		name, setup, receiver string
		count                 uint64
		allowed               bool
	}{
		{"unexecuted method", "", "p.local", 0, false},
		{"executed method", "", "p.local", 1, true},
		{"interface method", "", "p.iface", 1, false},
		{"inferred local", "l := slices.Clone(locks)[0]", "l", 0, false},
		{"mutex field", "", "p.mu", 0, true},
		{"rwmutex field", "", "p.rw", 0, true},
		{"pointer field", "", "p.nested.ptr", 0, true},
		{"embedded mutex", "", "p", 0, true},
		{"embedded pointer", "", "p.nested", 0, true},
		{"explicit local", "var l sync.Mutex", "l", 0, true},
		{"explicit parameter", "", "param", 0, true},
		{"imported interface", "", "p.locker", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := newSourcePackage()
			pkg.sources = []sourceFile{{file, []byte(`package fixture
import ("sync"; "slices")
type localLock struct{}
func (*localLock) Unlock() {
 println("unlock")
}
type lock interface{ Unlock() }
type handler struct { sync.Mutex; mu sync.Mutex; rw sync.RWMutex; local localLock; iface lock; locker sync.Locker; nested struct { *sync.Mutex; ptr *sync.RWMutex } }
func handle(p *handler, param *sync.Mutex, locks []localLock) {
 ` + tc.setup + `
 ` + tc.receiver + `.Unlock()
 return
}
`)}}
			if err := pkg.parse(); err != nil {
				t.Fatal(err)
			}
			source := pkg.parsed[file]
			profile := map[string][]block{file: {{blockRange{position{4, 28}, position{6, 2}}, tc.count}}}
			start, end := source.pos.LineStart(11), source.pos.LineStart(13)
			added := source.addedCode([]lineRange{{11, 12}})
			if got := source.allowed(pkg, fixtureModule, profile, added, start, end); got != tc.allowed {
				t.Fatalf("allowed = %t, want %t", got, tc.allowed)
			}
		})
	}
}

func runFixtureCheck(t *testing.T, base, after, beforeCover, afterCover, starts string, want int, diagnostic ...string) coverreport.Result {
	t.Helper()
	out := filepath.Join(t.TempDir(), "result.json")
	var stderr bytes.Buffer
	code := run([]string{"-base", base, "-after", after, "-before-coverdir", beforeCover,
		"-after-coverdir", afterCover, "-starts", starts, "-out", out}, &stderr)
	if code != want {
		t.Fatalf("status %d, want %d, stderr %q", code, want, &stderr)
	}
	if expected := strings.Join(diagnostic, ""); stderr.String() != expected {
		t.Fatalf("stderr = %q, want %q", &stderr, expected)
	}
	raw, err := os.ReadFile(out)
	if want == 2 {
		if !os.IsNotExist(err) {
			t.Fatalf("tool failure wrote result: %v", err)
		}
		return coverreport.Result{}
	}
	var got coverreport.Result
	if err != nil || json.Unmarshal(raw, &got) != nil {
		t.Fatalf("result %q, error %v", raw, err)
	}
	if !got.Complete && string(raw) != "{\"complete\":false,\"violations\":[]}\n" {
		t.Fatalf("wrong incomplete result: %s", raw)
	}
	return got
}

func requireIncomplete(t *testing.T, got coverreport.Result) {
	t.Helper()
	if got.Complete || got.Violations == nil {
		t.Fatalf("wanted incomplete report, got %+v", got)
	}
}

func writeFixtureModule(t *testing.T, tree string) {
	t.Helper()
	writeFile(t, tree, "go.mod", "module "+fixtureModule+"\n\ngo 1.26.0\n")
	writeFile(t, tree, "codes/codes.go", "package codes\nconst (Unimplemented = 12; InvalidArgument = 3)\n")
	writeFile(t, tree, "status/status.go", `package status
import "errors"
type Status struct { message string }
func New(code int, message string) *Status { return &Status{message} }
func (s *Status) Err() error { return errors.New(s.message) }
func Error(code int, message string) error { return New(code, message).Err() }
func Errorf(code int, message string, _ ...any) error { return Error(code, message) }
`)
	writeFile(t, tree, "internal/emu/emu.go", `package emu
import (
 "google.golang.org/grpc/codes"
 "google.golang.org/grpc/status"
)
func Unimplemented(...string) error { return status.Error(codes.Unimplemented, "unimplemented") }
`)
}

func TestLineDirectivesAndMissingBlocks(t *testing.T) {
	base, after := t.TempDir(), t.TempDir()
	const sourceDir = "services/fixture/"
	for _, tree := range []string{base, after} {
		writeFixtureModule(t, tree)
		writeFile(t, tree, "main.go", `package main
import "google.golang.org/grpc/services/fixture"
func main() { fixture.Replay() }
`)
		writeFile(t, tree, sourceDir+"replay.go", "package fixture\nfunc Replay() {}\n")
	}
	writeFile(t, after, sourceDir+"rename.go", "package fixture\n//line other.go:3\nfunc rename() {}\n")
	writeFile(t, after, sourceDir+"reset.go", "package fixture\n/* ordinary */ /*line reset.go:1:1*/ func reset() {}\n")
	writeFile(t, after, sourceDir+"huge.go", "package fixture\n//line huge.go:1000000000\nfunc huge() {}\n")
	writeFile(t, after, sourceDir+"missing.go", "//go:build ignored\n\npackage fixture\nfunc missing() {}\n")
	writeFile(t, base, "services/newservice", "text replaced by a service directory")
	writeFile(t, after, "services/newservice/handler.go", "package newservice\nfunc Unimplemented() {}\n")
	writeFile(t, after, sourceDir+"data.go", "package fixture\nvar data = `//line other.go:4`\n")
	writeFile(t, after, sourceDir+"ordinary.go", "package fixture\n //line other.go:4\n//line no colon\nfunc ordinary() {}\n")
	beforeCover, afterCover := buildCoverage(t, base, 1), buildCoverage(t, after, 1)
	got := runFixtureCheck(t, base, after, beforeCover, afterCover, "1", 3)
	want := []coverreport.Violation{
		{File: sourceDir + "huge.go", StartLine: 2, EndLine: 2},
		{File: sourceDir + "missing.go", StartLine: 1, EndLine: 1},
		{File: sourceDir + "rename.go", StartLine: 2, EndLine: 2},
		{File: sourceDir + "reset.go", StartLine: 2, EndLine: 2},
		{File: "services/newservice/handler.go", StartLine: 1, EndLine: 1},
	}
	if !got.Complete || !slices.Equal(got.Violations, want) {
		t.Fatalf("report %+v, want %v", got, want)
	}
	t.Run("multiline filename", func(t *testing.T) {
		file := sourceDir + "multiline.go"
		writeFile(t, after, file, "package fixture\n/*line first\nsecond.go:3*/\nfunc named() {}\n")
		afterCover := buildCoverage(t, after, 1)
		got := runFixtureCheck(t, base, after, beforeCover, afterCover, "1", 3)
		violation := coverreport.Violation{File: file, StartLine: 2, EndLine: 2}
		if !got.Complete || !slices.Contains(got.Violations, violation) {
			t.Fatalf("report %+v, want violation %v", got, violation)
		}
	})
}

func TestUnrecordedHandlerReturns(t *testing.T) {
	base, after := t.TempDir(), t.TempDir()
	const service = "services/fixture/"
	cases := []struct {
		name, answer string
		violation    bool
	}{
		{"existing_helper", "nil, secretNotFound(parent)", false},
		{"added_helper", "nil, addedSecretNotFound(parent)", false},
		{"unimplemented", "nil, emu.Unimplemented(\"GetSecret\")", false},
		{"unimplemented_nested_call", "nil, emu.Unimplemented(fmt.Sprint(secretNotFound(parent)))", true},
		{"unimplemented_errorf", "nil, status.Errorf(codes.Unimplemented, \"x %s\", parent)", false},
		{"unimplemented_errorf_helper", "nil, status.Errorf(codes.Unimplemented, \"x %s\", secretNotFound(parent))", false},
		{"unimplemented_new_nested_call", "nil, status.New(codes.Unimplemented, fmt.Sprint(parent)).Err()", true},
		{"invalid_argument", "nil, status.Errorf(codes.InvalidArgument, \"bad parent\")", true},
		{"guessed_value", "7, emu.Unimplemented(\"X\")", true},
		{"changed_function", "nil, Unimplemented()", true},
	}
	for _, tree := range []string{base, after} {
		writeFixtureModule(t, tree)
		writeFile(t, tree, "main.go", `package main
import "google.golang.org/grpc/services/fixture"
func main() { fixture.Replay(false) }
`)
		helpers := `package fixture
import "errors"
func secretNotFound(parent string) error { return errors.New(parent) }
`
		if tree == after {
			helpers += "func Unimplemented() error { return nil }\n"
			helpers += "func addedSecretNotFound(parent string) error { return errors.New(parent) }\n"
		} else {
			helpers += "func Unimplemented() error { return errors.New(\"unimplemented\") }\n"
		}
		writeFile(t, tree, service+"helpers.go", helpers)
		replay := "package fixture\nfunc Replay(recorded bool) {\n _ = secretNotFound(\"recorded\")\n"
		if tree == after {
			replay += " _ = addedSecretNotFound(\"recorded\")\n"
		}
		for _, tc := range cases {
			replay += " _, _ = " + tc.name + "(recorded, \"recorded\")\n"
			answer := "nil, nil"
			if tree == after {
				answer = tc.answer
			}
			writeFile(t, tree, service+tc.name+".go", `package fixture
import ("fmt"; "google.golang.org/grpc/internal/emu"; "google.golang.org/grpc/status"; "google.golang.org/grpc/codes")
var _, _, _, _ = fmt.Sprint, emu.Unimplemented, status.Errorf, codes.InvalidArgument
func `+tc.name+`(recorded bool, parent string) (any, error) {
 if recorded {
  return `+answer+`
 }
 return nil, nil
}
`)
		}
		writeFile(t, tree, service+"replay.go", replay+"}\n")
	}
	beforeCover, afterCover := buildCoverage(t, base, 1), buildCoverage(t, after, 1)
	got := runFixtureCheck(t, base, after, beforeCover, afterCover, "1", 3)
	var want []coverreport.Violation
	for _, tc := range cases {
		if tc.violation {
			want = append(want, coverreport.Violation{File: service + tc.name + ".go", StartLine: 5, EndLine: 7})
		}
	}
	slices.SortFunc(want, func(a, b coverreport.Violation) int { return strings.Compare(a.File, b.File) })
	if !got.Complete || !slices.Equal(got.Violations, want) {
		t.Fatalf("report %+v, want %v", got, want)
	}
}

func TestAfterInputFailures(t *testing.T) {
	const source = "services/fixture/handler.go"
	const good = "package fixture\nfunc Handler() {}\n"
	const mode = "mode: set\n"
	validRow := fixtureModule + "/" + source + ":2.16,2.18 1 1\n"
	for _, tc := range []struct {
		name, data, rows string
		unreadable       bool
	}{
		{name: "unreadable source", data: good, rows: validRow, unreadable: true},
		{name: "oversized source", data: strings.Repeat(" ", maxSourceSize+1), rows: validRow},
		{name: "unparsable source", data: good + "func {\n", rows: validRow},
		{name: "unmapped row", data: good, rows: validRow + fixtureModule + "/services/fixture/absent.go:2.1,2.2 1 1\n"},
		{name: "line out of range", data: good, rows: fixtureModule + "/" + source + ":400.1,400.2 1 1\n"},
		{name: "column out of range", data: good, rows: fixtureModule + "/" + source + ":2.16,2.400 1 1\n"},
		{name: "zero coordinate", data: good, rows: fixtureModule + "/" + source + ":0.1,2.17 1 1\n"},
		{name: "malformed row", data: good, rows: "private invalid profile row\n"},
		{name: "unchanged source with bad row", data: good, rows: fixtureModule + "/" + source + ":2.1,1.1 1 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, after := t.TempDir(), t.TempDir()
			for _, tree := range []string{base, after} {
				writeFile(t, tree, "go.mod", "module "+fixtureModule+"\n")
			}
			baseSource := strings.Replace(good, "{}", "{ /* base */ }", 1)
			if tc.name == "unchanged source with bad row" {
				baseSource = good
			}
			writeFile(t, base, source, baseSource)
			writeFile(t, after, source, tc.data)
			if tc.unreadable {
				if err := os.Chmod(filepath.Join(after, source), 0); err != nil {
					t.Fatal(err)
				}
			}
			coverage := stubCoverage(t)
			stubGo(t, `case "$4" in
    */before) printf 'mode: set\n' > "${5#-o=}" ;;
    */after) printf '%s' "$COVERCHECK_TEST_PROFILE" > "${5#-o=}" ;;
    *) exit 1 ;;
esac
`)
			t.Setenv("COVERCHECK_TEST_PROFILE", mode+tc.rows)
			requireIncomplete(t, runFixtureCheck(t, base, after, coverage, coverage, "1", 3))
		})
	}
}

func TestOversizedAfterCoverage(t *testing.T) {
	base, after := t.TempDir(), t.TempDir()
	writeFile(t, base, "go.mod", "module "+fixtureModule+"\n")
	writeFile(t, after, "go.mod", "module "+fixtureModule+"\n")
	beforeCover, afterCover := stubCoverage(t), stubCoverage(t)
	meta := filepath.Join(afterCover, "covmeta."+strings.Repeat("0", 32))
	if err := os.Truncate(meta, coverreport.MaxFileBytes+1); err != nil {
		t.Fatal(err)
	}
	stubGo(t, `printf 'mode: set\n' > "${5#-o=}"`+"\n")
	requireIncomplete(t, runFixtureCheck(t, base, after, beforeCover, afterCover, "1", 3))
}

func TestBeforeToolFailureTakesPrecedence(t *testing.T) {
	base := t.TempDir()
	writeFile(t, base, "go.mod", "module "+fixtureModule+"\n")
	coverage := stubCoverage(t)
	t.Setenv("PATH", t.TempDir())
	runFixtureCheck(t, base, filepath.Join(t.TempDir(), "missing"), coverage, coverage, "1", 2,
		"covercheck: tool error: before profile unreadable\n")
}

func TestToolErrorReasons(t *testing.T) {
	base, after := t.TempDir(), t.TempDir()
	for _, tree := range []string{base, after} {
		writeFile(t, tree, "go.mod", "module "+fixtureModule+"\n")
	}
	coverage := stubCoverage(t)
	missing := filepath.Join(t.TempDir(), "missing")
	afterCover := t.TempDir()
	t.Setenv("COVERCHECK_TEST_ROW", "")
	stubGo(t, `printf 'mode: set\n%s' "$COVERCHECK_TEST_ROW" > "${5#-o=}"`+"\n")
	for _, tc := range []struct{ flag, value, reason string }{
		{"-starts", "private", "invalid arguments"},
		{"-base", missing, "base tree unreadable"},
		{"-before-coverdir", missing, "before coverage invalid"},
		{"-out", filepath.Join(missing, "result.json"), "result not written"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "result.json")
			args := []string{"-base", base, "-after", after, "-before-coverdir", coverage,
				"-after-coverdir", afterCover, "-starts", "1", "-out", out, tc.flag, tc.value}
			var stderr bytes.Buffer
			if code := run(args, &stderr); code != 2 || stderr.String() != "covercheck: tool error: "+tc.reason+"\n" {
				t.Fatalf("status = %d, stderr = %q", code, &stderr)
			}
		})
	}
	t.Run("invalid before block", func(t *testing.T) {
		t.Setenv("COVERCHECK_TEST_ROW", fixtureModule+"/services/fixture/handler.go:0.1,2.2 1 1\n")
		runFixtureCheck(t, base, after, coverage, coverage, "1", 2, "covercheck: tool error: before coverage invalid\n")
	})
}

func TestCoverageToolEnvironment(t *testing.T) {
	base, after := t.TempDir(), t.TempDir()
	for _, tree := range []string{base, after} {
		writeFile(t, tree, "go.mod", "module "+fixtureModule+"\n")
	}
	writeFile(t, after, "go.work", "untrusted workspace\n")
	t.Chdir(after)
	t.Setenv("TMPDIR", after)
	t.Setenv("GOFLAGS", "-toolexec=untrusted")
	t.Setenv("GOTOOLCHAIN", "untrusted")
	t.Setenv("GOWORK", filepath.Join(after, "go.work"))
	t.Setenv("COVERCHECK_TEST_BASE", base)
	t.Setenv("COVERCHECK_TEST_AFTER", after)
	cache := t.TempDir()
	t.Setenv("GOCACHE", cache)
	t.Setenv("COVERCHECK_TEST_CACHE", cache)
	stubGo(t, `set -eu
case "$PWD/" in
    "$COVERCHECK_TEST_BASE/"*|"$COVERCHECK_TEST_AFTER/"*) exit 1 ;;
esac
test "$GOFLAGS" = ""
test "$GOTOOLCHAIN" = local
test "$GOWORK" = off
test "$GOENV" = off
test "$GOCACHE" = "$COVERCHECK_TEST_CACHE"
printf 'mode: set\n' > "${5#-o=}"
`)
	coverage := stubCoverage(t)
	runFixtureCheck(t, base, after, coverage, coverage, "1", 0)
}

func stubCoverage(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	hash := strings.Repeat("0", 32)
	writeFile(t, dir, "covmeta."+hash, "")
	writeFile(t, dir, "covcounters."+hash+".1.2", "")
	return dir
}

func stubGo(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "go", "#!/bin/sh\n"+script)
	if err := os.Chmod(filepath.Join(dir, "go"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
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
	for i := range coverreport.MaxViolations + 2 {
		fmt.Fprintf(&source, "func cold%d() int { return 7 }\n", i)
	}
	for _, name := range []string{"services/x/handler.go", "services/x/handler.gen.go", "services/x/handler_test.go"} {
		writeFile(t, afterDir, name, source.String())
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		for i, line := range strings.Split(strings.TrimSuffix(source.String(), "\n"), "\n")[1:] {
			start := strings.IndexByte(line, '{') + 1
			profile[name] = append(profile[name], block{blockRange{position{i + 2, start}, position{i + 2, len(line) + 1}}, 0})
		}
	}
	writeFile(t, afterDir, "services/y/later.go", "unparsable source after the cap\n")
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

// Truncation on a file's last block must stop before the next file's blocks
// are read; that file's block lies outside its source.
func TestTruncationBetweenFiles(t *testing.T) {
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
	profile := map[string][]block{"services/x/later.go": {{blockRange{position{50, 1}, position{50, 2}}, 0}}}
	source := "package x\n"
	for i := range coverreport.MaxViolations + 1 {
		line := fmt.Sprintf("func cold%d() int { return 7 }", i)
		source += line + "\n"
		at := blockRange{position{i + 2, strings.IndexByte(line, '{') + 1}, position{i + 2, len(line) + 1}}
		profile["services/x/handler.go"] = append(profile["services/x/handler.go"], block{at, 0})
	}
	writeFile(t, afterDir, "services/x/handler.go", source)
	writeFile(t, afterDir, "services/x/later.go", "package x\n")
	result := coverreport.Result{Complete: true, CheckedBlocks: new(0)}
	if err := checkSources(t.TempDir(), base, after, fixtureModule, profile, &result); err != nil || !result.Truncated {
		t.Fatalf("err %v, truncated %t", err, result.Truncated)
	}
}
