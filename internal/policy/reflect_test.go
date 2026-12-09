package policy

import (
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func decode(r io.Reader) (Policy, error) { return Decode(r) }

func TestReflectPathPatterns(t *testing.T) {
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"services/*/*.go", "services/secretmanager/state.go", true},
		{"services/*/*.go", "services/secretmanager/nested/state.go", false},
		{"services/*/*.go", "services//state.go", false},
		{"services/*/*.go", "services/SecretManager/state.go", true},
		{"services/*/*.go", "Services/secretmanager/state.go", false},
		{"services/*/*.go", "services/secretmanager/state.GO", false},
		{"foo*bar*baz", "fooxbarbarbaz", true},
		{"foo*bar*bar", "foobar", false},
		{"pre**post", "prexpost", true},
		{"pre**post", "pre/x/post", false},
		{"**/*.gen.go", "root.gen.go", true},
		{"**/*.gen.go", "a/b/file.gen.go", true},
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/c/d/b", true},
		{"a/**/b", "a/b/c", false},
		{"a/**", "a", true},
		{"a/**", "a/b/c", true},
		{"a/**", "ab/c", false},
		{"**", "/a", false},
		{"**", "a/", false},
		{"café/**", "cafe\u0301/path", false},
	} {
		t.Run(tc.pattern+"="+tc.path, func(t *testing.T) {
			if got := MatchPath(tc.pattern, tc.path); got != tc.want {
				t.Fatalf("MatchPath(%q, %q) = %t, want %t", tc.pattern, tc.path, got, tc.want)
			}
		})
	}
}

func TestReflectPolicyValidation(t *testing.T) {
	const targetRefs = "target_refs: [refs/heads/factory-f0, refs/heads/main]"
	data, err := os.ReadFile("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, field, value, reason string }{
		{"empty pattern", "write: [services/*/*.go]", "write: ['']", "write"},
		{"absolute pattern", "write: [services/*/*.go]", "write: [/services/**]", "write"},
		{"dot segment", "write: [services/*/*.go]", "write: [services/./*.go]", "write"},
		{"dot-dot segment", "write: [services/*/*.go]", "write: [services/../*.go]", "write"},
		{"trailing slash", "write: [services/*/*.go]", "write: [services/]", "write"},
		{"double slash", "write: [services/*/*.go]", "write: [services//*.go]", "write"},
		{"question mark", "write: [services/*/*.go]", "write: ['services/?.go']", "write"},
		{"brackets", "write: [services/*/*.go]", "write: ['services/[ab].go']", "write"},
		{"braces", "write: [services/*/*.go]", "write: ['services/{a,b}.go']", "write"},
		{"backslash", "write: [services/*/*.go]", "write: ['services\\*.go']", "write"},
		{"too many patterns", "write: [services/*/*.go]", "write: [" + strings.Join(slices.Repeat([]string{"foo"}, 65), ", ") + "]", "at most 64"},
		{"bad generated", "docs/coverage/**", "docs/?", "reflect.generated"},
		{"bad generated output", "docs/coverage/*.md", "docs/?", "reflect.generated_outputs"},
		{"bad gate output", "issues/open/*.md", "issues/../*.md", "reflect.gate_outputs"},
		{"missing generated outputs", "  generated_outputs:\n    - docs/coverage/*.md\n    - internal/protos/protos.gen.go\n    - services/register.gen.go\n    - services/*/elements.gen.go\n    - services/*/register.gen.go\n    - services/*/snapshot.json\n    - services/*/unimplemented.json\n", "", "reflect.generated_outputs is required"},
		{"bad dependency", "dependency_files: [go.mod,", "dependency_files: ['[',", "reflect.dependency_files"},
		{"bad protected", "- Makefile", "- /Makefile", "reflect.protected"},
		{"missing target", targetRefs, "target_refs: []", "reflect.target_refs is required"},
		{"target pattern", targetRefs, "target_refs: ['refs/heads/*']", "invalid exact ref"},
		{"target shorthand", targetRefs, "target_refs: [factory-f0]", "invalid exact ref"},
		{"target tag", targetRefs, "target_refs: [refs/tags/factory-f0]", "invalid exact ref"},
		{"target remote", targetRefs, "target_refs: [refs/remotes/origin/main]", "invalid exact ref"},
		{"target empty branch", targetRefs, "target_refs: [refs/heads/]", "invalid exact ref"},
		{"target traversal", targetRefs, "target_refs: [refs/heads/../factory-f0]", "invalid exact ref"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(strings.NewReader(strings.Replace(string(data), tc.field, tc.value, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("Decode error = %v, want %q", err, tc.reason)
			}
		})
	}
	withoutWrite := strings.Replace(string(data), "    write: [services/*/*.go]\n", "", 1)
	withoutReflect := strings.Split(withoutWrite, "\nreflect:\n")[0]
	if _, err := Decode(strings.NewReader(withoutReflect)); err != nil {
		t.Fatalf("legacy policy without reflect or write: %v", err)
	}
}

func TestReflectPolicyPermissions(t *testing.T) {
	p, err := Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.RoleMayWrite("probe", "services/pubsub/state.go") || p.RoleMayWrite("fixer-pinned", "services/pubsub/state.go") ||
		!p.RoleMayWrite("fixer", "services/pubsub/state.go") || !p.TargetRefAllowed("refs/heads/factory-f0") ||
		p.TargetRefAllowed("refs/heads/factory-f0/extra") || !p.Protected("Makefile") {
		t.Fatal("unexpected checked-in permissions")
	}
	if !p.TargetRefAllowed("refs/heads/main") || !p.Reflect.DefaultBranchAllowed || len(p.Reflect.TargetRefs) != 2 {
		t.Fatal("expected exactly factory-f0 and main with default-branch pushes enabled")
	}
	if _, ok := p.Roles["fixer-pinned"]; ok {
		t.Error("PoC role fixer-pinned is still configured")
	}
	if _, ok := p.Egress["gomod-pinned"]; ok {
		t.Error("PoC egress group gomod-pinned is still configured")
	}

	p.Reflect.Protected = nil
	p.Roles["fixer"] = Role{Write: []string{"**"}}
	for _, path := range []string{
		".github/workflows/test.yml", "AGENTS.md", "a/b/AGENTS.md", "CLAUDE.md", "a/CLAUDE.md",
		".claude/settings.json", "a/.claude/settings.json", ".codex/config.toml", "a/.codex/config.toml",
		".git/config", ".gitmodules", ".gitattributes", "a/.gitattributes",
		"corpus/fixture/input.json", "issues/open/fixture.md", "issues/closed/fixture.md", "metrics/loop.jsonl",
	} {
		if !p.Protected(path) || p.RoleMayWrite("fixer", path) {
			t.Errorf("built-in protection missing for %q", path)
		}
	}
	for _, path := range []string{"file.gen.go", "docs/coverage/report.md", "snapshot.json", "a/unimplemented.json"} {
		if !p.Generated(path) || p.RoleMayWrite("fixer", path) {
			t.Errorf("generated path writable by role: %q", path)
		}
	}
	for _, path := range []string{"go.mod", "go.sum", "go.work", "go.work.sum", "a/go.mod", "a/b/go.sum", "a/b/go.work", "a/b/go.work.sum"} {
		if !p.DependencyFile(path) || p.RoleMayWrite("fixer", path) {
			t.Errorf("dependency file writable by role: %q", path)
		}
	}
	if p.DependencyFile("a/xgo.mod") || p.Protected("CLAUDE.md.backup") || !p.RoleMayWrite("fixer", "claude.md") {
		t.Fatal("path patterns did not respect case or segment boundaries")
	}
}

func TestGateOutputs(t *testing.T) {
	p, err := Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"issues/open/fixture.md", "issues/closed/fixture.md", "metrics/loop.jsonl"} {
		if !p.GateOutput(path) || !p.Protected(path) {
			t.Errorf("expected a protected gate output: %q", path)
		}
	}
	for _, path := range []string{"issues/open/sub/fixture.md", "issues/closed/fixture.txt", "metrics/extra.jsonl", "corpus/fixture.json"} {
		if p.GateOutput(path) {
			t.Errorf("unexpected gate output: %q", path)
		}
	}
}

func TestGeneratedOutputsAreGenerated(t *testing.T) {
	p, err := Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"docs/coverage/pubsub.md", "internal/protos/protos.gen.go", "services/register.gen.go",
		"services/pubsub/elements.gen.go", "services/pubsub/register.gen.go", "services/pubsub/snapshot.json",
		"services/pubsub/unimplemented.json",
	} {
		if !p.GeneratedOutput(path) || !p.Generated(path) || p.RoleMayWrite("fixer", path) {
			t.Errorf("missing generated coverage for %q", path)
		}
	}
}

func TestTargetRefAllowedRequiresBranch(t *testing.T) {
	p := Policy{Reflect: Reflect{TargetRefs: []string{"refs/tags/v1", "refs/heads/", "refs/heads/nested/branch"}}}
	if p.TargetRefAllowed("refs/tags/v1") || p.TargetRefAllowed("refs/heads/") || !p.TargetRefAllowed("refs/heads/nested/branch") {
		t.Fatal("expected only the full branch ref to be allowed")
	}
}
