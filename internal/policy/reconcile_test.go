package policy

import (
	"os"
	"strings"
	"testing"
)

func TestReconcilePolicy(t *testing.T) {
	data, err := os.ReadFile("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	cfg, err := Decode(strings.NewReader(source))
	if err != nil || cfg.Reconcile == nil || cfg.Reconcile.AnchorCommit != strings.Repeat("0", 40) ||
		!cfg.Reconcile.MatchesPath("services/secret/store.go") || cfg.Reconcile.MatchesPath("services/secret/internal/store.go") {
		t.Fatalf("reconcile policy = %+v, error = %v", cfg.Reconcile, err)
	}
	start, end := strings.Index(source, "reconcile:"), strings.Index(source, "external:\n")
	cfg, err = Decode(strings.NewReader(source[:start] + source[end:]))
	if err != nil || cfg.Reconcile != nil {
		t.Fatalf("optional reconcile block = %+v, error = %v", cfg.Reconcile, err)
	}

	for _, tc := range []struct{ old, replacement, want string }{
		{"anchor_commit: " + strings.Repeat("0", 40), "anchor_commit: abc", "40 hex"},
		{"anchor_commit: " + strings.Repeat("0", 40), "anchor_commit: " + strings.Repeat("Z", 40), "40 hex"},
		{"runs_since: 2026-11-30T00:00:00Z", "runs_since: 2026-11-30T0:00:00Z", "RFC3339"},
		{"runs_since: 2026-11-30T00:00:00Z", "runs_since: 2026-02-30T00:00:00Z", "RFC3339"},
		{"runs_since: 2026-11-30T00:00:00Z", "runs_since: 2026-11-30T00:00:00+24:00", "RFC3339"},
		{"factory_paths: [\"services/*/*.go\"]", "factory_paths: []", "non-empty"},
		{"factory_paths: [\"services/*/*.go\"]", "factory_paths: [../bad]", "invalid path pattern"},
		{"factory-p0.yml: work", "factory-p0.yml: invalid", "audit stages"},
		{"factory-p0.yml: work", "nested/factory-p0.yml: work", "workflow file names"},
		{"workflows:\n    factory-p0.yml: work\n    factory-p0-check.yml: check\n    factory-p0-external.yml: external\n    factory-reconcile.yml: reconcile", "workflows: {}", "non-empty"},
		{"session_grace_minutes: 10", "session_grace_minutes: 0", "between 1 and 1000"},
		{"session_grace_minutes: 10", "session_grace_minutes: 1.5", "integers"},
		{"session_grace_minutes: 10", "session_grace_minutes: \"10\"", "integers"},
		{"consecutive_failures: 3", "consecutive_failures: 1001", "between 1 and 1000"},
		{"consecutive_failures: 3", "consecutive_failures: -1", "between 1 and 1000"},
		{"consecutive_failures: 3", "", "between 1 and 1000"},
		{"consecutive_failures: 3", "consecutive_failures: 3\n  extra: 1", "field extra"},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			_, err := Decode(strings.NewReader(strings.Replace(source, tc.old, tc.replacement, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q error, got %v", tc.want, err)
			}
		})
	}
}
