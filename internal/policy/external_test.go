package policy

import (
	"os"
	"strings"
	"testing"
)

func TestOptionalExternalPolicy(t *testing.T) {
	data, err := os.ReadFile("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	before, _, ok := strings.Cut(string(data), "\nexternal:\n")
	if !ok {
		t.Fatal("example policy is missing the external section")
	}
	p, err := Decode(strings.NewReader(before))
	if err != nil || p.External != nil {
		t.Fatalf("policy without external section: external = %+v, err = %v", p.External, err)
	}
	p, err = Decode(strings.NewReader(string(data)))
	if err != nil || p.External == nil {
		t.Fatalf("policy with external section: external = %+v, err = %v", p.External, err)
	}
	if p.External.StopAfterDenials != 40 {
		t.Fatalf("unexpected external denial limit: %d", p.External.StopAfterDenials)
	}
	if p.External.Budgets.MonthlyCalls["sm-write"] != 12_000 || p.External.Budgets.JobCalls["sm-write"] != 20 ||
		p.External.Budgets.RecordJobCalls["sm-write"] != 1_200 || p.External.Budgets.RecordJobCalls["sm-read"] != 1_200 {
		t.Fatalf("unexpected external budgets: %+v", p.External.Budgets)
	}
	for _, category := range []string{"tasks-read", "tasks-write"} {
		job := map[string]int{"tasks-read": 60, "tasks-write": 20}[category]
		if b := p.External.Budgets; b.MonthlyCalls[category] != 6_000 || b.JobCalls[category] != job || b.RecordJobCalls[category] != 1_200 {
			t.Fatalf("unexpected %s budgets: %+v", category, b)
		}
	}
}

func TestInvalidExternalPolicies(t *testing.T) {
	data, err := os.ReadFile("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, old, replacement, want string
	}{
		{"missing denial limit", "  stop_after_denials: 40\n", "", "stop_after_denials"},
		{"zero denial limit", "stop_after_denials: 40", "stop_after_denials: 0", "stop_after_denials"},
		{"negative denial limit", "stop_after_denials: 40", "stop_after_denials: -2", "stop_after_denials"},
		{"fractional denial limit", "stop_after_denials: 40", "stop_after_denials: 40.5", "stop_after_denials"},
		{"string denial limit", "stop_after_denials: 40", "stop_after_denials: '40'", "stop_after_denials"},
		{"unknown external field", "external:\n", "external:\n  unexpected: true\n", "field unexpected"},
		{"unknown budget field", "  budgets:\n", "  budgets:\n    hourly_calls: {}\n", "field hourly_calls"},
		{"unknown method field", "        GetSecret:\n", "        GetSecret:\n          retries: 2\n", "field retries"},
		{"removed forbidden fields key", "        GetSecret:\n", "        GetSecret:\n          forbidden_fields: []\n", "field forbidden_fields"},
		{"unknown rule field", "pattern: project}", "pattern: project, extra: true}", "field extra"},
		{"duplicate method", "        GetSecret:\n", "        GetSecret: {}\n        GetSecret:\n", "already defined"},
		{"unsupported placeholder", "projects/{project}", "projects/{other}", "invalid shape"},
		{"recursive wildcard", "/locations/*", "/locations/**", "invalid shape"},
		{"dot segment", "/locations/*", "/locations/..", "invalid shape"},
		{"reserved list", "    test_members:", "    request:", "reserved CEL variable name"},
		{"reserved receiver", "    test_members:", "    receiver:", "reserved CEL variable name"},
		{"reserved clock", "    test_members:", "    now:", "reserved CEL variable name"},
		{"invalid list identifier", "    test_members:", "    test-members:", "reserved CEL variable name"},
		{"unknown pattern", "pattern: project}", "pattern: unknown}", "resource rule \"parent\" references unknown pattern"},
		{"missing expression", "expr: 'request.parent'", "expr: ' '", "rule \"parent\""},
		{"duplicate rule id", "id: queue-parent", "id: parent", "rule \"parent\" requires a unique id"},
		{"invalid field path", "policy.bindings.members", "policy..members", "unique protobuf field path"},
		{"duplicate field", "policy.bindings.members]", "policy.bindings.members, policy.bindings.members]", "unique protobuf field path"},
		{"interior field wildcard", "policy.bindings.members", "policy.*.members", "unique protobuf field path"},
		{"upstream suffix", "secretmanager.googleapis.com:443", "secretmanager.googleapis.com.example:443", "upstream"},
		{"upstream port", "secretmanager.googleapis.com:443", "secretmanager.googleapis.com:8443", "upstream"},
		{"upstream missing subdomain", "secretmanager.googleapis.com:443", "googleapis.com:443", "upstream"},
		{"upstream bracketed hostname", "secretmanager.googleapis.com:443", "\"[secretmanager.googleapis.com]:443\"", "upstream"},
		{"missing monthly category", "sm-write: 12000, ", "", "requires positive monthly_calls and job_calls"},
		{"missing job category", "sm-write: 20, ", "", "requires positive monthly_calls and job_calls"},
		{"unused monthly category", "sm-write: 12000,", "sm-write: 12000, unused: 1,", "external budget \"unused\""},
		{"unused job category", "sm-write: 20,", "sm-write: 20, unused: 1,", "external job_calls budget \"unused\""},
		{"zero budget", "sm-write: 20,", "sm-write: 0,", "positive integer"},
		{"negative budget", "sm-write: 20,", "sm-write: -1,", "positive integer"},
		{"float budget", "sm-write: 20,", "sm-write: 20.5,", "positive integer"},
		{"quoted budget", "sm-write: 20,", "sm-write: \"20\",", "positive integer"},
		{"unused record category", "record_job_calls: {", "record_job_calls: {unused: 1, ", "record_job_calls <= monthly_calls"},
		{"record exceeds monthly", "record_job_calls: {sm-write: 1200", "record_job_calls: {sm-write: 12001", "record_job_calls <= monthly_calls"},
		{"zero record budget", "record_job_calls: {sm-write: 1200", "record_job_calls: {sm-write: 0", "positive integer"},
		{"job exceeds monthly", "sm-write: 20,", "sm-write: 12001,", "job_calls <= monthly_calls"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			source := strings.Replace(string(data), tt.old, tt.replacement, 1)
			if source == string(data) {
				t.Fatalf("fixture does not contain %q", tt.old)
			}
			_, err := Decode(strings.NewReader(source))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Decode = %v, want %q", err, tt.want)
			}
		})
	}
}
