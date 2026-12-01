package policy

import (
	"strings"
	"testing"
)

const compareFixture = `product: {repository: example/product, module: example.com/product}
toolchain:
  go:
    version: go1.26.0
    filename: go1.26.0.linux-amd64.tar.gz
    url: https://example.com/go.tar.gz
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    size_bytes: 1
egress:
  test: {allowed_hosts: [example.com]}
roles:
  test: {agent: test, model: test, prompt: prompt.md, budget: {llm_usd_cents: 1, minutes: 1}}
`

func TestComparePolicy(t *testing.T) {
	const (
		timestamp = "{message: google.cloud.secretmanager.v1.Secret, field: create_time, kind: time}"
		value     = "{message: google.iam.v1.Policy, field: etag, kind: value}"
	)
	for _, tc := range []struct {
		name  string
		rules []string
		want  string
	}{
		{"optional", nil, ""},
		{"timestamp, string, bytes", []string{timestamp, value,
			"{message: google.cloud.secretmanager.v1.Secret, field: etag, kind: value}"}, ""},
		{"unknown message", []string{strings.Replace(value, "Policy", "Invalid", 1)}, "unknown message"},
		{"unknown field", []string{strings.Replace(value, "etag", "missing", 1)}, "unknown field"},
		{"kind", []string{strings.Replace(value, "kind: value", "kind: invalid", 1)}, "unknown kind"},
		{"time requires timestamp", []string{strings.Replace(value, "kind: value", "kind: time", 1)}, "Timestamp"},
		{"value requires scalar", []string{strings.Replace(timestamp, "kind: time", "kind: value", 1)}, "scalar string or bytes"},
		{"value rejects maps", []string{strings.Replace(strings.Replace(timestamp, "create_time", "labels", 1), "kind: time", "kind: value", 1)}, "scalar string or bytes"},
		{"value rejects lists", []string{"{message: google.iam.v1.Binding, field: members, kind: value}"}, "scalar string or bytes"},
		{"duplicate", []string{value, value}, "duplicate field"},
		{"unknown key", []string{strings.Replace(value, "kind: value", "kind: value, extra: true", 1)}, "field extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := compareFixture
			if tc.rules != nil {
				input += "compare:\n  opaque:\n    - " + strings.Join(tc.rules, "\n    - ") + "\n"
			}
			p, err := Decode(strings.NewReader(input))
			switch {
			case tc.want != "":
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Decode = %v, want %q", err, tc.want)
				}
			case err != nil:
				t.Fatal(err)
			case tc.rules == nil:
				if p.Compare != nil {
					t.Fatalf("expected no comparison rules, got %+v", p.Compare)
				}
			default:
				if p.Compare == nil || len(p.Compare.Opaque) != len(tc.rules) {
					t.Fatalf("comparison rules = %+v", p.Compare)
				}
			}
		})
	}
}
