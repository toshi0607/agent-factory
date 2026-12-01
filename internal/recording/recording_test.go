package recording

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
)

var testHeader = Header{
	Scenario: "secretmanager/example-case", ScenarioSHA256: strings.Repeat("a", 64),
	RecordedAt: time.Date(2026, 12, 2, 12, 30, 0, 0, time.UTC), Pass: 1,
	Modules: map[string]string{"cloud.google.com/go/secretmanager": "v1.24.0", "cloud.google.com/go/iam": "v1.14.0"},
}

const service = "google.cloud.secretmanager.v1.SecretManagerService"

func TestRoundTrip(t *testing.T) {
	var out bytes.Buffer
	writer, err := NewWriter(&out, testHeader)
	if err != nil {
		t.Fatal(err)
	}
	request := json.RawMessage(` { "name": "projects/example-project/secrets/runtest-example-case-a" } `)
	steps := []Step{
		{ID: "get", RPC: service + "/GetSecret", Request: request,
			Response: json.RawMessage(`{"name":"example", "labels":{"z":"last","a":"first"}}`)},
		{ID: "skip", RPC: service + "/DeleteSecret", Skipped: "unresolved: steps.get.response.etag"},
		{ID: "delete", RPC: service + "/DeleteSecret", Cleanup: true, Request: request,
			Error: &RPCError{Code: "NOT_FOUND", Message: "secret absent", Details: []json.RawMessage{
				json.RawMessage(`{ "reason": "NOT_FOUND", "@type": "type.googleapis.com/google.rpc.ErrorInfo" }`),
			}}},
	}
	for _, step := range steps {
		if err := writer.WriteStep(step); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 4 || !strings.Contains(lines[1], `"response":{"labels":{"a":"first","z":"last"},"name":"example"}`) ||
		!strings.Contains(lines[3], `"cleanup":true`) || strings.Contains(lines[1], `"cleanup"`) {
		t.Fatalf("unexpected JSON Lines: %s", &out)
	}
	reader, err := NewReader(&out)
	if err != nil || reader.Header.ScenarioSHA256 != testHeader.ScenarioSHA256 || !reader.Header.RecordedAt.Equal(testHeader.RecordedAt) {
		t.Fatalf("reader = %+v, %v", reader, err)
	}
	for _, want := range steps {
		got, err := reader.Next()
		if err != nil || got.ID != want.ID || got.RPC != want.RPC || got.Cleanup != want.Cleanup || got.Skipped != want.Skipped {
			t.Fatalf("step = %+v, %v, want %+v", got, err, want)
		}
		if (got.Error == nil) != (want.Error == nil) ||
			(got.Error != nil && (got.Error.Code != want.Error.Code || len(got.Error.Details) != 1)) {
			t.Fatalf("error = %+v, want %+v", got.Error, want.Error)
		}
	}
	if _, err := reader.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("final Next: %v", err)
	}
}

func TestMarshalProtoCanonical(t *testing.T) {
	msg := &smpb.Secret{Name: "example", Labels: map[string]string{"z": "last", "a": "first"}}
	for range 10 {
		data, err := MarshalProto(msg)
		if err != nil || string(data) != `{"labels":{"a":"first","z":"last"},"name":"example"}` {
			t.Fatalf("MarshalProto = %s, %v", data, err)
		}
	}
}

func TestReaderStrict(t *testing.T) {
	header, err := json.Marshal(testHeader)
	if err != nil {
		t.Fatal(err)
	}
	prefix := `{"id":"get","rpc":"` + service + `/GetSecret"`
	for _, tc := range []struct {
		name, line, want string
	}{
		{"header field", strings.Replace(string(header), "{", `{"extra":0,`, 1), "unknown field"},
		{"header pass", strings.Replace(string(header), `"pass":1`, `"pass":3`, 1), "pass must"},
		{"header offset", strings.Replace(string(header), "T12:30:00Z", "T12:30:00+09:00", 1), "UTC"},
		{"step field", prefix + `,"extra":0,"request":{},"response":{}}`, "unknown field"},
		{"request protojson", prefix + `,"request":{"extra":0},"response":{}}`, "unknown field"},
		{"response protojson", prefix + `,"request":{},"response":{"extra":0}}`, "unknown field"},
		{"error field", prefix + `,"request":{},"error":{"code":"NOT_FOUND","message":"","details":[],"extra":0}}`, "unknown field"},
		{"any field", prefix + `,"request":{},"error":{"code":"NOT_FOUND","message":"","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","extra":1}]}}`, "unknown field"},
		{"outcome collision", prefix + `,"request":{},"response":{},"error":{"code":"NOT_FOUND","message":"","details":[]}}`, "mutually exclusive"},
		{"skip collision", prefix + `,"request":{},"skipped":"unresolved: var"}`, "no request"},
		{"absent request", prefix + `,"response":{}}`, "request"},
		{"null request", prefix + `,"request":null,"response":{}}`, "request"},
		{"bad status code", prefix + `,"request":{},"error":{"code":"OK","message":"","details":[]}}`, "invalid error code"},
		{"two values", prefix + `,"request":{},"response":{}} {}`, "one JSON value"},
		{"blank line", " ", "line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.line
			if !strings.HasPrefix(tc.name, "header") {
				input = string(header) + "\n" + input
			}
			reader, err := NewReader(strings.NewReader(input))
			if err == nil {
				_, err = reader.Next()
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRedactor(t *testing.T) {
	r := NewRedactor(map[string]string{
		"private-example": ExampleProject,
		"999999999999":    ExampleProjectNumber,
		"member@private-example.iam.gserviceaccount.com":  ExampleTestMember,
		"account@private-example.iam.gserviceaccount.com": ExampleRecorder,
	})
	line := []byte(`{"private-example":[{"project":"projects/PRIVATE-EXAMPLE","number":"999999999999","members":["serviceAccount:Member@private-example.iam.gserviceaccount.com","account@private-example.iam.gserviceaccount.com"]}]}`)
	if !r.Residual(line) || !r.Residual([]byte(`{"escaped":"private\u002dexample"}`)) {
		t.Fatal("residual did not find original identifiers")
	}
	got, err := r.Redact(line)
	if err != nil || r.Residual(got) {
		t.Fatalf("Redact = %s, %v", got, err)
	}
	for _, want := range []string{ExampleProject, ExampleProjectNumber, ExampleTestMember, ExampleRecorder} {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	collision := NewRedactor(map[string]string{"old": "new"})
	if _, err := collision.Redact([]byte(`{"old":1,"new":2}`)); err == nil {
		t.Fatal("redaction hid a colliding key")
	}

	remaining := NewRedactor(map[string]string{"token": "TOKEN-a"})
	line, err = remaining.Redact([]byte(`{"value":"token"}`))
	if err != nil || !remaining.Residual(line) {
		t.Fatalf("residual should find the original inside its replacement: %s, %v", line, err)
	}
	if bytes.ContainsRune(line, '\n') {
		t.Fatalf("expected one line without a newline: %q", line)
	}
}
