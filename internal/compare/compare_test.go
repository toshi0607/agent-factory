package compare

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
)

const service = "google.cloud.secretmanager.v1.SecretManagerService"

func response(method, data string) recording.Step {
	return recording.Step{RPC: service + "/" + method, Response: json.RawMessage(data)}
}

func failed(code, message string, detail ...string) recording.Step {
	e := &recording.RPCError{Code: code, Message: message}
	for _, data := range detail {
		e.Details = append(e.Details, json.RawMessage(data))
	}
	return recording.Step{RPC: service + "/GetSecret", Error: e}
}

func TestDeliveries(t *testing.T) {
	rules := &policy.Compare{Opaque: []policy.OpaqueField{{Message: "factory.harness.v1.DeliveryHeaders", Field: "generated_task_name", Kind: "value"}}}
	step := func(headers string) recording.Step {
		return recording.Step{RPC: harness.AwaitDeliveries, Response: json.RawMessage(`{"deliveries":[{"label":"a","method":"POST","headers":{` + headers + `}}]}`)}
	}
	for _, tc := range []struct{ name, a, b, path string }{
		{"generated task ID", `"generatedTaskName":"1"`, `"generatedTaskName":"2"`, ""},
		{"task name", `"taskName":"r0-a"`, `"taskName":"r0-b"`, "deliveries[0].headers.task_name"},
		{"retry count", `"taskRetryCount":"0"`, `"taskRetryCount":"1"`, "deliveries[0].headers.task_retry_count"},
		{"header names", `"names":["user-agent"]`, `"names":["x-cloudtasks-tasketa"]`, "deliveries[0].headers.names[0]"},
	} {
		diffs := NewSession(rules).Step(step(tc.a), step(tc.b))
		if (tc.path == "") != (len(diffs) == 0) || len(diffs) > 0 && diffs[0].Path != tc.path {
			t.Errorf("%s: %+v", tc.name, diffs)
		}
	}
}

func TestDiffKinds(t *testing.T) {
	const detailA = `{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"A"}`
	const detailB = `{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"B"}`
	get := func(data string) recording.Step { return response("GetSecret", data) }
	list := func(data string) recording.Step { return response("ListSecrets", data) }
	skip := recording.Step{Skipped: "unresolved: PROJECT"}
	for _, tc := range []struct {
		name, path, kind string
		a, b             recording.Step
	}{
		{"error vs response", "", "outcome", failed("NOT_FOUND", ""), get("{}")},
		{"error code", "", "outcome", failed("NOT_FOUND", ""), failed("ABORTED", "")},
		{"skipped vs response", "", "outcome", skip, get("{}")},
		{"skipped vs error", "", "outcome", skip, failed("ABORTED", "")},
		{"both skipped", "", "", skip, recording.Step{Skipped: "unresolved: RUN"}},
		{"message", "", "error-message", failed("NOT_FOUND", "missing"), failed("NOT_FOUND", "absent")},
		{"details", "", "error-details", failed("NOT_FOUND", "", detailA), failed("NOT_FOUND", "", detailB)},
		{"nested mismatch", "replication.automatic.customer_managed_encryption.kms_key_name", "field-mismatch",
			get(`{"replication":{"automatic":{"customerManagedEncryption":{"kmsKeyName":"a"}}}}`),
			get(`{"replication":{"automatic":{"customer_managed_encryption":{"kms_key_name":"b"}}}}`)},
		{"presence missing on oneof", "expire_time", "field-missing", get(`{"expireTime":"1970-01-01T00:00:00Z"}`), get("{}")},
		{"presence extra at optional zero", "payload.data_crc32c", "field-extra",
			response("AccessSecretVersion", `{"payload":{}}`), response("AccessSecretVersion", `{"payload":{"dataCrc32c":"0"}}`)},
		{"map extra", `labels["k"]`, "field-extra", get("{}"), get(`{"labels":{"k":"v"}}`)},
		{"map mismatch", `labels["k"]`, "field-mismatch", get(`{"labels":{"k":"a"}}`), get(`{"labels":{"k":"b"}}`)},
		{"list missing", "secrets[0]", "field-missing", list(`{"secrets":[{"name":"a"}]}`), list("{}")},
		{"list mismatch", "secrets[1].name", "field-mismatch",
			list(`{"secrets":[{"name":"a"},{"name":"b"}]}`), list(`{"secrets":[{"name":"a"},{"name":"a"}]}`)},
		{"list order with duplicates", "secrets", "order",
			list(`{"secrets":[{"name":"a"},{"name":"a"},{"name":"b"}]}`),
			list(`{"secrets":[{"name":"b"},{"name":"a"},{"name":"a"}]}`)},
		{"exact by default", "etag", "field-mismatch", get(`{"etag":"a"}`), get(`{"etag":"b"}`)},
		{"protojson spellings", "", "", list(`{"nextPageToken":"p","secrets":[]}`), list(`{"next_page_token":"p"}`)},
		{"absent equals absent", "", "", get("{}"), get("{}")},
		{"canonical Any", "", "", failed("NOT_FOUND", "", `{
			"@type":"type.googleapis.com/google.rpc.ErrorInfo","metadata":{"b":"2","a":"1"}}`),
			failed("NOT_FOUND", "", `{"metadata":{"a":"1","b":"2"},"@type":"type.googleapis.com/google.rpc.ErrorInfo"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diffs := NewSession(nil).Step(tc.a, tc.b)
			if tc.kind == "" {
				if len(diffs) != 0 {
					t.Fatalf("unexpected diffs: %+v", diffs)
				}
			} else if len(diffs) != 1 || diffs[0].Path != tc.path || diffs[0].Kind != tc.kind {
				t.Fatalf("diffs = %+v, want %s at %q", diffs, tc.kind, tc.path)
			}
		})
	}
}

func TestOpaqueBijection(t *testing.T) {
	rules := &policy.Compare{Opaque: []policy.OpaqueField{
		{Message: "google.cloud.secretmanager.v1.Secret", Field: "etag", Kind: "value"},
		{Message: "google.cloud.secretmanager.v1.ListSecretsResponse", Field: "next_page_token", Kind: "value"},
		{Message: "google.iam.v1.Policy", Field: "etag", Kind: "value"},
	}}
	session := NewSession(rules)
	for _, tc := range []struct {
		name, method, a, b, kind, path string
	}{
		{"first pair", "GetSecret", `{"etag":"a"}`, `{"etag":"x"}`, "", ""},
		{"repeat across steps and fields", "ListSecrets", `{"nextPageToken":"a"}`, `{"nextPageToken":"x"}`, "", ""},
		{"repeat across bytes", "GetIamPolicy", `{"etag":"YQ=="}`, `{"etag":"eA=="}`, "", ""},
		{"changed repeat", "GetSecret", `{"etag":"a"}`, `{"etag":"y"}`, "opaque", "etag"},
		{"collision", "GetSecret", `{"etag":"b"}`, `{"etag":"x"}`, "opaque", "etag"},
		{"fresh pair", "GetSecret", `{"etag":"b"}`, `{"etag":"y"}`, "", ""},
		{"opaque presence", "GetSecret", `{"etag":"a"}`, "{}", "field-missing", "etag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diffs := session.Step(response(tc.method, tc.a), response(tc.method, tc.b))
			if tc.kind == "" && len(diffs) == 0 {
				return
			}
			if len(diffs) != 1 || diffs[0].Kind != tc.kind || diffs[0].Path != tc.path {
				t.Fatalf("diffs = %+v, want %s at %q", diffs, tc.kind, tc.path)
			}
		})
	}
}

func TestTimeOrder(t *testing.T) {
	rules := &policy.Compare{Opaque: []policy.OpaqueField{
		{Message: "google.cloud.secretmanager.v1.Secret", Field: "create_time", Kind: "time"},
		{Message: "google.cloud.secretmanager.v1.SecretVersion", Field: "create_time", Kind: "time"},
	}}
	s := NewSession(rules)
	pair := func(method, baseline, candidate string) []Diff {
		return s.Step(response(method, `{"createTime":"`+baseline+`"}`), response(method, `{"createTime":"`+candidate+`"}`))
	}
	for _, tc := range []struct {
		name, method, baseline, candidate string
		mismatch                          bool
	}{
		{"first", "GetSecret", "2026-01-01T00:00:00.000000001Z", "2030-01-01T00:00:04.000000001Z", false},
		{"later", "GetSecretVersion", "2026-01-01T00:00:00.000000003Z", "2030-01-01T00:00:04.000000003Z", false},
		{"repeat as another offset", "GetSecret", "2026-01-01T00:00:00.000000003Z", "2030-01-01T03:00:04.000000003+03:00", false},
		{"reverse against earlier pair", "GetSecret", "2026-01-01T00:00:00.000000002Z", "2030-01-01T00:00:04Z", true},
		{"in between", "GetSecretVersion", "2026-01-01T00:00:00.000000002Z", "2030-01-01T00:00:04.000000002Z", false},
		{"candidate tie", "GetSecretVersion", "2026-01-01T00:00:01Z", "2030-01-01T00:00:04.000000003Z", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diffs := pair(tc.method, tc.baseline, tc.candidate)
			if !tc.mismatch && len(diffs) == 0 {
				return
			}
			if !tc.mismatch || len(diffs) != 1 || diffs[0].Kind != "opaque" || diffs[0].Path != "create_time" {
				t.Fatalf("time diffs = %+v, want mismatch %v", diffs, tc.mismatch)
			}
		})
	}
}

func TestDiffOrderAndIgnoredRequests(t *testing.T) {
	a := response("GetSecret", `{"name":"a","labels":{"b":"b","a":"a"}}`)
	b := response("GetSecret", `{"name":"b","labels":{"c":"c"}}`)
	a.Request, b.Request = json.RawMessage(`{"name":"a"}`), json.RawMessage(`{"name":"b"}`)
	want := []string{`labels["a"]`, `labels["b"]`, `labels["c"]`, "name"}
	for range 10 {
		diffs := NewSession(nil).Step(a, b)
		paths := make([]string, len(diffs))
		for i, d := range diffs {
			paths[i] = d.Path
		}
		if !slices.Equal(paths, want) {
			t.Fatalf("paths = %v, want %v", paths, want)
		}
	}
}
