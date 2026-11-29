package gcprest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type staticToken string

func (t staticToken) Token(context.Context) (string, error) { return string(t), nil }

func TestWriteReconcilePoint(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 123, time.UTC)
	for _, status := range []int{200, 403, 302} {
		client := New(&http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodPost || req.URL.String() != "https://monitoring.googleapis.com/v3/projects/test-project/timeSeries" ||
				req.Header.Get("Authorization") != "Bearer synthetic" || req.Header.Get("Content-Type") != "application/json" {
				t.Fatal("unexpected monitoring request")
			}
			var got, want any
			if json.NewDecoder(req.Body).Decode(&got) != nil || json.Unmarshal([]byte(`{
				"timeSeries": [{
					"metric": {"type": "custom.googleapis.com/factory/reconcile_run", "labels": {"status": "mismatch"}},
					"resource": {"type": "global", "labels": {"project_id": "test-project"}},
					"metricKind": "GAUGE",
					"valueType": "INT64",
					"points": [{"interval": {"endTime": "2026-12-01T00:00:00.000000123Z"}, "value": {"int64Value": "1"}}]
				}]
			}`), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("wrong monitoring payload: %#v", got)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://example.invalid/"}},
				Body: io.NopCloser(strings.NewReader(`{"error":{"message":"test-project synthetic"}}`))}, nil
		})}, staticToken("synthetic"))
		err := client.WriteReconcilePoint(t.Context(), "test-project", "mismatch", now)
		if status == 200 && err != nil {
			t.Fatal(err)
		}
		if status != 200 {
			httpErr, ok := errors.AsType[*HTTPError](err)
			if !ok || httpErr.StatusCode != status || strings.Contains(err.Error(), "test-project") || strings.Contains(err.Error(), "synthetic") {
				t.Fatalf("unsafe or wrong monitoring error: %v", err)
			}
		}
	}
}
