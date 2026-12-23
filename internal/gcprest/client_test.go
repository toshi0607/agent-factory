package gcprest

import (
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/recordservice"
)

func TestListResourceNamesLimitsLocationPages(t *testing.T) {
	var queuePages []string
	client := New(&http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
		respond := func(status int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		query := req.URL.Query()
		if !strings.HasSuffix(req.URL.Path, "/locations") {
			queuePages = append(queuePages, query.Get("pageSize"))
			return respond(200, `{"queues":[{"name":"`+strings.TrimPrefix(req.URL.Path, "/v2/")+`/a"}]}`)
		}
		if size, err := strconv.Atoi(query.Get("pageSize")); err != nil || size > 100 {
			return respond(400, `{"error":{"status":"INVALID_ARGUMENT"}}`)
		}
		if query.Get("pageToken") == "" {
			return respond(200, `{"locations":[{"locationId":"region-a"}],"nextPageToken":"next"}`)
		}
		return respond(200, `{"locations":[{"locationId":"region-b"}]}`)
	})}, staticToken("synthetic"))
	got, err := client.ListResourceNames(t.Context(), recordservice.Lookup("cloudtasks"), "test-project", "")
	want := []string{"projects/test-project/locations/region-a/queues/a", "projects/test-project/locations/region-b/queues/a"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("names = %q, %v, want %q", got, err, want)
	}
	if !slices.Equal(queuePages, []string{"250", "250"}) {
		t.Fatalf("queue page sizes = %q", queuePages)
	}
}
