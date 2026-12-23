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

func TestListLogEntriesReadsRequestQueueName(t *testing.T) {
	const name = "projects/test-project/locations/region-a/queues/a"
	for payload, want := range map[string]string{
		`{"request":{"@type":"type.googleapis.com/google.cloud.tasks.v2.UpdateQueueRequest","queue":{"name":"` + name + `","state":"RUNNING"}}}`: name,
		`{}`:                                  "",
		`{"request":null}`:                    "",
		`{"request":"text"}`:                  "",
		`{"request":["text"]}`:                "",
		`{"request":{"name":"` + name + `"}}`: "",
		`{"request":{"queue":"text"}}`:        "",
		`{"request":{"queue":{"name":1}}}`:    "",
	} {
		client := New(&http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			body := `{"entries":[{"insertId":"1","protoPayload":` + payload + `}]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}, staticToken("synthetic"))
		entries, err := client.ListLogEntries(t.Context(), "test-project", "")
		if err != nil || len(entries) != 1 || entries[0].InsertID != "1" || entries[0].ProtoPayload.Request.QueueName != want {
			t.Errorf("payload %s: entries = %+v, %v, want queue %q", payload, entries, err, want)
		}
	}
}
