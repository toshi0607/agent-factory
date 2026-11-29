package factorystate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
)

const auditName = "audit/2026-11/100-1-work.jsonl"

func TestAuditOverwriteProbeResponses(t *testing.T) {
	for _, tc := range []struct {
		status int
		denied bool
		fail   bool
	}{
		{403, true, false},
		{200, false, false},
		{412, false, true},
		{503, false, true},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			f := newFake(t)
			s := f.store(t)
			data := []byte("same bytes\n")
			created, err := s.PutAudit(t.Context(), auditName, data)
			if err != nil || !created {
				t.Fatalf("create = %t, %v", created, err)
			}
			probes := 0
			f.override = func(req *http.Request) *http.Response {
				if req.URL.Host != "storage.googleapis.com" {
					return nil
				}
				probes++
				query := req.URL.Query()
				body, err := io.ReadAll(req.Body)
				if err != nil || req.Method != http.MethodPost ||
					req.URL.Path != "/upload/storage/v1/b/"+testBucket+"/o" ||
					query.Has("ifGenerationMatch") || query.Get("name") != auditName || query.Get("uploadType") != "media" ||
					!bytes.Equal(body, f.objects[auditName].data) {
					t.Fatal("wrong audit probe request")
				}
				return response(tc.status, nil, "")
			}
			denied, err := s.ProbeAuditOverwrite(t.Context(), auditName, data)
			if probes != 1 || denied != tc.denied || (err != nil) != tc.fail {
				t.Fatalf("probe = %t, %v, calls = %d", denied, err, probes)
			}
		})
	}
}

func TestListAndReadAudits(t *testing.T) {
	f := newFake(t)
	s := f.store(t)
	f.objects[auditName] = fakeObject{data: []byte("audit"), generation: 71}
	const nextName = "audit/2026-11/101-1-check.jsonl"
	pages := 0
	f.override = func(req *http.Request) *http.Response {
		if req.URL.Path != "/storage/v1/b/"+testBucket+"/o" {
			return nil
		}
		query := req.URL.Query()
		if req.Method != http.MethodGet || query.Get("prefix") != "audit/2026-11/" ||
			query.Get("fields") != "items(name,size,generation,timeCreated),nextPageToken" {
			t.Fatal("wrong audit list request")
		}
		pages++
		switch query.Get("pageToken") {
		case "":
			return response(200, nil, fmt.Sprintf(`{"items":[{"name":%q,"size":"5","generation":"71","timeCreated":"2026-11-03T04:05:06.789Z"}],"nextPageToken":"page-2"}`, auditName))
		case "page-2":
			return response(200, nil, fmt.Sprintf(`{"items":[{"name":%q,"size":"6","generation":"72","timeCreated":"2026-11-04T00:00:00Z"}]}`, nextName))
		default:
			t.Fatal("wrong audit list cursor")
			return nil
		}
	}
	objects, err := s.ListAudits(t.Context(), "2026-11")
	want := []AuditObject{{auditName, 5, 71, time.Date(2026, 11, 3, 4, 5, 6, 789e6, time.UTC)},
		{nextName, 6, 72, time.Date(2026, 11, 4, 0, 0, 0, 0, time.UTC)}}
	if err != nil || pages != 2 || !slices.Equal(objects, want) {
		t.Fatalf("list = %+v, error = %v, pages %d", objects, err, pages)
	}
	for _, tc := range []struct {
		obj  AuditObject
		want string
		fail bool
	}{
		{want[0], "audit", false},
		{want[1], "", false},
		{AuditObject{auditName, 5, 70, want[0].Created}, "", false},
		{AuditObject{auditName, 6, 71, want[0].Created}, "", false},
		{AuditObject{auditName, auditlog.MaxBytes + 1, 71, want[0].Created}, "", false},
		{AuditObject{"audit/2026-11/bogus", 0, 71, want[0].Created}, "", true},
	} {
		got, err := s.ReadAudit(t.Context(), tc.obj)
		if string(got) != tc.want || (err != nil) != tc.fail {
			t.Fatalf("read %+v = %q, %v", tc.obj, got, err)
		}
	}
	f.objects[auditName] = fakeObject{data: make([]byte, auditlog.MaxBytes+1), generation: 71}
	if got, err := s.ReadAudit(t.Context(), want[0]); got != nil || err != nil {
		t.Fatalf("oversized read = %d bytes, %v", len(got), err)
	}
}

func TestListAuditsRejectsPartialEnumeration(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"repeated cursor", `{"nextPageToken":"same"}`},
		{"too many objects", `{"items":[` + strings.Repeat(`{},`, MaxAuditObjects) + `{}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			s := f.store(t)
			f.override = func(req *http.Request) *http.Response {
				if req.URL.Host != "storage.googleapis.com" {
					return nil
				}
				return response(200, nil, tc.body)
			}
			if got, err := s.ListAudits(t.Context(), "2026-11"); got != nil || err == nil {
				t.Fatalf("list returned %d objects, %v", len(got), err)
			}
		})
	}
}

func TestReconcileHeartbeatReplacesOnlyItsOwnObject(t *testing.T) {
	f := newFake(t)
	s := f.store(t)
	f.objects[auditName] = fakeObject{data: []byte("audit"), generation: 70}
	f.objects[stopObject] = fakeObject{data: []byte("stop"), generation: 71}
	for _, status := range []string{"match", "mismatch", "partial"} {
		if err := s.PutReconcileHeartbeat(t.Context(), f.now, status, "100"); err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		if err := json.Unmarshal(f.objects[heartbeatObject].data, &got); err != nil ||
			got["time"] != "2026-11-28T09:00:00Z" || got["status"] != status || got["run_id"] != "100" {
			t.Fatalf("invalid heartbeat: %v, %v", got, err)
		}
	}
	if len(f.objects) != 3 || f.objects[auditName].generation != 70 || f.objects[stopObject].generation != 71 {
		t.Fatal("heartbeat changed state outside its fixed object")
	}
}
