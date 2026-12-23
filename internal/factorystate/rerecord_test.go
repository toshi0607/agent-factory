package factorystate

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestDownloadRecordings(t *testing.T) {
	const prefix = "corpus/example/holdout/recordings/pass-1/42-3/"
	const file = "secretmanager/private-case.jsonl"
	const body = "recording bytes\n"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	const complete = `{"scenarios":3,"recorded":1,"abandoned":2,"incomplete":false}`
	for _, tc := range []struct {
		name, object, hash string
		size               *int64
		reads              int
		report             string
		wantError          error
	}{
		{"valid", prefix + file, hash, new(int64(len(body))), 2, complete, nil},
		{"legacy", prefix + file, hash, nil, 2, complete, nil},
		{"wrong hash", prefix + file, strings.Repeat("0", 64), new(int64(len(body))), 2, complete, errFetchRecordings},
		{"wrong size", prefix + file, hash, new(int64(len(body) + 1)), 2, complete, errFetchRecordings},
		{"traversal", prefix + "../" + file, hash, nil, 1, complete, errManifest},
		{"different prefix", "corpus/example/holdout/recordings/pass-1/43-2/" + file, hash, nil, 1, complete, errManifest},
		{"gateway audit", prefix + GatewayAuditObject, hash, nil, 1, complete, errManifest},
		{"evidence", prefix + EvidenceAuditObject, hash, nil, 1, complete, errManifest},
		{"incomplete pass", prefix + file, hash, nil, 1, `{"scenarios":1,"recorded":1,"incomplete":true}`, errIncompletePass},
		{"wrong recorded count", prefix + file, hash, nil, 1, `{"scenarios":3,"recorded":2,"incomplete":false}`, errManifest},
		{"abandoned over the missing count", prefix + file, hash, nil, 1, `{"scenarios":2,"recorded":1,"abandoned":2,"incomplete":false}`, errManifest},
		{"unknown completeness", prefix + file, hash, nil, 1, `{"scenarios":1,"recorded":1}`, errManifest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			manifest, err := json.Marshal(recordingManifest{
				Objects:      []corpusObject{{tc.object, tc.hash, tc.size}},
				GatewayAudit: corpusObject{Name: prefix + GatewayAuditObject, SHA256: hash},
				Report:       json.RawMessage(tc.report),
			})
			if err != nil {
				t.Fatal(err)
			}
			g.objects[prefix+"MANIFEST.json"] = fakeObject{manifest, 1}
			g.objects[prefix+file] = fakeObject{[]byte(body), 2}
			dir := filepath.Join(t.TempDir(), "recordings")
			err = store.DownloadRecordings(t.Context(), "example", "holdout", "1", "42-3", dir)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("download = %v, want %v", err, tc.wantError)
			}
			want := []string{"GET storage.googleapis.com" + strings.TrimPrefix(store.objects.objectURL(prefix+"MANIFEST.json"), storageBase) + "?alt=media"}
			if tc.reads == 2 {
				want = append(want, "GET storage.googleapis.com"+strings.TrimPrefix(store.objects.objectURL(prefix+file), storageBase)+"?alt=media")
			}
			if !slices.Equal(g.requests[3:], want) {
				t.Fatalf("storage requests = %v, want %v", g.requests[3:], want)
			}
			if err == nil {
				got, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || string(got) != body {
					t.Fatalf("recording = %q, %v", got, err)
				}
				if counts, err := ReadPassCounts(dir); err != nil || counts != (PassCounts{3, 2}) {
					t.Fatalf("counts = %+v, %v", counts, err)
				}
				if err := store.DownloadRecordings(t.Context(), "example", "holdout", "1", "42-3", dir); !errors.Is(err, errWriteRecordings) {
					t.Fatalf("existing target accepted: %v", err)
				}
			} else if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial directory remains: %v", err)
			}
		})
	}
}

func TestPublishBaseline(t *testing.T) {
	const prefix = "corpus/example/holdout/baseline/2026-12-09/"
	const file = "secretmanager/private-case.jsonl"
	const body = "recording bytes\n"
	for _, tc := range []struct {
		name, conflict string
		empty          bool
		want           []string
	}{
		{"index last", "", false, []string{file, "INDEX.json"}},
		{"recording exists", file, false, []string{file}},
		{"index exists", "INDEX.json", false, []string{file, "INDEX.json"}},
		{"empty baseline", "", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			dir := t.TempDir()
			if !tc.empty {
				if err := os.Mkdir(filepath.Join(dir, "secretmanager"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.conflict != "" {
				g.objects[prefix+tc.conflict] = fakeObject{[]byte("private existing contents"), 123}
			}
			var creates []string
			g.override = func(req *http.Request) *http.Response {
				if req.URL.Host != "storage.googleapis.com" {
					return nil
				}
				q := req.URL.Query()
				if req.Method != http.MethodPost || q.Get("ifGenerationMatch") != "0" || q.Get("uploadType") != "media" {
					t.Fatal("expected create-only upload")
				}
				name, ok := strings.CutPrefix(q.Get("name"), prefix)
				if !ok {
					t.Fatal("object outside baseline prefix")
				}
				creates = append(creates, name)
				want := "application/json"
				if name != "INDEX.json" {
					want = "application/x-ndjson"
				}
				if req.Header.Get("Content-Type") != want {
					t.Fatal("invalid upload type")
				}
				req.Header.Set("Content-Type", "application/json")
				return nil
			}
			err := store.PublishBaseline(t.Context(), "example", "2026-12-09", dir)
			if !slices.Equal(creates, tc.want) {
				t.Fatalf("creates = %q, want %q", creates, tc.want)
			}
			if tc.empty {
				if !errors.Is(err, errPublishBaseline) {
					t.Fatalf("empty baseline = %v, want %v", err, errPublishBaseline)
				}
				return
			}
			if tc.conflict != "" {
				if !errors.Is(err, errPublishBaseline) || string(g.objects[prefix+tc.conflict].data) != "private existing contents" {
					t.Fatalf("conflict = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := WriteHoldoutIndex(dir); err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(dir, "INDEX.json"))
			if err != nil || !reflect.DeepEqual(g.objects[prefix+"INDEX.json"].data, want) {
				t.Fatalf("published index differs from corpus index: %v", err)
			}
			g.override = nil
			dest := filepath.Join(t.TempDir(), "download")
			if err := store.DownloadHoldoutBaseline(t.Context(), "example", "2026-12-09", dest); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dest, file))
			if err != nil || string(got) != body {
				t.Fatalf("recording = %q, %v", got, err)
			}
		})
	}
}
