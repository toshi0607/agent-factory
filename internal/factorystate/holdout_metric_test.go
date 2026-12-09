package factorystate

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDownloadHoldoutBaseline(t *testing.T) {
	const baseline = "2026-12-01"
	const prefix = "corpus/example/holdout/baseline/" + baseline + "/"
	const file = "secretmanager/private-case.jsonl"
	const body = "{}\n"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, tc := range []struct {
		name, date, path, hash, body string
		wantReads                    int
		existing                     bool
	}{
		{"verified", baseline, file, hash, body, 2, false},
		{"bad date", "2026-02-30", file, hash, body, 0, false},
		{"absolute path", baseline, "/" + file, hash, body, 1, false},
		{"traversal", baseline, "secretmanager/../private-case.jsonl", hash, body, 1, false},
		{"wrong depth", baseline, "private-case.jsonl", hash, body, 1, false},
		{"wrong extension", baseline, "secretmanager/private-case.yaml", hash, body, 1, false},
		{"stale hash", baseline, file, hash, "different", 2, false},
		{"missing file", baseline, file, hash, "", 2, false},
		{"oversized recording", baseline, file, hash, strings.Repeat("x", maxBaselineRecordingSize+1), 2, false},
		{"existing directory", baseline, file, hash, body, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			index := fmt.Appendf(nil, `{"files":[{"path":%q,"sha256":%q}]}`, tc.path, tc.hash)
			g.objects[prefix+"INDEX.json"] = fakeObject{index, 1}
			if tc.body != "" {
				g.objects[prefix+file] = fakeObject{[]byte(tc.body), 2}
			}
			dir := t.TempDir()
			if !tc.existing {
				dir = filepath.Join(dir, "holdout")
			}
			err := store.DownloadHoldoutBaseline(t.Context(), "example", tc.date, dir)
			if (err == nil) != (tc.name == "verified") || err != nil && strings.Contains(err.Error(), "private-case") {
				t.Fatalf("download: %v", err)
			}
			var storage []string
			for _, request := range g.requests {
				if strings.Contains(request, "storage.googleapis.com") {
					storage = append(storage, request)
				}
			}
			want := []string{prefix + "INDEX.json", prefix + file}
			for i, name := range want {
				want[i] = "GET storage.googleapis.com" + strings.TrimPrefix(store.objects.objectURL(name), storageBase) + "?alt=media"
			}
			if !slices.Equal(storage, want[:tc.wantReads]) {
				t.Fatalf("storage requests = %v, want %v", storage, want[:tc.wantReads])
			}
			if err == nil {
				data, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || string(data) != body {
					t.Fatalf("downloaded bytes = %q, %v", data, err)
				}
			}
		})
	}
}

func TestDownloadHoldoutBaselineIndexLimits(t *testing.T) {
	files := make([]HoldoutFile, maxHoldoutFiles+1)
	for i := range files {
		files[i] = HoldoutFile{fmt.Sprintf("secretmanager/case-%d.jsonl", i), strings.Repeat("0", 64)}
	}
	index, err := json.Marshal(HoldoutIndex{files})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"too many entries", index},
		{"index too large", []byte(strings.Repeat(" ", maxIndexSize) + `{"files":[]}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			g.objects["corpus/example/holdout/baseline/2026-12-01/INDEX.json"] = fakeObject{tc.data, 1}
			dir := filepath.Join(t.TempDir(), "holdout")
			err := store.DownloadHoldoutBaseline(t.Context(), "example", "2026-12-01", dir)
			if err == nil || len(g.requests) != 4 {
				t.Fatalf("download: %v; requests = %d", err, len(g.requests))
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("invalid index created the destination: %v", err)
			}
		})
	}
}

func TestPublishHoldoutMetric(t *testing.T) {
	const object = "corpus/example/holdout/metrics/42-3.json"
	const metric = `{"time":"2026-12-07T03:17:00Z","product_commit":"0123456789abcdef0123456789abcdef01234567",` +
		`"baseline":"2026-12-01","scenarios":3,"steps":4,"matching_steps":3,"match_rate":0.75}` + "\n"
	for _, tc := range []struct {
		name, corpus, attempt, data string
		existing                    bool
		requests                    int
		wantErr                     string
	}{
		{"create only", "example", "3", metric, false, 1, ""},
		{"existing object", "example", "3", metric, true, 1, "could not publish holdout metric"},
		{"invalid file", "example", "3", metric + "private", false, 0, "invalid holdout metric"},
		{"invalid corpus name", "../private", "3", metric, false, 0, "invalid holdout metric destination"},
		{"invalid attempt", "example", "private", metric, false, 0, "invalid holdout metric destination"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			store.runID, store.runAttempt = "42", tc.attempt
			if tc.existing {
				g.objects[object] = fakeObject{[]byte("previous"), 1}
			}
			file := filepath.Join(t.TempDir(), "metric.json")
			if err := os.WriteFile(file, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			creates := 0
			g.override = func(req *http.Request) *http.Response {
				if req.URL.Host == "storage.googleapis.com" {
					creates++
					query := req.URL.Query()
					if req.Method != http.MethodPost || query.Get("name") != object ||
						query.Get("ifGenerationMatch") != "0" || req.Header.Get("Content-Type") != "application/json" {
						t.Fatal("unexpected storage request")
					}
				}
				return nil
			}
			err := store.PublishHoldoutMetric(t.Context(), tc.corpus, file)
			if (err == nil) != (tc.wantErr == "") || err != nil && err.Error() != tc.wantErr || creates != tc.requests {
				t.Fatalf("publish: %v; storage requests = %d", err, creates)
			}
			var want string
			switch {
			case tc.existing:
				want = "previous"
			case err == nil:
				want = metric
			}
			if string(g.objects[object].data) != want {
				t.Fatal("unexpected object contents")
			}
		})
	}
}
