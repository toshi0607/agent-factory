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

func TestDownloadHoldoutReadsExactObjects(t *testing.T) {
	const prefix = "corpus/example/holdout/scenarios/"
	const file = "secretmanager/private-case.yaml"
	const body = "name: secretmanager/private-case\n"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, tc := range []struct {
		name, path, hash, body string
		wantReads              int
		ok                     bool
	}{
		{"verified", file, hash, body, 2, true},
		{"traversal", "../private-case.yaml", hash, body, 1, false},
		{"absolute", "/" + file, hash, body, 1, false},
		{"nested", "secretmanager/sub/private-case.yaml", hash, body, 1, false},
		{"wrong hash", file, strings.Repeat("0", 64), body, 2, false},
		{"oversized", file, hash, strings.Repeat("a", maxScenarioSize+1), 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			index := fmt.Appendf(nil, `{"files":[{"path":%q,"sha256":%q}]}`, tc.path, tc.hash)
			g.objects[prefix+"INDEX.json"] = fakeObject{index, 1}
			g.objects[prefix+file] = fakeObject{[]byte(tc.body), 2}
			dir := filepath.Join(t.TempDir(), "holdout")
			err := store.DownloadHoldout(t.Context(), "example", dir)
			if (err == nil) != tc.ok || err != nil && strings.Contains(err.Error(), "private-case") {
				t.Fatalf("download holdout: %v", err)
			}
			got := g.requests[3:]
			want := []string{"GET storage.googleapis.com" + strings.TrimPrefix(store.objects.objectURL(prefix+"INDEX.json"), storageBase) + "?alt=media"}
			if tc.wantReads == 2 {
				want = append(want, "GET storage.googleapis.com"+strings.TrimPrefix(store.objects.objectURL(prefix+file), storageBase)+"?alt=media")
			}
			if !slices.Equal(got, want) {
				t.Fatalf("storage requests %v, want %v", got, want)
			}
			if tc.ok {
				data, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || string(data) != body {
					t.Fatalf("downloaded bytes = %q, %v", data, err)
				}
			}
		})
	}
}

func TestDownloadHoldoutCapsIndex(t *testing.T) {
	g := newFake(t)
	store := g.store(t)
	files := make([]map[string]string, maxHoldoutFiles+1)
	for i := range files {
		files[i] = map[string]string{"path": fmt.Sprintf("secretmanager/case-%d.yaml", i), "sha256": strings.Repeat("0", 64)}
	}
	index, err := json.Marshal(map[string]any{"files": files})
	if err != nil {
		t.Fatal(err)
	}
	g.objects["corpus/example/holdout/scenarios/INDEX.json"] = fakeObject{index, 1}
	if err := store.DownloadHoldout(t.Context(), "example", filepath.Join(t.TempDir(), "holdout")); err != errHoldoutIndex {
		t.Fatalf("download holdout: %v", err)
	}
	if len(g.requests) != 4 {
		t.Fatalf("index over the cap triggered additional reads: %v", g.requests)
	}
}

func TestPublishRecordingsCreatesManifestLast(t *testing.T) {
	const prefix = "corpus/example/holdout/recordings/pass-2/42-3/"
	const first = "secretmanager/first.jsonl"
	const second = "secretmanager/second.jsonl"
	body := strings.Repeat("a", maxObjectBytes+1)
	const report = `{"recorded":2,"residual":0,"refused":[],"incomplete":false}`
	for _, tc := range []struct {
		name, reject, report string
		want                 int
	}{
		{name: "success", report: report, want: 3},
		{name: "failed second create", report: report, reject: prefix + second, want: 1},
		{name: "residual", report: `{"recorded":2,"residual":1}`},
		{name: "missing residual", report: `{"recorded":2}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			store.runID, store.runAttempt = "42", "3"
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "secretmanager"), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{first, second} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var creates []string
			g.override = func(req *http.Request) *http.Response {
				if req.URL.Host != "storage.googleapis.com" {
					return nil
				}
				query := req.URL.Query()
				name := query.Get("name")
				if req.Method != http.MethodPost || query.Get("ifGenerationMatch") != "0" ||
					req.Header.Get("Authorization") == "" || query.Get("uploadType") != "media" {
					t.Fatalf("request was not a create-only upload: %v", req.URL)
				}
				creates = append(creates, name)
				if name == tc.reject {
					return response(403, nil, "private object name")
				}
				wantType := "application/json"
				if strings.HasSuffix(name, ".jsonl") {
					wantType = "application/x-ndjson"
				}
				if req.Header.Get("Content-Type") != wantType {
					t.Errorf("content type: %s", req.Header.Get("Content-Type"))
				}
				// Reuse the fake's generation precondition implementation.
				req.Header.Set("Content-Type", "application/json")
				return nil
			}
			count, err := store.PublishRecordings(t.Context(), "example", "holdout", "2", dir, []byte(tc.report))
			if (err == nil) != (tc.want == 3) || count != tc.want || err != nil && strings.Contains(err.Error(), "private object name") {
				t.Fatalf("published = %d, %v", count, err)
			}
			manifestName := prefix + "MANIFEST.json"
			manifest, present := g.objects[manifestName]
			if present != (tc.want == 3) {
				t.Fatalf("manifest exists = %v; requests = %v", present, creates)
			}
			if present {
				var result struct {
					Objects []corpusObject  `json:"objects"`
					Report  json.RawMessage `json:"report"`
				}
				hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
				if err := json.Unmarshal(manifest.data, &result); err != nil || string(result.Report) != report ||
					!slices.Equal(result.Objects, []corpusObject{{prefix + first, hash}, {prefix + second, hash}}) ||
					!slices.Equal(creates, []string{prefix + first, prefix + second, manifestName}) {
					t.Fatalf("manifest = %+v, err %v, order %v", result, err, creates)
				}
			}
		})
	}
}
