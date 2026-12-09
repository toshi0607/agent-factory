package factorystate

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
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

func TestWriteHoldoutIndexRoundTrip(t *testing.T) {
	const prefix = "corpus/example/holdout/scenarios/"
	source := t.TempDir()
	files := map[string]string{
		"secretmanager/first-case.yaml":  "name: secretmanager/first-case\n",
		"secretmanager/second-case.yaml": "name: secretmanager/second-case\n",
	}
	for file, body := range files {
		if err := os.MkdirAll(filepath.Join(source, filepath.Dir(file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(source, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	count, err := WriteHoldoutIndex(source)
	if err != nil || count != len(files) {
		t.Fatalf("index = %d, %v", count, err)
	}
	g := newFake(t)
	store := g.store(t)
	index, err := os.ReadFile(filepath.Join(source, "INDEX.json"))
	if err != nil {
		t.Fatal(err)
	}
	g.objects[prefix+"INDEX.json"] = fakeObject{index, 1}
	generation := int64(2)
	for file, body := range files {
		g.objects[prefix+file] = fakeObject{[]byte(body), generation}
		generation++
	}
	dir := filepath.Join(t.TempDir(), "holdout")
	if err := store.DownloadHoldout(t.Context(), "example", dir); err != nil {
		t.Fatalf("download holdout: %v", err)
	}
	for file, body := range files {
		if data, err := os.ReadFile(filepath.Join(dir, file)); err != nil || string(data) != body {
			t.Fatalf("%s = %q, %v", file, data, err)
		}
	}
}

func TestWriteHoldoutIndexRejectsInvalidFiles(t *testing.T) {
	for name, file := range map[string]string{
		"not yaml":  "secretmanager/notes.txt",
		"nested":    "secretmanager/sub/case.yaml",
		"bad slug":  "secretmanager/UP.yaml",
		"oversized": "secretmanager/large-case.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			body := []byte("{}\n")
			if name == "oversized" {
				body = make([]byte, maxScenarioSize+1)
			}
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), body, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := WriteHoldoutIndex(dir); err == nil {
				t.Fatal("invalid holdout file was indexed")
			}
			if _, err := os.Stat(filepath.Join(dir, "INDEX.json")); !os.IsNotExist(err) {
				t.Fatalf("index written for invalid files: %v", err)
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
		{name: "success", report: report, want: 4},
		{name: "failed second create", report: report, reject: prefix + second, want: 1},
		{name: "failed audit create", report: report, reject: prefix + GatewayAuditObject, want: 2},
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
			const auditBody = `{"seq":1,"resources":["private-resource"]}` + "\n"
			audit := filepath.Join(t.TempDir(), "audit.jsonl")
			if err := os.WriteFile(audit, []byte(auditBody), 0o600); err != nil {
				t.Fatal(err)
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
			count, err := store.PublishRecordings(t.Context(), "example", "holdout", "2", dir, audit, []byte(tc.report))
			if (err == nil) != (tc.want == 4) || count != tc.want || err != nil && strings.Contains(err.Error(), "private object name") {
				t.Fatalf("published = %d, %v", count, err)
			}
			manifestName := prefix + "MANIFEST.json"
			manifest, present := g.objects[manifestName]
			if present != (tc.want == 4) {
				t.Fatalf("manifest exists = %v; requests = %v", present, creates)
			}
			if present {
				var result struct {
					Objects      []corpusObject  `json:"objects"`
					GatewayAudit corpusObject    `json:"gateway_audit"`
					Report       json.RawMessage `json:"report"`
				}
				hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
				auditObject := corpusObject{prefix + GatewayAuditObject, fmt.Sprintf("%x", sha256.Sum256([]byte(auditBody))), new(int64(len(auditBody)))}
				if err := json.Unmarshal(manifest.data, &result); err != nil || string(result.Report) != report ||
					!reflect.DeepEqual(result.Objects, []corpusObject{{prefix + first, hash, new(int64(len(body)))}, {prefix + second, hash, new(int64(len(body)))}}) ||
					!reflect.DeepEqual(result.GatewayAudit, auditObject) || string(g.objects[auditObject.Name].data) != auditBody ||
					!slices.Equal(creates, []string{prefix + first, prefix + second, auditObject.Name, manifestName}) {
					t.Fatalf("manifest = %+v, err %v, order %v", result, err, creates)
				}
			}
		})
	}
}

func TestPublishEvidenceKeepsAuditAndReconcileResult(t *testing.T) {
	const prefix = "corpus/example/holdout/recordings/pass-2/42-3/"
	const auditBody = `{"seq":1,"resources":["private-resource"]}` + "\n"
	const reconcileBody = `{"outcome":"mismatch","unexpected_in_cloud_logs":[{"resource":"private-resource"}]}` + "\n"
	for _, tc := range []struct {
		name, reject  string
		noAudit       bool
		noReconcile   bool
		linkReconcile bool
		want          []string
		ok            bool
	}{
		{name: "both files", want: []string{prefix + EvidenceAuditObject, prefix + EvidenceReconcileObject}, ok: true},
		{name: "no reconcile result", noReconcile: true, want: []string{prefix + EvidenceAuditObject}, ok: true},
		{name: "neither file", noAudit: true, noReconcile: true, ok: true},
		{name: "failed audit create", reject: prefix + EvidenceAuditObject},
		{name: "linked reconcile result", linkReconcile: true, want: []string{prefix + EvidenceAuditObject}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFake(t)
			store := g.store(t)
			store.runID, store.runAttempt = "42", "3"
			dir := t.TempDir()
			audit, reconcile := filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "reconcile.json")
			if !tc.noAudit {
				if err := os.WriteFile(audit, []byte(auditBody), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			switch {
			case tc.linkReconcile:
				if err := os.Symlink(audit, reconcile); err != nil {
					t.Fatal(err)
				}
			case !tc.noReconcile:
				if err := os.WriteFile(reconcile, []byte(reconcileBody), 0o600); err != nil {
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
				if req.Method != http.MethodPost || query.Get("ifGenerationMatch") != "0" || query.Get("uploadType") != "media" {
					t.Fatalf("request was not a create-only upload: %v", req.URL)
				}
				if name == tc.reject {
					return response(403, nil, "private object name")
				}
				creates = append(creates, name)
				wantType := "application/json"
				if strings.HasSuffix(name, ".jsonl") {
					wantType = "application/x-ndjson"
				}
				if req.Header.Get("Content-Type") != wantType {
					t.Errorf("content type: %s", req.Header.Get("Content-Type"))
				}
				req.Header.Set("Content-Type", "application/json")
				return nil
			}
			count, err := store.PublishEvidence(t.Context(), "example", "holdout", "2", audit, reconcile)
			if (err == nil) != tc.ok || count != len(tc.want) || !slices.Equal(creates, tc.want) ||
				err != nil && strings.Contains(err.Error(), "private") {
				t.Fatalf("published = %d, %v, creates %v", count, err, creates)
			}
			if tc.ok && !tc.noAudit {
				if string(g.objects[prefix+EvidenceAuditObject].data) != auditBody {
					t.Fatalf("audit object = %q", g.objects[prefix+EvidenceAuditObject].data)
				}
				if !tc.noReconcile && string(g.objects[prefix+EvidenceReconcileObject].data) != reconcileBody {
					t.Fatalf("reconcile object = %q", g.objects[prefix+EvidenceReconcileObject].data)
				}
			}
		})
	}
}
