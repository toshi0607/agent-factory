package factorystate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/toshi0607/agent-factory/internal/delivery"
)

const (
	maxHoldoutFiles          = 1000
	maxScenarioSize          = 64 << 10
	maxBaselineRecordingSize = 4 << 20
	maxIndexSize             = 256 << 10
	MaxReportSize            = 1 << 20

	// GatewayAuditObject is the object name of the original gateway audit in a
	// run-attempt recording directory.
	GatewayAuditObject = "gateway-audit.jsonl"
	// EvidenceAuditObject and EvidenceReconcileObject are the object names of
	// the original gateway audit and the full reconcile result in a
	// run-attempt recording directory. They are kept whatever the outcome.
	EvidenceAuditObject     = "evidence/gateway-audit.jsonl"
	EvidenceReconcileObject = "evidence/reconcile.json"
)

var (
	corpusName        = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	corpusFile        = regexp.MustCompile(`^[a-z0-9-]{1,64}/[a-z0-9-]{3,60}$`)
	sha256Hex         = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	corpusRunNumber   = regexp.MustCompile(`^[0-9]+$`)
	errHoldoutIndex   = errors.New("invalid holdout index")
	errHoldoutFiles   = errors.New("could not read and verify holdout scenarios")
	errHoldoutOutput  = errors.New("could not write holdout scenarios")
	errRecordingFiles = errors.New("invalid recording output directory or files")
	errReport         = errors.New("invalid recorder report or residual identifiers found")
	errGatewayAudit   = errors.New("could not read the gateway audit")
	errEvidence       = errors.New("could not read the gateway evidence")
)

// HoldoutIndex lists the scenario or baseline recording objects under its prefix.
type HoldoutIndex struct {
	Files []HoldoutFile `json:"files"`
}

// HoldoutFile names a file relative to the index and its SHA-256.
type HoldoutFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func (index HoldoutIndex) validate(extension string) error {
	if index.Files == nil || len(index.Files) > maxHoldoutFiles {
		return errHoldoutIndex
	}
	seen := make(map[string]bool, len(index.Files))
	for _, file := range index.Files {
		stem, ok := strings.CutSuffix(file.Path, extension)
		if !ok || !corpusFile.MatchString(stem) || !sha256Hex.MatchString(file.SHA256) || seen[file.Path] {
			return errHoldoutIndex
		}
		seen[file.Path] = true
	}
	return nil
}

// WriteHoldoutIndex writes INDEX.json for either YAML scenarios or JSONL
// baseline recordings under dir. It returns the number of indexed files.
func WriteHoldoutIndex(dir string) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	index, data, err := buildHoldoutIndex(root, ".yaml")
	if err != nil {
		return 0, err
	}
	if err := root.WriteFile("INDEX.json", data, 0o644); err != nil {
		return 0, err
	}
	return len(index.Files), nil
}

func buildHoldoutIndex(root *os.Root, extension string) (HoldoutIndex, []byte, error) {
	index := HoldoutIndex{Files: []HoldoutFile{}}
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || name == "INDEX.json" {
			return err
		}
		limit := maxScenarioSize
		if path.Ext(name) == ".jsonl" {
			extension = ".jsonl"
			limit = maxBaselineRecordingSize
		}
		if !entry.Type().IsRegular() {
			if limit == maxBaselineRecordingSize {
				return errRecordingFiles
			}
			return fmt.Errorf("%s: expected a regular file", name)
		}
		if len(index.Files) == maxHoldoutFiles {
			return fmt.Errorf("more than %d holdout files", maxHoldoutFiles)
		}
		f, err := root.Open(name)
		if err != nil {
			if limit == maxBaselineRecordingSize {
				return errRecordingFiles
			}
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
		if err != nil {
			if limit == maxBaselineRecordingSize {
				return errRecordingFiles
			}
			return err
		}
		if len(data) > limit {
			if limit == maxBaselineRecordingSize {
				return fmt.Errorf("baseline recording is larger than %d bytes", limit)
			}
			return fmt.Errorf("%s: larger than %d bytes", name, limit)
		}
		index.Files = append(index.Files, HoldoutFile{Path: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))})
		return nil
	})
	if err != nil {
		return HoldoutIndex{}, nil, err
	}
	if err := index.validate(extension); err != nil {
		return HoldoutIndex{}, nil, fmt.Errorf("holdout files must be <service>/<slug>%s", extension)
	}
	data, err := json.Marshal(index)
	if err != nil {
		return HoldoutIndex{}, nil, err
	}
	if len(data)+1 > maxIndexSize {
		return HoldoutIndex{}, nil, fmt.Errorf("index is larger than %d bytes", maxIndexSize)
	}
	return index, append(data, '\n'), nil
}

// DownloadHoldout reads exactly the objects authorized by the holdout index and
// verifies each file before making it available in a new local directory.
func (s *Store) DownloadHoldout(ctx context.Context, name, dir string) error {
	if !corpusName.MatchString(name) {
		return errors.New("invalid corpus name")
	}
	return s.downloadHoldout(ctx, "corpus/"+name+"/holdout/scenarios/", dir, ".yaml", maxScenarioSize, errHoldoutFiles, errHoldoutOutput)
}

// DownloadHoldoutBaseline verifies the indexed recordings for one baseline
// before writing them into a new local directory.
func (s *Store) DownloadHoldoutBaseline(ctx context.Context, name, baseline, dir string) error {
	if !corpusName.MatchString(name) {
		return errors.New("invalid corpus name")
	}
	if !validBaseline(baseline) {
		return errors.New("invalid holdout baseline date")
	}
	return s.downloadHoldout(ctx, "corpus/"+name+"/holdout/baseline/"+baseline+"/", dir, ".jsonl", maxBaselineRecordingSize,
		errors.New("could not read and verify holdout baseline recordings"), errors.New("could not write holdout baseline recordings"))
}

func (s *Store) downloadHoldout(ctx context.Context, prefix, dir, extension string, maxFileSize int, readErr, writeErr error) error {
	data, _, found, err := s.objects.getLimited(ctx, prefix+"INDEX.json", readAttempts, maxIndexSize, "read holdout index")
	if err != nil || !found {
		return errors.New("could not read holdout index")
	}
	var index HoldoutIndex
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&index) != nil || !errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF) || index.validate(extension) != nil {
		return errHoldoutIndex
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return writeErr
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return writeErr
	}
	defer root.Close()
	for _, file := range index.Files {
		data, _, found, err := s.objects.getLimited(ctx, prefix+file.Path, readAttempts, maxFileSize, "read holdout file")
		if err != nil || !found || !matchesSHA256(data, file.SHA256) {
			return readErr
		}
		if err := root.MkdirAll(path.Dir(file.Path), 0o755); err != nil {
			return writeErr
		}
		if err := root.WriteFile(file.Path, data, 0o644); err != nil {
			return writeErr
		}
	}
	return nil
}

type corpusObject struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   *int64 `json:"size,omitempty"` // legacy manifests omit the size
}

type recordingManifest struct {
	Objects      []corpusObject  `json:"objects"`
	GatewayAudit corpusObject    `json:"gateway_audit"`
	Report       json.RawMessage `json:"report"`
}

// PublishRecordings creates the recordings, the original gateway audit, and
// then a manifest under this run attempt. It returns the number of confirmed
// creates, including the audit and the manifest.
func (s *Store) PublishRecordings(ctx context.Context, name, set, pass, dir, gatewayAudit string, report []byte) (int, error) {
	prefix, err := s.recordingPrefix(name, set, pass)
	if err != nil {
		return 0, err
	}
	var result struct {
		Recorded *int `json:"recorded"`
		Residual *int `json:"residual"`
	}
	if len(report) > MaxReportSize || decodeObject(report, &result) != nil || result.Residual == nil || *result.Residual != 0 ||
		result.Recorded == nil || *result.Recorded < 0 {
		return 0, errReport
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return 0, errRecordingFiles
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, errRecordingFiles
	}
	defer root.Close()
	var files []string
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		stem, ok := strings.CutSuffix(name, ".jsonl")
		if !ok || !corpusFile.MatchString(stem) || !entry.Type().IsRegular() {
			return errRecordingFiles
		}
		files = append(files, name)
		return nil
	})
	if err != nil || len(files) != *result.Recorded {
		return 0, errRecordingFiles
	}
	auditInfo, err := os.Lstat(gatewayAudit)
	if err != nil || !auditInfo.Mode().IsRegular() {
		return 0, errGatewayAudit
	}

	objects := make([]corpusObject, 0, len(files))
	for _, file := range files {
		object := prefix + file
		entry, err := s.publishRecording(ctx, root, file, object)
		if err != nil {
			return len(objects), err
		}
		objects = append(objects, entry)
	}
	audit := corpusObject{Name: prefix + GatewayAuditObject}
	auditFile, err := os.Open(gatewayAudit)
	if err != nil {
		return len(objects), errGatewayAudit
	}
	defer auditFile.Close()
	if audit, err = s.publishFile(ctx, auditFile, audit.Name, "application/x-ndjson"); err != nil {
		return len(objects), err
	}
	manifest, err := json.Marshal(recordingManifest{objects, audit, report})
	if err != nil {
		return len(objects), errors.New("could not encode recording manifest")
	}
	if err := s.createCorpusObject(ctx, prefix+"MANIFEST.json", bytes.NewReader(manifest), int64(len(manifest)), "application/json"); err != nil {
		return len(objects) + 1, err
	}
	return len(objects) + 2, nil
}

// recordingPrefix returns the run-attempt recording directory.
func (s *Store) recordingPrefix(name, set, pass string) (string, error) {
	if !corpusName.MatchString(name) || (set != "training" && set != "holdout") || (pass != "1" && pass != "2") ||
		!corpusRunNumber.MatchString(s.runID) || !corpusRunNumber.MatchString(s.runAttempt) {
		return "", errors.New("invalid corpus recording destination")
	}
	return recordingRunPrefix(name, set, pass, s.runID+"-"+s.runAttempt), nil
}

// PublishEvidence creates the original gateway audit and the full reconcile
// result under this run attempt's evidence directory, whatever the reconcile
// outcome. A file that does not exist is skipped. It returns the number of
// confirmed creates, which is 0 when neither file exists.
func (s *Store) PublishEvidence(ctx context.Context, name, set, pass, gatewayAudit, reconcile string) (int, error) {
	prefix, err := s.recordingPrefix(name, set, pass)
	if err != nil {
		return 0, err
	}
	created := 0
	for _, file := range []struct{ path, object, contentType string }{
		{gatewayAudit, EvidenceAuditObject, "application/x-ndjson"},
		{reconcile, EvidenceReconcileObject, "application/json"},
	} {
		info, err := os.Lstat(file.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return created, errEvidence
		}
		if err := s.publishEvidence(ctx, file.path, prefix+file.object, file.contentType); err != nil {
			return created, err
		}
		created++
	}
	return created, nil
}

func (s *Store) publishEvidence(ctx context.Context, path, object, contentType string) error {
	f, err := os.Open(path)
	if err != nil {
		return errEvidence
	}
	defer f.Close()
	_, err = s.publishFile(ctx, f, object, contentType)
	return err
}

func (s *Store) publishRecording(ctx context.Context, root *os.Root, file, object string) (corpusObject, error) {
	f, err := root.Open(file)
	if err != nil {
		return corpusObject{}, errRecordingFiles
	}
	defer f.Close()
	return s.publishFile(ctx, f, object, "application/x-ndjson")
}

func (s *Store) publishFile(ctx context.Context, f *os.File, object, contentType string) (corpusObject, error) {
	sum, size, err := delivery.Digest(f)
	if err != nil {
		return corpusObject{}, errRecordingFiles
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return corpusObject{}, errRecordingFiles
	}
	return corpusObject{Name: object, SHA256: sum, Size: &size}, s.createCorpusObject(ctx, object, f, size, contentType)
}

// An upload failure can leave an object behind. With create-only access the
// writer cannot resolve that outcome, so it stops without creating a manifest.
func (s *Store) createCorpusObject(ctx context.Context, name string, body io.Reader, size int64, contentType string) error {
	const operation = "create corpus object"
	ctx, cancel := context.WithTimeout(ctx, s.objects.google.timeout)
	defer cancel()
	target := s.objects.uploadURL(name, url.Values{"ifGenerationMatch": {"0"}})
	resp, err := s.objects.sendBody(ctx, http.MethodPost, target, body, size, contentType, operation)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &HTTPError{Operation: operation, StatusCode: resp.StatusCode}
	}
	return nil
}
