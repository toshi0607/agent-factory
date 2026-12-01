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
	maxHoldoutFiles = 1000
	maxScenarioSize = 64 << 10
	maxIndexSize    = 256 << 10
	MaxReportSize   = 1 << 20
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
)

// DownloadHoldout reads exactly the objects authorized by the holdout index and
// verifies each file before making it available in a new local directory.
func (s *Store) DownloadHoldout(ctx context.Context, name, dir string) error {
	if !corpusName.MatchString(name) {
		return errors.New("invalid corpus name")
	}
	prefix := "corpus/" + name + "/holdout/scenarios/"
	data, _, found, err := s.objects.getLimited(ctx, prefix+"INDEX.json", readAttempts, maxIndexSize, "read holdout index")
	if err != nil || !found {
		return errors.New("could not read holdout index")
	}
	var index struct {
		Files []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&index) != nil || index.Files == nil || len(index.Files) > maxHoldoutFiles ||
		!errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF) {
		return errHoldoutIndex
	}
	seen := make(map[string]bool, len(index.Files))
	for _, file := range index.Files {
		stem, ok := strings.CutSuffix(file.Path, ".yaml")
		if !ok || !corpusFile.MatchString(stem) || !sha256Hex.MatchString(file.SHA256) || seen[file.Path] {
			return errHoldoutIndex
		}
		seen[file.Path] = true
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return errHoldoutOutput
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errHoldoutOutput
	}
	defer root.Close()
	for _, file := range index.Files {
		data, _, found, err := s.objects.getLimited(ctx, prefix+file.Path, readAttempts, maxScenarioSize, "read holdout scenario")
		if err != nil || !found || !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(data)), file.SHA256) {
			return errHoldoutFiles
		}
		if err := root.MkdirAll(path.Dir(file.Path), 0o755); err != nil {
			return errHoldoutOutput
		}
		if err := root.WriteFile(file.Path, data, 0o644); err != nil {
			return errHoldoutOutput
		}
	}
	return nil
}

type corpusObject struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// PublishRecordings creates the recordings and then a manifest under this run
// attempt. It returns the number of confirmed creates, including the manifest.
func (s *Store) PublishRecordings(ctx context.Context, name, set, pass, dir string, report []byte) (int, error) {
	if !corpusName.MatchString(name) || (set != "training" && set != "holdout") || (pass != "1" && pass != "2") ||
		!corpusRunNumber.MatchString(s.runID) || !corpusRunNumber.MatchString(s.runAttempt) {
		return 0, errors.New("invalid corpus recording destination")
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

	prefix := "corpus/" + name + "/" + set + "/recordings/pass-" + pass + "/" + s.runID + "-" + s.runAttempt + "/"
	objects := make([]corpusObject, 0, len(files))
	for _, file := range files {
		object := prefix + file
		sum, err := s.publishRecording(ctx, root, file, object)
		if err != nil {
			return len(objects), err
		}
		objects = append(objects, corpusObject{Name: object, SHA256: sum})
	}
	manifest, err := json.Marshal(struct {
		Objects []corpusObject  `json:"objects"`
		Report  json.RawMessage `json:"report"`
	}{objects, report})
	if err != nil {
		return len(objects), errors.New("could not encode recording manifest")
	}
	if err := s.createCorpusObject(ctx, prefix+"MANIFEST.json", bytes.NewReader(manifest), int64(len(manifest)), "application/json"); err != nil {
		return len(objects), err
	}
	return len(objects) + 1, nil
}

func (s *Store) publishRecording(ctx context.Context, root *os.Root, file, object string) (string, error) {
	f, err := root.Open(file)
	if err != nil {
		return "", errRecordingFiles
	}
	defer f.Close()
	sum, size, err := delivery.Digest(f)
	if err != nil {
		return "", errRecordingFiles
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", errRecordingFiles
	}
	return sum, s.createCorpusObject(ctx, object, f, size, "application/x-ndjson")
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
