package factorystate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	recordingRun       = regexp.MustCompile(`^[0-9]+-[0-9]+$`)
	errManifest        = errors.New("invalid recording manifest")
	errIncompletePass  = errors.New("the recording pass is incomplete")
	errFetchRecordings = errors.New("could not read and verify recordings")
	errWriteRecordings = errors.New("could not write recordings to a new directory")
	errPublishBaseline = errors.New("could not publish holdout baseline")
)

func recordingRunPrefix(name, set, pass, run string) string {
	return "corpus/" + name + "/" + set + "/recordings/pass-" + pass + "/" + run + "/"
}

// PassCountsFile holds the PassCounts of a downloaded pass, next to its recordings.
const PassCountsFile = "pass.json"

// PassCounts are the recorder's counts that tell which missing recordings it
// accounted for. They contain no scenario names.
type PassCounts struct {
	Scenarios int `json:"scenarios"`
	Abandoned int `json:"abandoned"`
}

// ReadPassCounts reads the counts that DownloadRecordings wrote to dir.
func ReadPassCounts(dir string) (PassCounts, error) {
	var counts PassCounts
	data, ok := readHoldoutData(filepath.Join(dir, PassCountsFile), maxRerecordMetricSize)
	if !ok || !decodeHoldoutFields(data, map[string]any{"scenarios": &counts.Scenarios, "abandoned": &counts.Abandoned}) {
		return PassCounts{}, errors.New("could not read the recorder counts of a pass")
	}
	return counts, nil
}

// passCounts checks the report of a pass. Reports from before the abandoned
// count existed cannot account for a missing recording.
func passCounts(data []byte, recordings int) (PassCounts, error) {
	var report struct {
		Scenarios  *int  `json:"scenarios"`
		Recorded   *int  `json:"recorded"`
		Abandoned  int   `json:"abandoned"`
		Incomplete *bool `json:"incomplete"`
	}
	if decodeObject(data, &report) != nil || report.Incomplete == nil || report.Scenarios == nil || report.Recorded == nil ||
		*report.Recorded != recordings || report.Abandoned < 0 || report.Abandoned > *report.Scenarios-recordings {
		return PassCounts{}, errManifest
	}
	if *report.Incomplete {
		return PassCounts{}, errIncompletePass
	}
	return PassCounts{*report.Scenarios, report.Abandoned}, nil
}

// DownloadRecordings reads the manifest and only its verified recording
// objects. It rejects an incomplete pass and writes the PassCounts of others.
func (s *Store) DownloadRecordings(ctx context.Context, name, set, pass, run, dir string) error {
	if !corpusName.MatchString(name) || (set != "training" && set != "holdout") ||
		(pass != "1" && pass != "2") || !recordingRun.MatchString(run) {
		return errors.New("invalid recording source")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return errWriteRecordings
	}
	prefix := recordingRunPrefix(name, set, pass, run)
	data, _, found, err := s.objects.getLimited(ctx, prefix+"MANIFEST.json", readAttempts, MaxReportSize+maxIndexSize, "read recording manifest")
	if err != nil || !found {
		return errors.New("could not read recording manifest")
	}
	var manifest recordingManifest
	if decodeObject(data, &manifest) != nil || manifest.Objects == nil || len(manifest.Objects) > maxHoldoutFiles {
		return errManifest
	}
	counts, err := passCounts(manifest.Report, len(manifest.Objects))
	if err != nil {
		return err
	}
	files := make(map[string]bool, len(manifest.Objects))
	for _, file := range manifest.Objects {
		relative, prefixed := strings.CutPrefix(file.Name, prefix)
		stem, jsonl := strings.CutSuffix(relative, ".jsonl")
		if !prefixed || !jsonl || !corpusFile.MatchString(stem) || strings.HasPrefix(relative, "evidence/") || files[relative] ||
			!sha256Hex.MatchString(file.SHA256) || (file.Size != nil && (*file.Size < 0 || *file.Size > maxBaselineRecordingSize)) {
			return errManifest
		}
		files[relative] = true
	}
	if os.Mkdir(dir, 0o700) != nil {
		return errWriteRecordings
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(dir)
		}
	}()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errWriteRecordings
	}
	defer root.Close()
	for _, file := range manifest.Objects {
		data, _, found, err := s.objects.getLimited(ctx, file.Name, readAttempts, maxBaselineRecordingSize, "read recording")
		if err != nil || !found || (file.Size != nil && int64(len(data)) != *file.Size) || !matchesSHA256(data, file.SHA256) {
			return errFetchRecordings
		}
		relative := strings.TrimPrefix(file.Name, prefix)
		if root.MkdirAll(path.Dir(relative), 0o700) != nil || root.WriteFile(relative, data, 0o600) != nil {
			return errWriteRecordings
		}
	}
	if data, err = json.Marshal(counts); err != nil || root.WriteFile(PassCountsFile, data, 0o600) != nil {
		return errWriteRecordings
	}
	complete = true
	return nil
}

func matchesSHA256(data []byte, want string) bool {
	return strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(data)), want)
}

// PublishBaseline creates the recordings, then publishes the index as the
// completion marker. All writes use a create-only generation precondition.
func (s *Store) PublishBaseline(ctx context.Context, name, baseline, dir string) error {
	if !corpusName.MatchString(name) || !validBaseline(baseline) {
		return errors.New("invalid holdout baseline destination")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errPublishBaseline
	}
	defer root.Close()
	index, indexData, err := buildHoldoutIndex(root, ".jsonl")
	if err != nil || len(index.Files) == 0 {
		return errPublishBaseline
	}
	prefix := "corpus/" + name + "/holdout/baseline/" + baseline + "/"
	for _, file := range index.Files {
		f, err := root.Open(file.Path)
		if err != nil {
			return errPublishBaseline
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxBaselineRecordingSize+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || len(data) > maxBaselineRecordingSize || !matchesSHA256(data, file.SHA256) ||
			s.createCorpusObject(ctx, prefix+file.Path, bytes.NewReader(data), int64(len(data)), "application/x-ndjson") != nil {
			return errPublishBaseline
		}
	}
	if s.createCorpusObject(ctx, prefix+"INDEX.json", bytes.NewReader(indexData), int64(len(indexData)), "application/json") != nil {
		return errPublishBaseline
	}
	return nil
}
