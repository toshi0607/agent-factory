package factorystate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/delivery"
)

const (
	maxHoldoutMetricSize = 512
	maxHoldoutCount      = 1_000_000
)

var (
	holdoutCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	holdoutTime   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$`)
	errMetric     = errors.New("invalid holdout metric")
	errSummary    = errors.New("invalid holdout replay summary")
)

type holdoutMetric struct {
	Time          string  `json:"time"`
	ProductCommit string  `json:"product_commit"`
	Baseline      string  `json:"baseline"`
	Scenarios     int     `json:"scenarios"`
	Steps         int     `json:"steps"`
	MatchingSteps int     `json:"matching_steps"`
	MatchRate     float64 `json:"match_rate"`
	// PendingSteps is absent from lines written before it was recorded.
	PendingSteps *int `json:"pending_steps,omitempty"`
}

func validBaseline(baseline string) bool {
	_, err := time.Parse(time.DateOnly, baseline)
	return err == nil
}

func (m *holdoutMetric) countsAndRate() map[string]any {
	return map[string]any{
		"scenarios": &m.Scenarios, "steps": &m.Steps,
		"matching_steps": &m.MatchingSteps, "match_rate": &m.MatchRate, "pending_steps": &m.PendingSteps,
	}
}

func (m holdoutMetric) validCountsAndRate() bool {
	if m.Scenarios < 0 || m.Scenarios > maxHoldoutCount || m.Steps < 0 || m.Steps > maxHoldoutCount ||
		m.MatchingSteps < 0 || m.MatchingSteps > m.Steps || m.MatchRate < 0 || m.MatchRate > 1 {
		return false
	}
	// A scenario's pending steps follow its first mismatching step.
	if m.PendingSteps != nil && *m.PendingSteps != 0 &&
		(*m.PendingSteps < 0 || *m.PendingSteps >= m.Steps-m.MatchingSteps) {
		return false
	}
	if m.Steps == 0 {
		return m.MatchRate == 0
	}
	return math.Abs(m.MatchRate-float64(m.MatchingSteps)/float64(m.Steps)) <= 1e-9
}

func (m holdoutMetric) validMetadata() bool {
	if !holdoutTime.MatchString(m.Time) || !holdoutCommit.MatchString(m.ProductCommit) || !validBaseline(m.Baseline) {
		return false
	}
	_, err := time.Parse(time.RFC3339, m.Time)
	return err == nil
}

// decodeHoldoutFields requires every exact field name once, except the
// optional ones, and rejects nulls, which encoding/json would otherwise accept
// for strings and numbers.
func decodeHoldoutFields(data []byte, fields map[string]any, optional ...string) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] == nil {
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(value, []byte("null")) ||
			json.Unmarshal(value, fields[name]) != nil {
			return false
		}
		delete(fields, name)
	}
	for _, name := range optional {
		delete(fields, name)
	}
	token, err := decoder.Token()
	return err == nil && token == json.Delim('}') && len(fields) == 0 &&
		errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF)
}

func readHoldoutData(file string, limit int64) ([]byte, bool) {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	return data, err == nil && int64(len(data)) <= limit
}

// WriteHoldoutMetric turns a replay summary into one aggregate JSON line.
func WriteHoldoutMetric(summary, commit, baseline, stamp, out string) error {
	metric := holdoutMetric{Time: stamp, ProductCommit: strings.ToLower(commit), Baseline: baseline}
	if !metric.validMetadata() {
		return errMetric
	}
	data, ok := readHoldoutData(summary, MaxReportSize)
	var mode string
	fields := metric.countsAndRate()
	fields["mode"] = &mode
	if !ok || !decodeHoldoutFields(data, fields) || mode != "holdout" || !metric.validCountsAndRate() {
		return errSummary
	}
	line, err := json.Marshal(metric)
	if err != nil || len(line)+1 > maxHoldoutMetricSize {
		return errMetric
	}
	if err := delivery.WriteAtomic(out, func(w io.Writer) error {
		_, err := w.Write(append(line, '\n'))
		return err
	}); err != nil {
		return errors.New("could not write holdout metric")
	}
	return nil
}

func readHoldoutMetric(file string) ([]byte, error) {
	data, ok := readHoldoutData(file, maxHoldoutMetricSize)
	line := data
	if body, terminated := bytes.CutSuffix(line, []byte("\n")); terminated {
		line = bytes.TrimSuffix(body, []byte("\r"))
	}
	var metric holdoutMetric
	fields := metric.countsAndRate()
	fields["time"] = &metric.Time
	fields["product_commit"] = &metric.ProductCommit
	fields["baseline"] = &metric.Baseline
	if !ok || bytes.ContainsAny(line, "\r\n") || !decodeHoldoutFields(line, fields, "pending_steps") ||
		!metric.validMetadata() || !metric.validCountsAndRate() {
		return nil, errMetric
	}
	return data, nil
}

// CheckHoldoutMetric validates the single line that may leave a holdout run.
func CheckHoldoutMetric(file string) error {
	_, err := readHoldoutMetric(file)
	return err
}

// PublishHoldoutMetric creates the validated aggregate for this run attempt.
func (s *Store) PublishHoldoutMetric(ctx context.Context, name, file string) error {
	data, err := readHoldoutMetric(file)
	if err != nil {
		return err
	}
	if !corpusName.MatchString(name) || !corpusRunNumber.MatchString(s.runID) || !corpusRunNumber.MatchString(s.runAttempt) {
		return errors.New("invalid holdout metric destination")
	}
	object := "corpus/" + name + "/holdout/metrics/" + s.runID + "-" + s.runAttempt + ".json"
	if err := s.createCorpusObject(ctx, object, bytes.NewReader(data), int64(len(data)), "application/json"); err != nil {
		return errors.New("could not publish holdout metric")
	}
	return nil
}
