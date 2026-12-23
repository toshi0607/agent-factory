package factorystate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/toshi0607/agent-factory/internal/delivery"
)

const maxRerecordMetricSize = 2 << 10

var errRerecordMetric = errors.New("invalid re-recording metric")

// RerecordCounts are the aggregates shared by both modes.
type RerecordCounts struct {
	Scenarios     int `json:"scenarios"`
	ExcludedCount int `json:"excluded_count"`
	// CarriedOverCount counts scenarios that a pass did not record and that
	// keep their previous recording. They are not in ExcludedCount.
	CarriedOverCount int `json:"carried_over_count"`
	Steps            int `json:"steps"`
	ChangedSteps     int `json:"changed_steps"`
	NewSteps         int `json:"new_steps"`
}

func (c *RerecordCounts) fields() map[string]any {
	return map[string]any{
		"scenarios": &c.Scenarios, "excluded_count": &c.ExcludedCount, "carried_over_count": &c.CarriedOverCount, "steps": &c.Steps,
		"changed_steps": &c.ChangedSteps, "new_steps": &c.NewSteps,
	}
}

func (c RerecordCounts) valid() bool {
	return c.Scenarios >= 0 && c.ExcludedCount >= 0 && c.ExcludedCount <= c.Scenarios &&
		c.CarriedOverCount >= 0 && c.CarriedOverCount <= c.Scenarios-c.ExcludedCount &&
		c.Steps >= 0 && c.ChangedSteps >= 0 && c.ChangedSteps <= c.Steps &&
		c.NewSteps >= 0 && c.NewSteps <= c.Steps-c.ChangedSteps &&
		(c.Scenarios > c.ExcludedCount || c.Steps == 0)
}

type rerecordTraining struct {
	RerecordCounts
	MatchingBefore int `json:"matching_before"`
	MatchingAfter  int `json:"matching_after"`
	TicketsOpened  int `json:"tickets_opened"`
	TicketsClosed  int `json:"tickets_closed"`
}

func (t *rerecordTraining) fields() map[string]any {
	fields := t.RerecordCounts.fields()
	fields["matching_before"] = &t.MatchingBefore
	fields["matching_after"] = &t.MatchingAfter
	fields["tickets_opened"] = &t.TicketsOpened
	fields["tickets_closed"] = &t.TicketsClosed
	return fields
}

type rerecordMetric struct {
	Time          string           `json:"time"`
	ProductCommit string           `json:"product_commit"`
	Baseline      string           `json:"baseline"`
	Training      rerecordTraining `json:"training"`
	Holdout       RerecordCounts   `json:"holdout"`
}

func (m rerecordMetric) valid() bool {
	_, err := time.Parse(time.RFC3339, m.Time)
	t := m.Training
	return err == nil && holdoutTime.MatchString(m.Time) && holdoutCommit.MatchString(m.ProductCommit) &&
		validBaseline(m.Baseline) && t.valid() && m.Holdout.valid() &&
		t.MatchingBefore >= 0 && t.MatchingAfter >= 0 && t.MatchingAfter <= t.Steps &&
		t.TicketsOpened >= 0 && t.TicketsClosed >= 0
}

// CheckRerecordMetric validates one line with exactly the aggregate fields.
func CheckRerecordMetric(file string) error {
	data, ok := readHoldoutData(file, maxRerecordMetricSize)
	line := bytes.TrimSuffix(data, []byte("\n"))
	var m rerecordMetric
	var training, holdout json.RawMessage
	if !ok || bytes.ContainsAny(line, "\r\n") ||
		!decodeHoldoutFields(line, map[string]any{
			"time": &m.Time, "product_commit": &m.ProductCommit, "baseline": &m.Baseline,
			"training": &training, "holdout": &holdout,
		}) ||
		!decodeHoldoutFields(training, m.Training.fields()) ||
		!decodeHoldoutFields(holdout, m.Holdout.fields()) || !m.valid() {
		return errRerecordMetric
	}
	return nil
}

// WriteRerecordMetric combines the comparison reports and replay counts.
func WriteRerecordMetric(training, holdout, before, after, commit, baseline, stamp, out string) error {
	m := rerecordMetric{Time: stamp, ProductCommit: commit, Baseline: baseline}
	var trainingMode, holdoutMode string
	var excluded, changed []json.RawMessage
	fields := m.Training.RerecordCounts.fields()
	fields["mode"] = &trainingMode
	fields["excluded"] = &excluded
	fields["changed"] = &changed
	data, ok := readHoldoutData(training, MaxReportSize)
	if !ok || !decodeHoldoutFields(data, fields) || trainingMode != "training" ||
		len(excluded) != m.Training.ExcludedCount || len(changed) != m.Training.ChangedSteps {
		return errRerecordMetric
	}
	fields = m.Holdout.fields()
	fields["mode"] = &holdoutMode
	data, ok = readHoldoutData(holdout, maxRerecordMetricSize)
	if !ok || !decodeHoldoutFields(data, fields) || holdoutMode != "holdout" {
		return errRerecordMetric
	}
	var previous struct {
		Mode     string `json:"mode"`
		Steps    *int   `json:"steps"`
		Matching *int   `json:"matching_steps"`
	}
	data, ok = readHoldoutData(before, MaxReportSize)
	if !ok || decodeObject(data, &previous) != nil || previous.Mode != "training" ||
		previous.Steps == nil || previous.Matching == nil || *previous.Matching < 0 || *previous.Matching > *previous.Steps {
		return errRerecordMetric
	}
	m.Training.MatchingBefore = *previous.Matching
	var steps, pending, open int
	data, ok = readHoldoutData(after, maxRerecordMetricSize)
	if !ok || !decodeHoldoutFields(data, map[string]any{
		"steps": &steps, "matching_steps": &m.Training.MatchingAfter,
		"pending_steps": &pending, "tickets_open": &open,
		"opened": &m.Training.TicketsOpened, "closed": &m.Training.TicketsClosed,
	}) || pending < 0 || open < m.Training.TicketsOpened || steps < 0 ||
		pending > steps || m.Training.MatchingAfter > steps-pending || steps > m.Training.Steps || !m.valid() {
		return errRerecordMetric
	}
	line, err := json.Marshal(m)
	if err != nil || len(line)+1 > maxRerecordMetricSize {
		return errRerecordMetric
	}
	if err := delivery.WriteAtomic(out, func(w io.Writer) error {
		_, err := w.Write(append(line, '\n'))
		return err
	}); err != nil {
		return errors.New("could not write re-recording metric")
	}
	return nil
}
