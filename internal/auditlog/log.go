// Package auditlog builds and verifies the factory's chained JSON Lines logs.
package auditlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	MaxBytes     = 1 << 20
	MaxLineBytes = 64 << 10
)

var (
	runNumber     = regexp.MustCompile(`^[0-9]+$`)
	objectPattern = regexp.MustCompile(`^audit/[0-9]{4}-(0[1-9]|1[0-2])/[0-9]+-[0-9]+-(work|check|reflect|external|recover|reconcile)\.jsonl$`)
	unsafeOutput  = regexp.MustCompile(`[^A-Za-z0-9 _.:/-]`)
)

func ValidObjectName(name string) bool { return objectPattern.MatchString(name) }

func ValidStage(stage string) bool {
	_, err := ObjectName("2000-01", "1", "1", stage)
	return err == nil
}

// SafeOutput makes a stop reason safe for a single GitHub output line.
func SafeOutput(value string) string {
	clean := unsafeOutput.ReplaceAllString(value, "")
	return clean[:min(len(clean), 200)]
}

func ObjectName(month, runID, runAttempt, stage string) (string, error) {
	name := fmt.Sprintf("audit/%s/%s-%s-%s.jsonl", month, runID, runAttempt, stage)
	if !ValidObjectName(name) {
		return "", errors.New("invalid audit month, run ID, run attempt, or stage")
	}
	return name, nil
}

type Line struct {
	Seq        int             `json:"seq"`
	Time       string          `json:"time"`
	Stage      string          `json:"stage"`
	RunID      string          `json:"run_id"`
	RunAttempt string          `json:"run_attempt"`
	WorkID     string          `json:"work_id"`
	Event      string          `json:"event"`
	Data       json.RawMessage `json:"data"`
	Prev       string          `json:"prev"`
}

type Builder struct {
	line   Line
	log    []byte
	closed bool
}

func New(stage, runID, runAttempt, workID string, now time.Time) (*Builder, error) {
	if _, err := ObjectName(now.UTC().Format("2006-01"), runID, runAttempt, stage); err != nil {
		return nil, err
	}
	return &Builder{line: Line{
		Time: now.UTC().Format(time.RFC3339), Stage: stage,
		RunID: runID, RunAttempt: runAttempt, WorkID: workID,
	}}, nil
}

func (b *Builder) Append(event string, data map[string]any) error {
	if event == "end" || event == "" || b.closed {
		return errors.New("cannot append audit event")
	}
	if data == nil {
		data = map[string]any{}
	}
	return b.append(event, data)
}

func (b *Builder) append(event string, data map[string]any) error {
	line := b.line
	line.Seq++
	line.Event = event
	var err error
	line.Data, err = json.Marshal(data)
	if err != nil {
		return errors.New("could not encode audit event data")
	}
	encoded, err := json.Marshal(line)
	if err != nil {
		return errors.New("could not encode audit line")
	}
	if len(encoded) > MaxLineBytes || len(b.log)+len(encoded)+1 > MaxBytes {
		return errors.New("audit log exceeds size limit")
	}
	b.log = append(append(b.log, encoded...), '\n')
	b.line.Seq, b.line.Prev = line.Seq, digest(encoded)
	return nil
}

func (b *Builder) Bytes() ([]byte, error) {
	if !b.closed {
		if err := b.append("end", map[string]any{"lines": b.line.Seq}); err != nil {
			return nil, err
		}
		b.closed = true
	}
	return bytes.Clone(b.log), nil
}

func Verify(data []byte) ([]Line, error) {
	if len(data) > MaxBytes || len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, errors.New("invalid audit log size or missing final newline")
	}
	var lines []Line
	var prev string
	for raw := range bytes.SplitSeq(data[:len(data)-1], []byte("\n")) {
		if len(raw) > MaxLineBytes {
			return nil, errors.New("audit line exceeds size limit")
		}
		var line Line
		if json.Unmarshal(raw, &line) != nil || line.Seq != len(lines)+1 || line.Prev != prev ||
			line.Event == "" || !runNumber.MatchString(line.RunID) || !runNumber.MatchString(line.RunAttempt) ||
			!bytes.HasPrefix(line.Data, []byte("{")) {
			return nil, fmt.Errorf("invalid audit line %d", len(lines)+1)
		}
		timestamp, err := time.Parse(time.RFC3339, line.Time)
		if err != nil {
			return nil, fmt.Errorf("invalid audit time on line %d", line.Seq)
		}
		if _, err := ObjectName(timestamp.UTC().Format("2006-01"), line.RunID, line.RunAttempt, line.Stage); err != nil {
			return nil, err
		}
		if len(lines) > 0 {
			first := lines[0]
			if line.Stage != first.Stage || line.RunID != first.RunID || line.RunAttempt != first.RunAttempt ||
				lines[len(lines)-1].Event == "end" {
				return nil, fmt.Errorf("invalid audit run or event on line %d", line.Seq)
			}
		}
		if line.Event == "end" {
			// The end line has no successor to hash it. Its bytes are fixed
			// by the recording metadata, previous digest, and line count.
			end := line
			if len(lines) > 0 {
				end.Time, end.WorkID = lines[0].Time, lines[0].WorkID
			}
			end.Data = fmt.Appendf(nil, `{"lines":%d}`, len(lines))
			want, _ := json.Marshal(end)
			if !bytes.Equal(raw, want) {
				return nil, errors.New("invalid audit end line")
			}
		}
		lines = append(lines, line)
		prev = digest(raw)
	}
	if lines[len(lines)-1].Event != "end" {
		return nil, errors.New("missing audit end line")
	}
	return lines, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
