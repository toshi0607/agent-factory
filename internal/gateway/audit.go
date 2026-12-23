package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	intent    = "intent"
	forwarded = "forwarded"
	refused   = "refused"
)

type auditRecord struct {
	Seq            uint64    `json:"seq"`
	Time           time.Time `json:"time"`
	Service        string    `json:"service"`
	Method         string    `json:"method"`
	Category       string    `json:"category"`
	Resources      []string  `json:"resources"`
	ResourceSHA256 []string  `json:"resource_sha256"`
	Decision       string    `json:"decision"`
	RuleID         string    `json:"rule_id"`
	UpstreamCode   string    `json:"upstream_code"`
	RequestSHA256  string    `json:"request_sha256"`
	ResponseSHA256 string    `json:"response_sha256"`
	RequestBytes   int       `json:"request_bytes"`
	ResponseBytes  int       `json:"response_bytes"`
	DurationMS     int64     `json:"duration_ms"`

	receiver bool // A receiver log call, which reaches no Google API and spends no budget.
}

type CategoryCounts struct {
	Forwarded uint64 `json:"forwarded"`
	Refused   uint64 `json:"refused"`
}

// Summary counts final decisions. An empty category denotes calls refused
// before the policy identified a category. Intents are not counted twice.
type Summary struct {
	WorkID        string                    `json:"work_id"`
	Month         string                    `json:"month"`
	Categories    map[string]CategoryCounts `json:"categories"`
	Rules         map[string]uint64         `json:"rules"`
	ReceiverCalls uint64                    `json:"receiver_calls,omitzero"` // Forwarded receiver log calls, outside Categories.
	FirstSeq      uint64                    `json:"first_seq"`
	LastSeq       uint64                    `json:"last_seq"`
	CleanShutdown bool                      `json:"clean_shutdown"`
	Denials       uint64                    `json:"denials"`
	StopSet       bool                      `json:"stop_set"`
	AuditError    bool                      `json:"audit_error,omitzero"`
}

type auditLog struct {
	mu      sync.Mutex
	file    *os.File
	err     error
	summary Summary
}

func openAudit(path string) (*auditLog, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	// Persist the directory entry as well as syncing each intent's data.
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return &auditLog{file: f, summary: Summary{
		Categories: make(map[string]CategoryCounts),
		Rules:      make(map[string]uint64),
	}}, nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func digest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (a *auditLog) append(rec *auditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if rec.Seq == 0 {
		a.summary.LastSeq++
		rec.Seq = a.summary.LastSeq
		if a.summary.FirstSeq == 0 {
			a.summary.FirstSeq = rec.Seq
		}
	}
	// A failed write could have left a partial line. Keep refusing calls
	// until the process is shut down and the log can be inspected.
	if a.err == nil {
		a.err = json.NewEncoder(a.file).Encode(rec)
		if a.err == nil && rec.Decision == intent {
			a.err = a.file.Sync()
		}
	}
	if rec.receiver && rec.Decision == forwarded {
		a.summary.ReceiverCalls++
		if a.err != nil {
			a.summary.Rules["audit"]++
		}
		return a.err
	}
	if rec.Decision != intent {
		counts := a.summary.Categories[rec.Category]
		if rec.Decision == forwarded {
			counts.Forwarded++
		} else {
			counts.Refused++
		}
		a.summary.Categories[rec.Category] = counts
		if a.err != nil {
			a.summary.Rules["audit"]++
		} else if rec.RuleID != "" {
			a.summary.Rules[rec.RuleID]++
		}
	}
	return a.err
}

func (a *auditLog) close() (Summary, error) {
	err := errors.Join(a.err, a.file.Sync(), a.file.Close())
	a.summary.CleanShutdown = err == nil
	a.summary.AuditError = err != nil
	return a.summary, err
}
