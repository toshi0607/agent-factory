package factorystate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/auditlog"
)

const (
	MaxAuditObjects = 5000
	heartbeatObject = "reconcile/last-run.json"
)

type AuditObject struct {
	Name       string
	Size       int64
	Generation int64
	// Created is set by Cloud Storage, not by the writer.
	Created time.Time
}

// ListAudits lists one UTC month's objects, including malformed audit names.
func (s *Store) ListAudits(ctx context.Context, month string) ([]AuditObject, error) {
	const operation = "list audit objects"
	if !ValidLedgerMonth(month) {
		return nil, errors.New("invalid audit month")
	}
	prefix := "audit/" + month + "/"
	query := url.Values{"prefix": {prefix}, "fields": {"items(name,size,generation,timeCreated),nextPageToken"}}
	base := strings.TrimSuffix(s.objects.objectURL(""), "/") + "?"
	var objects []AuditObject
	seen := make(map[string]bool)
	for range MaxAuditObjects {
		var page struct {
			Items []struct {
				Name       string `json:"name"`
				Size       string `json:"size"`
				Generation string `json:"generation"`
				Created    string `json:"timeCreated"`
			} `json:"items"`
			Next string `json:"nextPageToken"`
		}
		err := s.objects.retry(ctx, readAttempts, func(ctx context.Context) error {
			resp, err := s.objects.send(ctx, http.MethodGet, base+query.Encode(), nil, operation)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return responseError(resp, operation)
			}
			const limit = 4 << 20
			data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
			if err != nil {
				return errTransport
			}
			if len(data) > limit || decodeObject(data, &page) != nil {
				return errors.New("invalid audit object listing response")
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(objects)+len(page.Items) > MaxAuditObjects {
			return nil, errors.New("audit object listing exceeds 5000 objects")
		}
		for _, item := range page.Items {
			size, sizeErr := strconv.ParseInt(item.Size, 10, 64)
			generation, generationErr := strconv.ParseInt(item.Generation, 10, 64)
			created, createdErr := time.Parse(time.RFC3339Nano, item.Created)
			if sizeErr != nil || size < 0 || generationErr != nil || generation < 1 || createdErr != nil ||
				!strings.HasPrefix(item.Name, prefix) || len(item.Name) > 1024 {
				return nil, errors.New("invalid audit object metadata")
			}
			objects = append(objects, AuditObject{item.Name, size, generation, created.UTC()})
		}
		if page.Next == "" {
			return objects, nil
		}
		if seen[page.Next] {
			return nil, errors.New("audit object listing repeated a page token")
		}
		seen[page.Next] = true
		query.Set("pageToken", page.Next)
	}
	return nil, errors.New("audit object listing exceeds page limit")
}

// ReadAudit returns nil data for an object whose listed bytes are unavailable
// (missing, oversized, or changed). Transport and permission errors propagate.
func (s *Store) ReadAudit(ctx context.Context, object AuditObject) ([]byte, error) {
	if !auditlog.ValidObjectName(object.Name) {
		return nil, errors.New("invalid audit object name")
	}
	if object.Size > auditlog.MaxBytes {
		return nil, nil
	}
	data, generation, found, err := s.objects.Get(ctx, object.Name)
	if _, tooLarge := errors.AsType[*objectTooLarge](err); tooLarge {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !found || generation != object.Generation || int64(len(data)) != object.Size {
		return nil, nil
	}
	return data, nil
}

// ProbeAuditOverwrite tries the exact bytes just created by PutAudit.
// A stage with immutable audit access must get HTTP 403.
func (s *Store) ProbeAuditOverwrite(ctx context.Context, name string, data []byte) (denied bool, err error) {
	const operation = "probe audit overwrite"
	if !auditlog.ValidObjectName(name) || len(data) == 0 || len(data) > auditlog.MaxBytes {
		return false, errors.New("invalid audit overwrite probe")
	}
	ctx, cancel := context.WithTimeout(ctx, s.objects.google.timeout)
	defer cancel()
	target := s.objects.uploadURL(name, make(url.Values))
	resp, err := s.objects.send(ctx, http.MethodPost, target, data, operation)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden:
		return true, nil
	case http.StatusOK:
		return false, nil
	default:
		return false, responseError(resp, operation)
	}
}

// PutReconcileHeartbeat creates or replaces only the reconciliation heartbeat.
func (s *Store) PutReconcileHeartbeat(ctx context.Context, now time.Time, status, runID string) error {
	if (status != "match" && status != "mismatch" && status != "partial") || runID == "" || !stopRunNumber.MatchString(runID) {
		return errors.New("invalid reconciliation heartbeat")
	}
	data, err := json.Marshal(struct {
		Time   string `json:"time"`
		Status string `json:"status"`
		RunID  string `json:"run_id"`
	}{now.UTC().Format(time.RFC3339), status, runID})
	if err != nil {
		return errors.New("could not encode reconciliation heartbeat")
	}
	_, generation, found, err := s.objects.Get(ctx, heartbeatObject)
	if err != nil {
		return err
	}
	if found {
		return s.objects.Replace(ctx, heartbeatObject, data, generation)
	}
	created, err := s.objects.Create(ctx, heartbeatObject, data)
	if err == nil && !created {
		return errors.New("reconciliation heartbeat was created concurrently")
	}
	return err
}
