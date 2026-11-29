package gcprest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// WriteReconcilePoint writes one INT64 gauge sample for a completed comparison.
func (c *Client) WriteReconcilePoint(ctx context.Context, project, status string, now time.Time) error {
	const operation = "Cloud Monitoring timeSeries.create"
	if !projectID.MatchString(project) || (status != "match" && status != "mismatch" && status != "partial") {
		return errors.New(operation + ": invalid project or status")
	}
	body, err := json.Marshal(map[string]any{
		"timeSeries": []any{map[string]any{
			"metric": map[string]any{
				"type": "custom.googleapis.com/factory/reconcile_run", "labels": map[string]string{"status": status},
			},
			"resource":   map[string]any{"type": "global", "labels": map[string]string{"project_id": project}},
			"metricKind": "GAUGE",
			"valueType":  "INT64",
			"points": []any{map[string]any{
				"interval": map[string]string{"endTime": now.UTC().Format(time.RFC3339Nano)},
				"value":    map[string]string{"int64Value": "1"},
			}},
		}},
	})
	if err != nil {
		return errors.New(operation + ": could not encode the request")
	}
	target := "https://monitoring.googleapis.com/v3/projects/" + project + "/timeSeries"
	return c.call(ctx, http.MethodPost, target, body, operation, nil)
}
