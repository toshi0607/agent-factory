// Package gcprest reads Cloud Logging entries and Secret Manager secret names
// and writes Cloud Monitoring metrics over REST. It reaches only the
// Google hosts it needs, follows no redirects, caps response sizes, and keeps
// request URLs and Google error messages out of its errors.
package gcprest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

const (
	loggingURL       = "https://logging.googleapis.com/v2/entries:list"
	secretManagerURL = "https://secretmanager.googleapis.com/v1/"
	requestTimeout   = 30 * time.Second
	errorBodyLimit   = 16 << 10
	pageBodyLimit    = 8 << 20
	maxPages         = 50
	logPageSize      = 1000
	secretPageSize   = 250
)

var allowedHosts = map[string]bool{
	"logging.googleapis.com":       true,
	"monitoring.googleapis.com":    true,
	"secretmanager.googleapis.com": true,
}

// TokenSource supplies an OAuth access token for the cloud-platform scope.
type TokenSource interface {
	Token(context.Context) (string, error)
}

// HTTPError keeps only the status and a short error code; Google error
// messages can echo the project or the principal.
type HTTPError struct {
	Operation  string
	StatusCode int
	Code       string
}

func (e *HTTPError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: HTTP %d: %s", e.Operation, e.StatusCode, e.Code)
	}
	return fmt.Sprintf("%s: HTTP %d", e.Operation, e.StatusCode)
}

type Client struct {
	http   http.Client
	tokens TokenSource
}

func New(client *http.Client, tokens TokenSource) *Client {
	if client == nil {
		client = http.DefaultClient
	}
	c := &Client{http: *client, tokens: tokens}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// LogEntry holds the audit-log fields used for reconciliation.
type LogEntry struct {
	LogName      string `json:"logName"`
	InsertID     string `json:"insertId"`
	Timestamp    string `json:"timestamp"`
	ProtoPayload struct {
		MethodName   string `json:"methodName"`
		ResourceName string `json:"resourceName"`
		Status       *struct {
			Code *int32 `json:"code"`
		} `json:"status"`
	} `json:"protoPayload"`
}

// StatusCode returns the numeric gRPC status code; an absent status is OK.
func (e LogEntry) StatusCode() int32 {
	if e.ProtoPayload.Status == nil || e.ProtoPayload.Status.Code == nil {
		return 0
	}
	return *e.ProtoPayload.Status.Code
}

var projectID = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// ListLogEntries returns every entry in the project that matches filter,
// following page tokens.
func (c *Client) ListLogEntries(ctx context.Context, project, filter string) ([]LogEntry, error) {
	const operation = "Cloud Logging entries.list"
	if !projectID.MatchString(project) {
		return nil, errors.New(operation + ": invalid project")
	}
	var entries []LogEntry
	token := ""
	for range maxPages {
		body, err := json.Marshal(map[string]any{
			"resourceNames": []string{"projects/" + project},
			"filter":        filter,
			"orderBy":       "timestamp asc",
			"pageSize":      logPageSize,
			"pageToken":     token,
		})
		if err != nil {
			return nil, errors.New(operation + ": could not encode the request")
		}
		var page struct {
			Entries       []LogEntry `json:"entries"`
			NextPageToken string     `json:"nextPageToken"`
		}
		if err := c.call(ctx, http.MethodPost, loggingURL, body, operation, &page); err != nil {
			return nil, err
		}
		entries = append(entries, page.Entries...)
		if page.NextPageToken == "" {
			return entries, nil
		}
		token = page.NextPageToken
	}
	return nil, fmt.Errorf("%s: more than %d pages", operation, maxPages)
}

// ListSecretNames returns the full names of the project's secrets that
// match the Secret Manager list filter.
func (c *Client) ListSecretNames(ctx context.Context, project, filter string) ([]string, error) {
	const operation = "Secret Manager secrets.list"
	if !projectID.MatchString(project) {
		return nil, errors.New(operation + ": invalid project")
	}
	var names []string
	token := ""
	for range maxPages {
		query := url.Values{"pageSize": {fmt.Sprint(secretPageSize)}}
		if filter != "" {
			query.Set("filter", filter)
		}
		if token != "" {
			query.Set("pageToken", token)
		}
		target := secretManagerURL + "projects/" + project + "/secrets?" + query.Encode()
		var page struct {
			Secrets []struct {
				Name string `json:"name"`
			} `json:"secrets"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := c.call(ctx, http.MethodGet, target, nil, operation, &page); err != nil {
			return nil, err
		}
		for _, secret := range page.Secrets {
			names = append(names, secret.Name)
		}
		if page.NextPageToken == "" {
			return names, nil
		}
		token = page.NextPageToken
	}
	return nil, fmt.Errorf("%s: more than %d pages", operation, maxPages)
}

func (c *Client) call(ctx context.Context, method, target string, body []byte, operation string, out any) error {
	token, err := c.tokens.Token(ctx)
	if err != nil || token == "" {
		return errors.New(operation + ": could not obtain an access token")
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return errors.New(operation + ": could not construct the request")
	}
	u := req.URL
	if u.Scheme != "https" || u.User != nil || u.Port() != "" || !allowedHosts[u.Host] {
		return errors.New(operation + ": refusing a request to a host outside the allowlist")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Transport errors carry the request URL.
		return errors.New(operation + ": request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return responseError(resp, operation)
	}
	if out == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, pageBodyLimit+1))
	if err != nil {
		return errors.New(operation + ": could not read the response")
	}
	if len(data) > pageBodyLimit {
		return fmt.Errorf("%s: response exceeds %d bytes", operation, pageBodyLimit)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New(operation + " returned invalid JSON")
	}
	return nil
}

var errorCodePattern = regexp.MustCompile(`^[A-Za-z_]{1,64}$`)

func responseError(resp *http.Response, operation string) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyLimit))
	var body struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	code := ""
	if json.Unmarshal(data, &body) == nil && errorCodePattern.MatchString(body.Error.Status) {
		code = body.Error.Status
	}
	return &HTTPError{Operation: operation, StatusCode: resp.StatusCode, Code: code}
}
