// Package gcprest reads Cloud Logging entries and recording resource names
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

	"github.com/toshi0607/agent-factory/internal/recordservice"
)

const (
	loggingURL       = "https://logging.googleapis.com/v2/entries:list"
	requestTimeout   = 30 * time.Second
	errorBodyLimit   = 16 << 10
	pageBodyLimit    = 8 << 20
	maxPages         = 50
	logPageSize      = 1000
	resourcePageSize = 250
	locationPageSize = 100 // Cloud Tasks answers INVALID_ARGUMENT to 200.
)

var allowedHosts = func() map[string]bool {
	hosts := map[string]bool{"logging.googleapis.com": true, "monitoring.googleapis.com": true}
	for _, service := range recordservice.Services() {
		hosts[service.Host] = true
	}
	return hosts
}()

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
		ServiceName  string `json:"serviceName"`
		ResourceName string `json:"resourceName"`
		Status       *struct {
			Code *int32 `json:"code"`
		} `json:"status"`
		Request LogRequest `json:"request"`
	} `json:"protoPayload"`
}

// LogRequest holds the queue name of a logged request, or "" for a request
// without one. Its shape depends on the method, so any shape is accepted.
type LogRequest struct {
	QueueName string
}

func (r *LogRequest) UnmarshalJSON(data []byte) error {
	var request struct {
		Queue struct {
			Name string `json:"name"`
		} `json:"queue"`
	}
	r.QueueName = ""
	if json.Unmarshal(data, &request) == nil {
		r.QueueName = request.Queue.Name
	}
	return nil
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

// ListResourceNames lists project-wide resources of the registered service.
// For regional services it discovers the project's locations before listing.
func (c *Client) ListResourceNames(ctx context.Context, service recordservice.Service, project, filter string) ([]string, error) {
	if !projectID.MatchString(project) {
		return nil, errors.New("list recording resources: invalid project")
	}
	root := "projects/" + project
	base := "https://" + service.Host + "/" + service.Version + "/"
	parents := []string{root}
	if service.Regional {
		locations, err := c.listResources(ctx, base+root, "locations", "", locationPageSize)
		if err != nil {
			return nil, err
		}
		parents = nil
		for _, location := range locations {
			parent := root + "/locations/" + location.LocationID
			if service.Parent(parent, project) != parent {
				return nil, errors.New("locations.list: invalid location")
			}
			parents = append(parents, parent)
		}
	}
	var names []string
	for _, parent := range parents {
		items, err := c.listResources(ctx, base+parent, service.Collection, filter, resourcePageSize)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			names = append(names, item.Name)
		}
	}
	return names, nil
}

type resourceItem struct {
	Name       string `json:"name"`
	LocationID string `json:"locationId"`
}

func (c *Client) listResources(ctx context.Context, parent, collection, filter string, pageSize int) ([]resourceItem, error) {
	operation := collection + ".list"
	query := url.Values{"pageSize": {fmt.Sprint(pageSize)}}
	if filter != "" {
		query.Set("filter", filter)
	}
	var items []resourceItem
	for range maxPages {
		target := parent + "/" + collection + "?" + query.Encode()
		var page map[string]json.RawMessage
		if err := c.call(ctx, http.MethodGet, target, nil, operation, &page); err != nil {
			return nil, err
		}
		var next string
		var batch []resourceItem
		if raw, ok := page[collection]; ok && json.Unmarshal(raw, &batch) != nil {
			return nil, errors.New(operation + ": invalid resource list")
		}
		if raw, ok := page["nextPageToken"]; ok && json.Unmarshal(raw, &next) != nil {
			return nil, errors.New(operation + ": invalid page token")
		}
		items = append(items, batch...)
		if next == "" {
			return items, nil
		}
		query.Set("pageToken", next)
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
