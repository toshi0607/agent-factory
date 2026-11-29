package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

const testToken = "synthetic-token"
const issuesPath = "/repos/example/repo/issues"

func tokenEnv(key string) string {
	if key == "GITHUB_TOKEN" {
		return testToken
	}
	return ""
}

func issueArgs() []string {
	return []string{"issue", "-repo", "example/repo", "-kind", "stopped", "-stage", "work-start",
		"-reason", "auth precheck failed", "-run-url", "https://github.com/example/repo/actions/runs/123", "-work-id", "work-1"}
}

func TestNotifyIssue(t *testing.T) {
	type reply struct {
		method, path string
		status       int
		body         string
	}
	list := reply{http.MethodGet, issuesPath, 200, `[]`}
	create := reply{http.MethodPost, issuesPath, 201, `{"number":7}`}
	create422 := reply{http.MethodPost, issuesPath, 422, `{"message":"private API detail"}`}
	label := reply{http.MethodPost, "/repos/example/repo/labels", 201, ""}
	label422 := reply{http.MethodPost, "/repos/example/repo/labels", 422, ""}
	for _, tc := range []struct {
		name      string
		replies   []reply
		created   bool
		wantError bool
	}{
		{"create", []reply{list, create}, true, false},
		{"if missing without existing issue", []reply{list, create}, true, false},
		{"if missing with existing issue", []reply{{http.MethodGet, issuesPath, 200, `[{"number":7}]`}}, false, false},
		{"create missing label", []reply{list, create422, label, create}, true, false},
		{"label creation race", []reply{list, create422, label422, create}, true, false},
		{"comment", []reply{
			{http.MethodGet, issuesPath, 200, `[{"number":7}]`},
			{http.MethodPost, issuesPath + "/7/comments", 201, ""},
		}, false, false},
		{"skip pull request", []reply{
			{http.MethodGet, issuesPath, 200, `[{"number":8,"pull_request":{}}]`},
			{http.MethodGet, issuesPath, 200, `[{"number":7}]`},
			{http.MethodPost, issuesPath + "/7/comments", 201, ""},
		}, false, false},
		{"only retry once", []reply{list, create422, label, create422}, false, true},
		{"reject redirect", []reply{{http.MethodGet, issuesPath, 302, ""}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			var calls, lists int
			transport := transportFunc(func(req *http.Request) (*http.Response, error) {
				if calls == len(tc.replies) {
					t.Fatal("unexpected extra API request")
				}
				r := tc.replies[calls]
				calls++
				if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.URL.Path != r.path ||
					req.Method != r.method || req.Header.Get("Authorization") != "Bearer "+testToken {
					t.Fatal("wrong GitHub API request")
				}
				switch {
				case req.Method == http.MethodGet:
					lists++
					q := req.URL.Query()
					if q.Get("state") != "open" || q.Get("labels") != "factory:stopped" || q.Get("per_page") != "1" ||
						lists == 1 && q.Get("page") != "" || lists == 2 && q.Get("page") != "2" {
						t.Errorf("wrong list query: %s", req.URL.RawQuery)
					}
				case strings.HasSuffix(r.path, "/labels"):
					var payload map[string]string
					if json.NewDecoder(req.Body).Decode(&payload) != nil || payload["name"] != "factory:stopped" {
						t.Fatal("wrong label payload")
					}
				default:
					var payload struct {
						Title  string
						Body   string
						Labels []string
					}
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
						t.Fatal(err)
					}
					if r.path == issuesPath && (payload.Title != "Factory stopped: work-start" ||
						!slices.Equal(payload.Labels, []string{"factory:stopped"})) {
						t.Fatalf("wrong issue fields: %+v", payload)
					}
					const want = "The factory stopped during work-start. The reason was auth precheck failed. The work ID is work-1.\n\n" +
						"See the workflow run at https://github.com/example/repo/actions/runs/123.\n\n" +
						"The stop flag is stored at `stop/flag.json`. To resume, a human checks the cause and deletes the stop flag object.\n"
					if payload.Body != want {
						t.Fatalf("wrong issue body: %q", payload.Body)
					}
				}
				return &http.Response{StatusCode: r.status,
					Header: http.Header{"Location": {"https://example.invalid/" + testToken}},
					Body:   io.NopCloser(strings.NewReader(r.body))}, nil
			})
			args := issueArgs()
			if tc.name == "if missing with existing issue" || tc.name == "if missing without existing issue" {
				args = append(args, "-if-missing")
			}
			err := run(t.Context(), args, tokenEnv, transport, &out)
			if calls != len(tc.replies) || (err != nil) != tc.wantError {
				t.Fatalf("calls = %d, error = %v", calls, err)
			}
			if tc.wantError {
				if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), testToken) || out.Len() != 0 {
					t.Fatal("notification exposed API details")
				}
				return
			}
			var result struct {
				Issue   int
				Created bool
			}
			if json.Unmarshal([]byte(out.String()), &result) != nil || result.Issue != 7 || result.Created != tc.created {
				t.Fatalf("wrong result: %s", &out)
			}
		})
	}
}

func TestNotifyRejectsUnsafeInputs(t *testing.T) {
	for _, tc := range []struct{ flag, value string }{
		{"-kind", "unknown"}, {"-repo", "example/.."}, {"-repo", "example/repo?key=secret"},
		{"-stage", "external\nnew line"}, {"-reason", "<script>"}, {"-reason", strings.Repeat("a", 201)},
		{"-work-id", "id%id"}, {"-run-url", "http://github.com/example/repo"},
		{"-run-url", "https://github.com.evil.invalid/repo"}, {"-run-url", "https://github.com/example/repo?query=1"},
	} {
		t.Run(tc.flag+"/"+tc.value, func(t *testing.T) {
			args := append(issueArgs(), tc.flag, tc.value)
			transport := transportFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid input reached the network")
				return nil, nil
			})
			err := run(t.Context(), args, tokenEnv, transport, io.Discard)
			if err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

func TestNotifySanitizesTransportError(t *testing.T) {
	err := run(t.Context(), issueArgs(), tokenEnv, transportFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("specific private detail " + testToken)
	}), io.Discard)
	if err == nil || err.Error() != "GitHub request failed" {
		t.Fatalf("transport error = %v", err)
	}
}

func TestNotifyTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name            string
		request, budget time.Duration
	}{
		{"request", 11 * time.Second, 10 * time.Second},
		{"overall", 9 * time.Second, 40 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := transportFunc(func(req *http.Request) (*http.Response, error) {
					select {
					case <-req.Context().Done():
						return nil, req.Context().Err()
					case <-time.After(tc.request):
						// Keep making requests by returning a labeled pull request.
						return &http.Response{StatusCode: http.StatusOK,
							Body: io.NopCloser(strings.NewReader(`[{"number":8,"pull_request":{}}]`))}, nil
					}
				})
				start := time.Now()
				err := run(t.Context(), issueArgs(), tokenEnv, transport, io.Discard)
				if got := time.Since(start); err == nil || got != tc.budget {
					t.Fatalf("notify returned %v after %s, want a timeout after %s", err, got, tc.budget)
				}
			})
		})
	}
}
