package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/claude"
	"github.com/toshi0607/agent-factory/internal/claudeauth"
	"github.com/toshi0607/agent-factory/internal/factorystate"
)

func TestStartAuthPrecheck(t *testing.T) {
	t.Chdir("../..")
	cfg, dir, _ := preparedFiles(t)
	for _, tc := range []struct {
		caseName, where string
		status, exit    int
		stop, noState   bool
	}{
		{"success", "", 200, exitInProgress, false, false},
		{"bad exchange request", "exchange", 400, exitStopped, true, false},
		{"unauthorized exchange", "exchange", 401, exitStopped, true, false},
		{"forbidden exchange", "exchange", 403, exitStopped, true, false},
		{"rate limited exchange", "exchange", 429, exitStateError, false, false},
		{"exchange unavailable", "exchange", 503, exitStateError, false, false},
		{"exchange transport failure", "exchange", 0, exitStateError, false, false},
		{"OIDC forbidden", "oidc", 403, exitStateError, false, false},
		{"unauthorized API", "api", 401, exitStopped, true, false},
		{"forbidden API", "api", 403, exitStopped, true, false},
		{"stop write failed", "api", 403, exitStateError, true, false},
		{"bad API request", "api", 400, exitStateError, false, false},
		{"rate limited API", "api", 429, exitStateError, false, false},
		{"API unavailable", "api", 503, exitStateError, false, false},
		{"API transport failure", "api", 0, exitStateError, false, false},
		{"unconfigured state", "api", 403, exitStateError, false, true},
	} {
		for _, candidate := range []string{"managed-agents", workerCandidate} {
			t.Run(tc.caseName+"/"+candidate, func(t *testing.T) {
				statePath := filepath.Join(t.TempDir(), "state.json")
				clock := testClock()
				store := &fakeFactory{}
				if tc.stop && tc.exit == exitStateError {
					store.stopErr = errors.New("private stop write error")
				}
				if tc.exit == exitInProgress {
					store.record = &factorystate.InProgress{WorkID: "existing-work"}
				}
				r := runner{clock: clock}
				if candidate == workerCandidate {
					r = workerTestRunner(t, clock, func(http.ResponseWriter, *http.Request) {
						t.Fatal("worker contacted before a successful precheck and Begin")
					})
				}
				base := "https://api.example.invalid"
				var requests []string
				client := &http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
					if len(store.calls) > 0 && !slices.Equal(store.calls, []string{"Stopped"}) {
						t.Fatalf("state was mutated before precheck: %v", store.calls)
					}
					var step, body string
					switch req.Method + " " + req.URL.RequestURI() {
					case "GET /oidc?audience=federation":
						step = "oidc"
						claims := fmt.Sprintf(`{"exp":%d,"job_workflow_sha":%q}`, clock.Now().Add(time.Minute).Unix(), factoryCommit)
						body = fmt.Sprintf(`{"value":"header.%s.signature"}`, base64.RawURLEncoding.EncodeToString([]byte(claims)))
					case "POST /v1/oauth/token":
						step, body = "exchange", `{"access_token":"fake-access","token_type":"Bearer","expires_in":300}`
					case "GET /v1/agents?limit=1":
						step, body = "api", `{"data":[]}`
						if req.Header.Get("Authorization") != "Bearer fake-access" {
							t.Fatal("precheck did not use the exchanged token")
						}
					default:
						t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
					}
					requests = append(requests, step)
					if step == tc.where && tc.status == 0 {
						return nil, errors.New("private transport error")
					}
					response := clientFor(func(*http.Request) (int, string) {
						if step == tc.where {
							return tc.status, `{"message":"private response"}`
						}
						return http.StatusOK, body
					})
					return response.Transport.RoundTrip(req)
				})}
				auth := claudeauth.NewFederation(base, client, claudeauth.Config{
					OIDCURL: base + "/oidc", OIDCRequestToken: "fake-oidc",
					Audience: "federation", FederationRuleID: "rule", OrganizationID: "org", ExpectedWorkflowSHA: factoryCommit, Now: clock.Now,
				})
				r.api = claude.New(base, client, auth)
				if !tc.noState {
					r.factory = store
				}
				err := r.start(t.Context(), cfg, "fixer", candidate, dir, statePath, 0, 0)
				if err == nil || exitCode(err) != tc.exit || strings.Contains(err.Error(), "private") {
					t.Fatalf("start returned %v (exit %d), want %d", err, exitCode(err), tc.exit)
				}
				wantRequests := []string{"oidc", "exchange", "api"}
				if end := slices.Index(wantRequests, tc.where); end >= 0 {
					wantRequests = wantRequests[:end+1]
				}
				if !slices.Equal(requests, wantRequests) {
					t.Fatalf("requests = %v, want %v", requests, wantRequests)
				}
				var calls []string
				if !tc.noState {
					calls = append(calls, "Stopped")
				}
				if tc.stop {
					calls = append(calls, "Stop")
					if store.stopErr != nil {
						if !strings.Contains(err.Error(), "could not write the stop flag") || store.stop != nil {
							t.Fatalf("stop = %+v, error = %v", store.stop, err)
						}
					} else if err.Error() != "factory stopped: auth precheck failed" || store.stop == nil ||
						store.stop.Reason != "auth precheck failed" || store.stop.SetBy != "work-start" || store.stop.WorkID != "" {
						t.Fatalf("stop = %+v, error = %v", store.stop, err)
					}
				}
				if tc.exit == exitInProgress {
					calls = append(calls, "Begin")
				}
				if !slices.Equal(store.calls, calls) {
					t.Fatalf("state calls = %v, want %v", store.calls, calls)
				}
				if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("left state file: %v", err)
				}
			})
		}
	}
}
