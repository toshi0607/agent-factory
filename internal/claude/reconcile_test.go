package claude_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/claude"
	"github.com/toshi0607/agent-factory/internal/claudeauth"
)

func TestReconcileSessionAndEnvironmentRequests(t *testing.T) {
	const timestamp = "2026-11-28T01:02:03Z"
	since, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	c := claude.New("", &http.Client{Transport: transportFunc(func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		if req.Method != http.MethodGet || req.Header.Get("anthropic-beta") != "managed-agents-2026-04-01" ||
			req.Header.Get("Authorization") != "Bearer synthetic" {
			t.Fatal("wrong Claude reconciliation request")
		}
		var body string
		switch req.URL.Path {
		case "/v1/sessions":
			query := req.URL.Query()
			if query.Get("created_at[gte]") != timestamp || query.Get("include_archived") != "false" || query.Get("limit") == "" {
				t.Fatal("wrong Claude list parameters")
			}
			switch query.Get("page") {
			case "":
				body = fmt.Sprintf(`{"data":[{"id":"sesn_1","created_at":%q,"metadata":{"new_field":true},
					"environment_id":"env_1","agent":{"id":"agent_1","model":"fixture","system":"prompt","tools":[]}}],
					"next_page":"x/y?z","has_more":true}`, timestamp)
			case "x/y?z":
				body = fmt.Sprintf(`{"data":[{"id":"sesn_2","created_at":%q}],"next_page":null}`, timestamp)
			default:
				t.Fatal("wrong Claude cursor")
			}
		case "/v1/environments/env_1":
			body = `{"id":"env_1","config":{"type":"cloud","networking":{"type":"limited","allowed_hosts":["one.invalid"],"extra":"ignored"}}}`
		default:
			t.Fatal("wrong Claude path")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, claudeauth.Static{Header: "Authorization", Value: "Bearer synthetic"})
	sessions, err := c.ListSessions(t.Context(), since)
	if err != nil || len(sessions) != 2 || sessions[0].ID != "sesn_1" || sessions[1].ID != "sesn_2" ||
		sessions[0].Agent.Model != "fixture" || !sessions[1].CreatedAt.Equal(since) {
		t.Fatalf("could not list sessions: %v", err)
	}
	env, err := c.GetEnvironment(t.Context(), sessions[0].EnvironmentID)
	if err != nil || env.Config.Networking.Type != "limited" || !slices.Equal(env.Config.Networking.AllowedHosts, []string{"one.invalid"}) ||
		!slices.Equal(paths, []string{"/v1/sessions", "/v1/sessions", "/v1/environments/env_1"}) {
		t.Fatalf("could not read environment: %v", err)
	}
}

func TestReconcileClaudeRejectsIncompleteResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		env        bool
	}{
		{"missing session ID", `{"data":[{"created_at":"2026-11-28T01:02:03Z"}]}`, 200, false},
		{"missing environment ID", `{"config":{}}`, 200, true},
		{"missing page data", `{"metadata":"ignored"}`, 200, false},
		{"missing cursor", `{"data":[],"has_more":true}`, 200, false},
		{"repeated cursor", `{"data":[],"next_page":"same"}`, 200, false},
		{"unauthorized", `{"error":{"message":"arbitrary response detail"}}`, 401, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := claude.New("", &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}, claudeauth.Static{Header: "Authorization", Value: "Bearer synthetic"})
			var err error
			if tc.env {
				_, err = c.GetEnvironment(t.Context(), "env_1")
			} else {
				_, err = c.ListSessions(t.Context(), time.Now())
			}
			if err == nil {
				t.Fatal("accepted incomplete input")
			}
		})
	}
}

func TestListedSessionReadsResponseModelObject(t *testing.T) {
	var session claude.ListedSession
	body := `{"id":"sesn_1","created_at":"2026-11-29T00:00:00Z","environment_id":"env_1","agent":{"model":{"id":"claude-haiku-5-5","effort":{"type":"low"}},"system":"s","tools":[{"type":"agent_toolset_20260401","default_config":{"enabled":false,"permission_policy":{"type":"always_allow"}},"configs":[{"type":"bash","name":"bash","enabled":true,"permission_policy":{"type":"always_allow"}}]}],"mcp_servers":[{"type":"url","name":"x","url":"https://example.com"}],"skills":[]}}`
	if err := json.Unmarshal([]byte(body), &session); err != nil {
		t.Fatal(err)
	}
	if session.Agent.Model != "claude-haiku-5-5" || session.Agent.System == nil || len(session.Agent.Tools) != 1 || session.ExtraDefinitions != 1 {
		t.Fatalf("session = %+v", session)
	}
	if err := json.Unmarshal([]byte(`{"id":"sesn_2","created_at":"2026-11-29T00:00:00Z","agent":{"model":"plain"}}`), &session); err != nil || session.Agent.Model != "plain" {
		t.Fatalf("session = %+v, error = %v", session, err)
	}
}
