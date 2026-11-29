package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

type ListedSession struct {
	ID            string          `json:"id"`
	CreatedAt     time.Time       `json:"created_at"`
	EnvironmentID string          `json:"environment_id"`
	Agent         AgentDefinition `json:"agent"`
	// ExtraDefinitions counts MCP servers and skills in the agent snapshot.
	// The factory creates agents with none.
	ExtraDefinitions int `json:"-"`
}

// UnmarshalJSON keeps a session whose agent snapshot has an unexpected shape:
// the listing must still account for every session. The snapshot is then
// empty, and the definition comparison reports its fields as not checked.
func (s *ListedSession) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID            string          `json:"id"`
		CreatedAt     time.Time       `json:"created_at"`
		EnvironmentID string          `json:"environment_id"`
		Agent         json.RawMessage `json:"agent"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*s = ListedSession{ID: raw.ID, CreatedAt: raw.CreatedAt, EnvironmentID: raw.EnvironmentID}
	if len(raw.Agent) > 0 {
		// Responses carry the model as an object ({"id": ...}); requests send
		// a string. Both forms are read.
		var snapshot struct {
			Model      json.RawMessage   `json:"model"`
			System     *string           `json:"system"`
			Tools      []Toolset         `json:"tools"`
			MCPServers []json.RawMessage `json:"mcp_servers"`
			Skills     []json.RawMessage `json:"skills"`
		}
		if json.Unmarshal(raw.Agent, &snapshot) == nil {
			s.Agent = AgentDefinition{System: snapshot.System, Tools: snapshot.Tools}
			var model struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(snapshot.Model, &s.Agent.Model) != nil && json.Unmarshal(snapshot.Model, &model) == nil {
				s.Agent.Model = model.ID
			}
			s.ExtraDefinitions = len(snapshot.MCPServers) + len(snapshot.Skills)
		}
	}
	return nil
}

type Environment struct {
	ID     string            `json:"id"`
	Config EnvironmentConfig `json:"config"`
}

// ListSessions returns non-archived sessions created at or after since.
func (c *Client) ListSessions(ctx context.Context, since time.Time) ([]ListedSession, error) {
	query := url.Values{
		"limit": {"100"}, "created_at[gte]": {since.UTC().Format(time.RFC3339Nano)}, "include_archived": {"false"},
	}
	var sessions []ListedSession
	seen := make(map[string]bool)
	for range 500 {
		var page struct {
			Data     []ListedSession `json:"data"`
			NextPage string          `json:"next_page"`
			HasMore  bool            `json:"has_more"`
		}
		_, err := c.json(ctx, http.MethodGet, "/v1/sessions?"+query.Encode(), nil, &page)
		if err != nil {
			return nil, err
		}
		if page.Data == nil {
			return nil, errors.New("Managed Agents session listing is missing data")
		}
		for _, session := range page.Data {
			if session.ID == "" || session.CreatedAt.IsZero() {
				return nil, errors.New("Managed Agents session listing is missing an ID or creation time")
			}
		}
		sessions = append(sessions, page.Data...)
		if page.NextPage == "" && !page.HasMore {
			return sessions, nil
		}
		if page.NextPage == "" || seen[page.NextPage] {
			return nil, errors.New("Managed Agents session listing has an invalid page cursor")
		}
		seen[page.NextPage] = true
		query.Set("page", page.NextPage)
	}
	return nil, errors.New("Managed Agents session listing exceeds page limit")
}

func (c *Client) GetEnvironment(ctx context.Context, id string) (Environment, error) {
	var env Environment
	_, err := c.json(ctx, http.MethodGet, "/v1/environments/"+url.PathEscape(id), nil, &env)
	if err == nil && (env.ID == "" || env.ID != id) {
		err = errors.New("Managed Agents environment response has an invalid ID")
	}
	return env, err
}
