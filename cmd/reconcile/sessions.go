package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/toshi0607/agent-factory/internal/claude"
	"github.com/toshi0607/agent-factory/internal/policy"
)

var sessionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)

func (r *report) checkSessions(ctx context.Context, store stateStore, api sessionsAPI, p policy.Policy, factory string, recorded map[string]bool, clock func() time.Time) error {
	current, _, err := store.Current(ctx)
	if err != nil {
		return errors.New("could not read the in-progress record")
	}
	now := clock().UTC()
	since := now.AddDate(0, 0, -7)
	sessions, err := api.ListSessions(ctx, since)
	if err != nil {
		var httpErr *claude.HTTPError
		if errors.As(err, &httpErr) {
			return fmt.Errorf("could not list Claude sessions: HTTP %d", httpErr.StatusCode)
		}
		return errors.New("could not list Claude sessions: no usable response")
	}
	grace := time.Duration(p.Reconcile.SessionGraceMinutes) * time.Minute
	if current != nil && (current.StartedAt.IsZero() || current.StartedAt.After(now)) && current.SessionID == "" {
		return errors.New("in-progress record has an invalid start time")
	}
	inGrace := current != nil && current.SessionID == "" && now.Sub(current.StartedAt) < grace
	foundCurrent := false
	var unaccounted []claude.ListedSession
	slices.SortFunc(sessions, func(a, b claude.ListedSession) int { return cmp.Compare(a.ID, b.ID) })
	for _, session := range sessions {
		if !sessionID.MatchString(session.ID) || session.CreatedAt.IsZero() {
			return errors.New("Claude session listing contains an invalid ID or creation time")
		}
		if session.CreatedAt.Before(since) {
			continue
		}
		r.Counts["sessions"]++
		switch {
		case current != nil && session.ID == current.SessionID:
			foundCurrent = true
			if current.MinutesLimit < 1 || time.Duration(current.MinutesLimit) > (math.MaxInt64-grace)/time.Minute {
				r.SessionNotChecked = append(r.SessionNotChecked, "minutes_limit")
			} else if now.Sub(session.CreatedAt) > time.Duration(current.MinutesLimit)*time.Minute+grace {
				r.add("session-not-collected", session.ID)
			}
			if err := r.checkSessionDefinition(ctx, api, p, factory, current.Role, session); err != nil {
				return err
			}
		case recorded[session.ID], inGrace && session.CreatedAt.After(current.StartedAt):
		default:
			unaccounted = append(unaccounted, session)
		}
	}
	if len(unaccounted) > 0 {
		// A session may have started between the first read and the listing.
		again, _, err := store.Current(ctx)
		if err != nil {
			return errors.New("could not read the in-progress record")
		}
		reread := clock().UTC()
		if again != nil && (again.StartedAt.IsZero() || again.StartedAt.After(reread)) && again.SessionID == "" {
			return errors.New("in-progress record has an invalid start time")
		}
		for _, session := range unaccounted {
			switch {
			case again != nil && again.SessionID != "" && session.ID == again.SessionID:
			case again != nil && again.SessionID == "" && reread.Sub(again.StartedAt) < grace && session.CreatedAt.After(again.StartedAt):
			default:
				r.add("session-without-record", session.ID)
			}
		}
	}
	if current != nil && current.SessionID != "" && !foundCurrent && current.Candidate != "cloudflare-sandbox" {
		r.SessionNotChecked = append(r.SessionNotChecked, "active_session_not_listed")
	}
	if len(r.SessionNotChecked) == 0 {
		r.Checks["sessions"] = "checked"
	}
	return nil
}

func (r *report) checkSessionDefinition(ctx context.Context, api sessionsAPI, p policy.Policy, factory, roleName string, session claude.ListedSession) error {
	role, ok := p.Roles[roleName]
	if !ok || role.Agent != "claude" {
		r.SessionNotChecked = append(r.SessionNotChecked, "role_definition")
		return nil
	}
	root, err := os.OpenRoot(factory)
	if err != nil {
		return errors.New("could not open factory checkout for the session definition")
	}
	defer root.Close()
	prompt, err := root.ReadFile(role.Prompt)
	if err != nil {
		return errors.New("could not read the role system prompt from the factory checkout")
	}
	agent := claude.ManagedAgent(role.Model, string(prompt))
	network := claude.ManagedEnvironment(p.ManagedAllowedHosts(role)).Networking
	agentMismatch := r.compareAgent(agent, session.Agent)
	if session.ExtraDefinitions > 0 {
		agentMismatch = true
	}
	networkMismatch, err := r.checkEnvironment(ctx, api, network, session.EnvironmentID)
	if agentMismatch || networkMismatch {
		r.add("session-definition-mismatch", session.ID)
	}
	return err
}

func (r *report) checkEnvironment(ctx context.Context, api sessionsAPI, expected claude.Networking, id string) (bool, error) {
	if id == "" {
		r.SessionNotChecked = append(r.SessionNotChecked, "environment")
		return false, nil
	}
	if !sessionID.MatchString(id) {
		return false, errors.New("Claude session has an invalid environment ID")
	}
	env, err := api.GetEnvironment(ctx, id)
	switch {
	case claude.IsNotFound(err):
		r.SessionNotChecked = append(r.SessionNotChecked, "environment")
		return false, nil
	case err != nil:
		return false, errors.New("could not retrieve Claude environment")
	default:
		return r.compareNetwork(expected, env.Config.Networking), nil
	}
}

func (r *report) compareAgent(expected, actual claude.AgentDefinition) bool {
	mismatch := false
	switch {
	case actual.Model == "":
		r.SessionNotChecked = append(r.SessionNotChecked, "model")
	case actual.Model != expected.Model:
		mismatch = true
	}
	switch {
	case actual.System == nil:
		r.SessionNotChecked = append(r.SessionNotChecked, "system_prompt")
	case *actual.System != *expected.System:
		mismatch = true
	}
	switch {
	case actual.Tools == nil:
		r.SessionNotChecked = append(r.SessionNotChecked, "tools")
	case len(actual.Tools) != len(expected.Tools):
		mismatch = true
	default:
		want, got := expected.Tools[0], actual.Tools[0]
		if got.Type != want.Type {
			mismatch = true
		} else {
			switch {
			case got.DefaultConfig.Enabled == nil:
				r.SessionNotChecked = append(r.SessionNotChecked, "tool_defaults")
			case *got.DefaultConfig.Enabled != *want.DefaultConfig.Enabled:
				mismatch = true
			}
			switch {
			case got.Configs == nil:
				r.SessionNotChecked = append(r.SessionNotChecked, "tool_configs")
			case !sameToolConfigs(want.Configs, got.Configs):
				mismatch = true
			}
		}
	}
	return mismatch
}

// sameToolConfigs reports whether every expected tool has the expected
// setting and no other tool is enabled. A response may list tools that the
// request did not name; those must be disabled.
func sameToolConfigs(want, got []claude.ToolConfig) bool {
	expected := make(map[string]bool, len(want))
	for _, config := range want {
		expected[config.Name] = config.Enabled
	}
	seen := make(map[string]bool, len(got))
	for _, config := range got {
		enabled, ok := expected[config.Name]
		if seen[config.Name] || (ok && enabled != config.Enabled) || (!ok && config.Enabled) {
			return false
		}
		seen[config.Name] = true
	}
	for name := range expected {
		if !seen[name] {
			return false
		}
	}
	return true
}

func (r *report) compareNetwork(expected, actual claude.Networking) bool {
	mismatch := false
	switch {
	case actual.Type == "":
		r.SessionNotChecked = append(r.SessionNotChecked, "networking_mode")
	case actual.Type != expected.Type:
		mismatch = true
	}
	switch {
	case actual.AllowedHosts == nil:
		r.SessionNotChecked = append(r.SessionNotChecked, "allowed_hosts")
	default:
		want := slices.Compact(slices.Sorted(slices.Values(expected.AllowedHosts)))
		got := slices.Compact(slices.Sorted(slices.Values(actual.AllowedHosts)))
		mismatch = mismatch || !slices.Equal(want, got)
	}
	return mismatch
}
