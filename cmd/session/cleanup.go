package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/toshi0607/agent-factory/internal/cfsandbox"
	"github.com/toshi0607/agent-factory/internal/claude"
)

var errInProgressKept = errors.New("in-progress record kept: the session may still be running")

func (r runner) cleanupAfterRun(ctx context.Context, s state, status string, interrupted bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	return r.cleanup(ctx, s, status, interrupted)
}

// cleanup removes the unit's resources and ends its record once the session
// is confirmed gone or settled.
func (r runner) cleanup(ctx context.Context, s state, status string, interrupted bool) error {
	safeToEnd, err := r.cleanupResources(ctx, s, status, interrupted)
	if !safeToEnd && r.factory != nil {
		return errors.Join(err, errInProgressKept)
	}
	return errors.Join(err, r.endUnit(ctx, s.WorkID))
}

func (r runner) cleanupResources(ctx context.Context, s state, status string, interrupted bool) (bool, error) {
	if s.Candidate == workerCandidate {
		client, err := r.workerClient()
		if err != nil {
			return false, err
		}
		if err := client.Delete(ctx, s.WorkID); err != nil {
			confirmed := workerRunSettled(status)
			if r.factory != nil && !confirmed {
				run, statusErr := client.Status(ctx, s.WorkID)
				confirmed = cfsandbox.IsNotFound(statusErr) ||
					(statusErr == nil && run.ID == s.WorkID && workerRunSettled(run.State))
			}
			return confirmed, fmt.Errorf("delete worker run: %w", err)
		}
		return true, nil
	}
	var errs []error
	report := func(resource, id string, err error) {
		if err != nil && !claude.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("could not remove %s %s: %w", resource, id, err))
		}
	}

	safeToEnd := s.SessionID == "" || settled(status)
	if s.SessionID != "" {
		sessionExists := true
		if status == "" {
			session, err := r.api.GetSession(ctx, s.SessionID)
			sessionExists = !claude.IsNotFound(err)
			if err == nil {
				status = session.Status
			}
			safeToEnd = !sessionExists || settled(status)
		}
		if sessionExists {
			if !settled(status) && !interrupted {
				if err := r.api.Interrupt(ctx, s.SessionID); err == nil {
					session, err := r.awaitIdle(ctx, s.SessionID)
					safeToEnd = safeToEnd || claude.IsNotFound(err) || (err == nil && settled(session.Status))
				} else {
					safeToEnd = safeToEnd || claude.IsNotFound(err)
				}
			}
			err := r.api.DeleteSession(ctx, s.SessionID)
			safeToEnd = safeToEnd || err == nil || claude.IsNotFound(err)
			report("session", s.SessionID, err)
		}
	}
	if s.AgentID != "" {
		report("agent", s.AgentID, r.api.ArchiveAgent(ctx, s.AgentID))
	}
	if s.EnvironmentID != "" {
		report("environment", s.EnvironmentID, r.api.DeleteEnvironment(ctx, s.EnvironmentID))
	}
	for _, id := range s.UploadedFileIDs {
		if id != "" {
			report("file", id, r.api.DeleteFile(ctx, id))
		}
	}
	return safeToEnd, errors.Join(errs...)
}

func workerRunSettled(status string) bool {
	return status == "finished" || status == "lost" || status == "destroyed"
}
