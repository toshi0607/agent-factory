package policy

import (
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/toshi0607/agent-factory/internal/auditlog"
)

type Reconcile struct {
	AnchorCommit        string            `yaml:"anchor_commit"`
	RunsSince           string            `yaml:"runs_since"`
	FactoryPaths        []string          `yaml:"factory_paths"`
	Workflows           map[string]string `yaml:"workflows"`
	SessionGraceMinutes reconcileLimit    `yaml:"session_grace_minutes"`
	ConsecutiveFailures reconcileLimit    `yaml:"consecutive_failures"`
}

var (
	workflowFile = regexp.MustCompile(`^[A-Za-z0-9._-]+\.ya?ml$`)
	rfc3339      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

type reconcileLimit int

func (n *reconcileLimit) UnmarshalYAML(node *yaml.Node) error {
	// yaml.v3 otherwise accepts floats as ints by truncating them.
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!int" {
		return errors.New("reconcile limits must be integers")
	}
	var value int
	if err := node.Decode(&value); err != nil {
		return errors.New("invalid reconcile limit")
	}
	*n = reconcileLimit(value)
	return nil
}

func (r *Reconcile) validate() error {
	if r == nil {
		return nil
	}
	if _, err := hex.DecodeString(r.AnchorCommit); len(r.AnchorCommit) != 40 || err != nil {
		return errors.New("reconcile.anchor_commit must contain 40 hex characters")
	}
	if _, err := time.Parse(time.RFC3339, r.RunsSince); err != nil || !rfc3339.MatchString(r.RunsSince) {
		return errors.New("reconcile.runs_since must be an RFC3339 time")
	}
	if len(r.FactoryPaths) == 0 || len(r.Workflows) == 0 {
		return errors.New("reconcile.factory_paths and reconcile.workflows must be non-empty")
	}
	if err := validatePatterns("reconcile.factory_paths", r.FactoryPaths); err != nil {
		return err
	}
	for file, stage := range r.Workflows {
		if !workflowFile.MatchString(file) || !auditlog.ValidStage(stage) {
			return errors.New("reconcile.workflows must map workflow file names to audit stages")
		}
	}
	if r.SessionGraceMinutes < 1 || r.SessionGraceMinutes > 1000 {
		return errors.New("reconcile.session_grace_minutes must be between 1 and 1000")
	}
	if r.ConsecutiveFailures < 1 || r.ConsecutiveFailures > 1000 {
		return errors.New("reconcile.consecutive_failures must be between 1 and 1000")
	}
	return nil
}

func (r Reconcile) MatchesPath(path string) bool { return matchesAny(r.FactoryPaths, path) }
