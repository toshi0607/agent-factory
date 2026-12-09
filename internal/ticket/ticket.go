// Package ticket groups recording diffs and writes deterministic Markdown tickets.
package ticket

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
)

type occurrence struct {
	name, step string
}

type issue struct {
	key, kind, service, rpc, shortRPC, path string
	baseline, candidate                     string
	scenarios                               map[occurrence]struct{}
}

// Metrics counts current keys and lists keys still open from earlier runs.
type Metrics struct {
	Open   int            `json:"open"`
	ByKind map[string]int `json:"by_kind"`
	Stale  []string       `json:"stale"`
	Opened []string       `json:"opened,omitempty"`
}

// Set groups the first failing step of each scenario by ticket key.
type Set struct {
	commit string
	opaque map[protoreflect.FullName]bool
	issues map[string]*issue
}

// NewSet prepares tickets for a corpus commit and comparison policy.
func NewSet(commit string, rules *policy.Compare) *Set {
	s := &Set{
		commit: cmp.Or(commit, "unknown"),
		opaque: make(map[protoreflect.FullName]bool),
		issues: make(map[string]*issue),
	}
	if rules != nil {
		for _, rule := range rules.Opaque {
			s.opaque[rule.Message.Append(rule.Field)] = true
		}
	}
	return s
}

// Add groups the diffs of one failing step. Call it in scenario name order.
func (s *Set) Add(name string, baseline, candidate recording.Step, diffs []compare.Diff) error {
	service, _, _ := strings.Cut(name, "/")
	_, shortRPC, _ := strings.Cut(candidate.RPC, "/")
	occ := occurrence{name, candidate.ID}
	var errs []error
	for _, diff := range diffs {
		if err := s.addDiff(service, shortRPC, occ, baseline, candidate, diff); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Set) addDiff(service, shortRPC string, occ occurrence, baseline, candidate recording.Step, diff compare.Diff) error {
	parts := parsePath(diff.Path)
	path := parts.normalized()
	baseOutcome, candidateOutcome := Outcome(baseline), Outcome(candidate)
	key := strings.Join([]string{service, shortRPC, baseOutcome + "->" + candidateOutcome, path}, "|")
	if existing := s.issues[key]; existing != nil {
		existing.scenarios[occ] = struct{}{}
		return nil
	}

	kind := diff.Kind
	switch {
	case candidateOutcome == "UNIMPLEMENTED":
		kind = "unimplemented"
	case kind == "outcome":
		kind = "code-mismatch"
	case kind == "error-message" || kind == "error-details":
		kind = "message-mismatch"
	}
	a, b, err := excerpts(baseline, candidate, diff, parts, s.opaque)
	if err != nil {
		return fmt.Errorf("ticket %q: %w", key, err)
	}
	s.issues[key] = &issue{
		key: key, kind: kind, service: service, rpc: candidate.RPC, shortRPC: shortRPC, path: path,
		baseline: a, candidate: b, scenarios: map[occurrence]struct{}{occ: {}},
	}
	return nil
}

// Outcome is the result code of a step: its error code, SKIPPED, or OK.
func Outcome(step recording.Step) string {
	switch {
	case step.Error != nil:
		return step.Error.Code
	case step.Skipped != "":
		return "SKIPPED"
	default:
		return "OK"
	}
}

var (
	acronymBoundary = regexp.MustCompile(`([A-Z])([A-Z][a-z])`)
	wordBoundary    = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

func (i *issue) filename() string {
	rpc := acronymBoundary.ReplaceAllString(i.shortRPC, "${1}-${2}")
	rpc = strings.ToLower(wordBoundary.ReplaceAllString(rpc, "${1}-${2}"))
	hash := sha256.Sum256([]byte(i.key))
	return fmt.Sprintf("%s-%s-%x.md", i.service, rpc, hash[:5])
}

func (s *Set) metrics() Metrics {
	m := Metrics{Open: len(s.issues), ByKind: make(map[string]int), Stale: []string{}}
	for i := range maps.Values(s.issues) {
		m.ByKind[i.kind]++
	}
	return m
}
