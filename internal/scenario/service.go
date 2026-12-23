package scenario

import (
	"maps"
	"slices"
	"strings"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recordservice"
)

// Service resolves the scenario directory to its registered service.
func (s Scenario) Service() recordservice.Service {
	name := s.Path
	if name == "" {
		name = s.Name
	}
	dir, _, _ := strings.Cut(name, "/")
	return recordservice.Lookup(dir)
}

func (s Scenario) rpcUnderTest() string { return s.Service().RPC(s.RPCUnderTest) }

// SweepParents returns the list scopes referenced by a scenario.
func (s Scenario) SweepParents(project string) []string {
	service := s.Service()
	if !service.Regional {
		return []string{"projects/" + project}
	}
	parents := make(map[string]bool)
	for _, step := range slices.Concat(s.Steps, s.Cleanup) {
		for _, value := range resourceFields(service, step.Request) {
			name, _ := value.(string)
			if parent := service.Parent(name, "${PROJECT}"); parent != "" {
				parents[strings.Replace(parent, "${PROJECT}", project, 1)] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(parents))
}

// CallCost counts the scenario RPCs and the sweep's list and delete reserve.
// A sweep uses two lists per parent, with one extra list in case cancellation
// interrupts a sweep. Each create or upsert can leave one resource to delete.
func (s Scenario) CallCost(repeatable bool) map[string]int {
	service := s.Service()
	need := make(map[string]int)
	for _, step := range slices.Concat(s.Steps, s.Cleanup) {
		if harness.IsStep(step.RPC) {
			continue // The harness answers these without an API call.
		}
		need[step.RPC]++
		if service.Creates(step.RPC) {
			need[service.RPC(service.Delete)]++
		}
	}
	lists := 2
	if repeatable {
		lists++
	}
	if parents := s.SweepParents("${PROJECT}"); len(parents) > 0 {
		need[service.RPC(service.List)] += lists * len(parents)
	}
	return need
}
