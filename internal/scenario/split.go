package scenario

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"maps"
	"slices"
)

// Split partitions scenarios by RPC and SHA-256 of the scenario name.
func Split(scenarios []Scenario) (training, holdout []Scenario) {
	type ranked struct {
		scenario Scenario
		hash     [32]byte
	}
	groups := make(map[string][]ranked)
	for _, s := range scenarios {
		rpc := s.rpcUnderTest()
		groups[rpc] = append(groups[rpc], ranked{s, sha256.Sum256([]byte(s.Name))})
	}
	for _, rpc := range slices.Sorted(maps.Keys(groups)) {
		group := groups[rpc]
		slices.SortFunc(group, func(a, b ranked) int {
			return cmp.Or(bytes.Compare(a.hash[:], b.hash[:]), cmp.Compare(a.scenario.Name, b.scenario.Name))
		})
		n := min(len(group), max(2, (3*len(group)+9)/10))
		for _, entry := range group[:n] {
			holdout = append(holdout, entry.scenario)
		}
		for _, entry := range group[n:] {
			training = append(training, entry.scenario)
		}
	}
	return training, holdout
}
