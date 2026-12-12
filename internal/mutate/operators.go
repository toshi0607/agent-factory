// Package mutate derives neighbouring scenarios from base scenarios as
// docs/mutation-catalogue.md specifies.
package mutate

// Operator is one row of the mutation catalogue.
type Operator struct {
	ID   string `json:"id"`
	Tier int    `json:"tier"` // field-clear uses 1 on REQUIRED fields and 3 otherwise.
	// Disabled is empty for an implemented operator and gives the reason otherwise.
	Disabled string `json:"disabled,omitempty"`
}

// Operators lists every catalogue operator in table order.
var Operators = []Operator{
	{ID: "field-clear", Tier: 3},
	{ID: "message-empty", Tier: 2},
	{ID: "output-only-set", Tier: 1},
	{ID: "name-missing", Tier: 1},
	{ID: "name-id-case", Tier: 1},
	{ID: "child-id-literal", Tier: 1},
	{ID: "create-id-collide", Tier: 1},
	{ID: "create-id-charset", Tier: 1},
	{ID: "create-id-length", Tier: 1, Disabled: "the length of the run ID that replaces ${RUN} is not documented (catalogue open question)"},
	{ID: "page-size-edge", Tier: 1},
	{ID: "page-token-bogus", Tier: 1},
	{ID: "filter-variants", Tier: 1},
	{ID: "etag-stale", Tier: 1},
	{ID: "etag-current", Tier: 1},
	{ID: "mask-path-unknown", Tier: 1},
	{ID: "mask-path-output-only", Tier: 1},
	{ID: "mask-path-immutable", Tier: 1},
	{ID: "mask-path-unset-field", Tier: 1},
	{ID: "mask-path-drop", Tier: 1},
	{ID: "mask-path-duplicate", Tier: 1},
	{ID: "checksum-variants", Tier: 1},
	{ID: "iam-version", Tier: 1},
	{ID: "iam-permission-variants", Tier: 1},
	{ID: "oneof-switch", Tier: 2},
	{ID: "duration-edge", Tier: 2},
	{ID: "timestamp-edge", Tier: 2},
	{ID: "map-entry-add", Tier: 2},
	{ID: "map-key-invalid", Tier: 2},
	{ID: "map-value-edge", Tier: 2},
	{ID: "map-many-entries", Tier: 2},
	{ID: "repeated-empty", Tier: 2},
	{ID: "repeated-duplicate", Tier: 2},
	{ID: "repeated-reverse", Tier: 2},
	{ID: "repeated-element-empty", Tier: 2},
	{ID: "string-trailing-space", Tier: 3},
	{ID: "string-non-ascii", Tier: 3},
	{ID: "string-long", Tier: 3},
	{ID: "int-edge", Tier: 3},
	{ID: "bytes-edge", Tier: 3},
	{ID: "bool-flip", Tier: 3},
	{ID: "enum-edge", Tier: 3},
}

func tierOf(id string) int {
	for _, op := range Operators {
		if op.ID == id {
			return op.Tier
		}
	}
	return 3
}

func enabled(id string) bool {
	for _, op := range Operators {
		if op.ID == id {
			return op.Disabled == ""
		}
	}
	return false
}
