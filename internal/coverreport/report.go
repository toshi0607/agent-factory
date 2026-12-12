// Package coverreport defines the coverage result and the emulator file limits.
package coverreport

import "regexp"

const (
	MaxViolations = 200
	MaxEntries    = 16384
	MaxBytes      = 512 << 20
	MaxFileBytes  = 32 << 20
)

type Violation struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

type Result struct {
	Complete      bool        `json:"complete"`
	CheckedBlocks *int        `json:"checked_blocks,omitempty"`
	Violations    []Violation `json:"violations"`
	Truncated     bool        `json:"truncated,omitempty"`
}

var fileName = regexp.MustCompile(`^(covmeta\.[0-9a-f]{32}|covcounters\.[0-9a-f]{32}\.[0-9]+\.[0-9]+)$`)

func IsCoverageFile(name string) bool {
	return fileName.MatchString(name)
}
