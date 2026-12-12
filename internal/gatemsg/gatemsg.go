// Package gatemsg holds the fixed lines that gate prints to stderr. None of
// them includes ticket, scenario or emulator content, so callers may report
// them verbatim.
package gatemsg

import "slices"

const (
	Usage         = "usage: gate -ticket-key <key> -before-steps <file> -after-steps <file> -after-metrics <file> -issues <dir> -before-issues <dir> -base-issues <dir> -scenarios <dir> -handlers <dir> -base-handlers <dir> -unrecorded <file> -metrics-file <file> -work-id <id> -base-commit <sha> -now <RFC3339> -out <verdict.json>"
	NotOpen       = "gate: ticket key was not open before replay"
	NotReproduced = "gate: base emulator does not reproduce the ticket"
	BaseDisagrees = "gate: base replay disagrees with committed tickets"
	ToolError     = "gate: tool error"
)

// Known reports whether line is exactly one of gate's fixed stderr lines.
func Known(line string) bool {
	return slices.Contains([]string{Usage, NotOpen, NotReproduced, BaseDisagrees, ToolError}, line)
}
