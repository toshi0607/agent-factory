// Package handlers defines the source files considered by the handler checks.
package handlers

import "strings"

// IsSource reports whether name is a non-generated, non-test Go source file.
func IsSource(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, ".gen.go") && !strings.HasSuffix(name, "_test.go")
}
