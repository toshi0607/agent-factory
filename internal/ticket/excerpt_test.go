package ticket

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/recording"
)

func TestTicketBodyBound(t *testing.T) {
	for _, tc := range []struct {
		name, message string
	}{
		{name: "small", message: "short message"},
		{name: "oversized ASCII", message: strings.Repeat("a", 12<<10)},
		{name: "oversized UTF-8", message: strings.Repeat("葡", 4<<10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := NewSet("fixture", nil)
			baseline := recording.Step{ID: "fetch", RPC: "fixture.Service/Get",
				Error: &recording.RPCError{Code: "NOT_FOUND", Message: tc.message}}
			candidate := baseline
			candidate.Error = &recording.RPCError{Code: "INTERNAL", Message: tc.message}
			if err := s.Add("fixture/indigo-planet", baseline, candidate, []compare.Diff{{Kind: "outcome"}}); err != nil {
				t.Fatal(err)
			}
			var previous string
			for range 2 {
				metrics, errs := s.Write(dir)
				if len(errs) != 0 {
					t.Fatal(errs)
				}
				wantOpened := []string{"fixture|Get|NOT_FOUND->INTERNAL|"}
				if previous != "" {
					wantOpened = nil
				}
				if !slices.Equal(metrics.Opened, wantOpened) {
					t.Errorf("opened = %q, want %q", metrics.Opened, wantOpened)
				}
				files := readTickets(t, filepath.Join(dir, "open"))
				if len(files) != 1 {
					t.Fatalf("open ticket count = %d", len(files))
				}
				for _, content := range files {
					_, body, ok := strings.Cut(content, "\n---\n")
					if !ok || !utf8.ValidString(body) || len(body) > 8<<10 {
						t.Fatalf("invalid ticket body, %d bytes", len(body))
					}
					b, c, ok := strings.Cut(strings.TrimPrefix(body, "## Baseline\n"), "\n## Emulator\n")
					for _, excerpt := range []string{b, strings.TrimSuffix(c, "\n")} {
						if !ok || len(excerpt) > excerptLimit || !strings.Contains(excerpt, tc.message[:min(len(tc.message), 12)]) {
							t.Fatalf("unexpected excerpt of %d bytes", len(excerpt))
						}
					}
					if previous != "" && content != previous {
						t.Fatal("ticket bytes changed")
					}
					previous = content
				}
			}
		})
	}
}
