package work

import (
	"testing"

	"github.com/toshi0607/agent-factory/judge/google-cloud-emulator/p0"
)

func TestParse(t *testing.T) {
	for _, want := range p0.Tasks() {
		task, ok := Parse(want.ID)
		if !ok || task.Ticket != "" || task.P0.ID != want.ID {
			t.Errorf("Parse(%q) did not resolve P0 task", want.ID)
		}
	}
	for _, name := range []string{"a.md", "fix-list-a123.md", "0.md"} {
		task, ok := Parse("ticket:" + name)
		if !ok || task.Ticket != name || task.P0.ID != "" {
			t.Errorf("Parse did not resolve ticket %q", name)
		}
	}
	for _, id := range []string{"", "unknown", "ticket:", "ticket:a", "ticket:A.md", "ticket:a.MD",
		"ticket:../a.md", "ticket:dir/a.md", "ticket:a--b.md", "ticket:-a.md", "ticket:a-.md",
		"ticket:a_b.md", "ticket:a.md\n", "ticket:a.md.md"} {
		if _, ok := Parse(id); ok {
			t.Errorf("Parse accepted %q", id)
		}
	}
}
