// Package work identifies the work units accepted by prepare and checkpatch.
package work

import (
	"errors"
	"regexp"
	"strings"

	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/internal/ticket"
	"github.com/toshi0607/agent-factory/judge/google-cloud-emulator/p0"
)

const (
	TicketRole     = "fixer"
	ReplayFile     = "replay"
	CovercheckFile = "covercheck"
	CompareFile    = "compare-policy.yaml"
)

var ticketFile = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*\.md$`)
var commit = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

type Task struct {
	P0     p0.Task
	Ticket string
}

func Parse(id string) (Task, bool) {
	if name, ok := strings.CutPrefix(id, "ticket:"); ok {
		return Task{Ticket: name}, ticketFile.MatchString(name)
	}
	task, ok := p0.Lookup(id)
	return Task{P0: task}, ok
}

func ValidCommit(id string) bool {
	return commit.MatchString(id)
}

// ReadTicket reads the committed ticket and its front matter key.
func ReadTicket(repo, base, name string) ([]byte, string, error) {
	if !ticketFile.MatchString(name) || !ValidCommit(base) {
		return nil, "", errors.New("invalid ticket filename or base commit")
	}
	path := "issues/open/" + name
	entry, err := patchcheck.Git(repo, nil, "ls-tree", base, "--", path)
	if err != nil || !(strings.HasPrefix(string(entry), "100644 blob ") || strings.HasPrefix(string(entry), "100755 blob ")) {
		return nil, "", errors.New("ticket must be a regular file under issues/open at the base commit")
	}
	body, err := patchcheck.Git(repo, nil, "cat-file", "blob", base+":"+path)
	if err != nil {
		return nil, "", errors.New("cannot read ticket at the base commit")
	}
	key, err := ticket.ParseKey(body)
	if err != nil {
		return nil, "", errors.New("invalid ticket front matter")
	}
	return body, key, nil
}
