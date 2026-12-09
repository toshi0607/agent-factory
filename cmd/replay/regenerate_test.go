package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/toshi0607/agent-factory/internal/ticket"
)

func TestRegenerateTickets(t *testing.T) {
	const key = "secretmanager|GetSecret|OK->UNIMPLEMENTED|"
	const scenario = `steps:
  - id: fetch
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-alpha-a'}
cleanup: []
`
	for _, tc := range []struct {
		name, open, closed   string
		wantOpen, wantClosed int
	}{
		{"keep", key, "", 0, 0},
		{"open", "", "", 1, 0},
		{"close", "stale", "", 1, 1},
		{"reopen", "", key, 1, 0},
		{"reclose", "stale", "stale", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.add(t, "alpha", "GetSecret", scenario, false, result("fetch", "GetSecret", "{}"))
			open := filepath.Join(f.issues, "open", "custom.md")
			closed := filepath.Join(f.issues, "closed", "custom.md")
			body := func(key, text string) string {
				return "---\nkey: \"" + key + "\"\norigin: recording-diff\n---\n" + text
			}
			if tc.open != "" {
				writeFile(t, open, body(tc.open, "old open"))
			}
			if tc.closed != "" {
				writeFile(t, closed, body(tc.closed, "old closed"))
			}
			definitions := map[string]string{
				filepath.Join(f.issues, "open", "definition-stale.md"):   strings.Replace(body("stale", "definition ticket"), "recording-diff", "definition-diff", 1),
				filepath.Join(f.issues, "open", "definition-current.md"): strings.Replace(body(key, "definition ticket"), "recording-diff", "definition-diff", 1),
			}
			for file, content := range definitions {
				writeFile(t, file, content)
			}
			start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
				return serve(t, secretServer{})
			}
			const commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			args := f.args("training", "-issues", f.issues, "-regenerate-tickets", "-corpus-commit", commit)
			var stdout, stderr bytes.Buffer
			if code := runWithStarter(args, &stdout, &stderr, start); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit %d, outputs %q, %q", code, &stdout, &stderr)
			}
			var got ticketRegeneration
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil ||
				got != (ticketRegeneration{Steps: 1, TicketsOpen: 1, Opened: tc.wantOpen, Closed: tc.wantClosed}) {
				t.Fatalf("summary = %v, %v", got, err)
			}
			keys, err := ticket.OpenKeys(f.issues)
			if err != nil || !slices.Equal(keys, []string{key, "stale"}) {
				t.Fatalf("open keys = %v, %v", keys, err)
			}
			for file, content := range definitions {
				if readFile(t, file) != content {
					t.Fatalf("definition ticket was rewritten: %s", file)
				}
			}
			if tc.open == key || tc.closed == key {
				if data := readFile(t, open); !strings.Contains(data, `corpus_commit: "`+commit+`"`) {
					t.Fatalf("ticket not rewritten: %q", data)
				}
			}
			switch {
			case tc.wantClosed != 0:
				if readFile(t, closed) != body(tc.open, "old open") {
					t.Fatal("closed ticket was not preserved")
				}
				if _, err := os.Stat(open); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("stale open ticket still exists: %v", err)
				}
			case tc.closed != "":
				if readFile(t, closed) != body(tc.closed, "old closed") {
					t.Fatal("closed history changed on reopening")
				}
			}
		})
	}
}
