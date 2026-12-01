package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
)

func script(t *testing.T, source string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "emulator")
	if err := os.WriteFile(file, []byte("#!/bin/sh\n"+source), 0o755); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestStartProcess(t *testing.T) {
	for _, tc := range []struct {
		name, script, wantError string
		timeout                 time.Duration
	}{
		{
			name: "closed before readiness", script: "printf 'private diagnostic\\n'\n",
			wantError: "emulator stdout closed before the listening line", timeout: 2 * time.Second,
		},
		{
			name: "non-loopback address", script: "printf 'google-cloud-emulator listening on 192.0.2.1:1234\\n'\n",
			wantError: "emulator listening address must be 127.0.0.1 with a nonzero numeric port", timeout: 2 * time.Second,
		},
		{
			name: "never ready", script: "trap '' TERM\nexec /bin/sleep 30\n",
			wantError: "timed out waiting for emulator listening line", timeout: 100 * time.Millisecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, stop, err := startProcess(script(t, tc.script), tc.timeout, 100*time.Millisecond)
			if conn != nil || stop != nil || err == nil || err.Error() != tc.wantError {
				t.Fatalf("connection = %v, stop set = %v, error = %v", conn, stop != nil, err)
			}
		})
	}
}

func TestStartProcessTerminatesEmulator(t *testing.T) {
	binary := script(t, `[ "$1" = "-addr" ] && [ "$2" = "127.0.0.1:0" ] || exit 1
trap 'printf "terminated" > "$0.term"; exit 0' TERM
printf 'startup log\ngoogle-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	conn, stop, err := startProcess(binary, 2*time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.Target(); got != "passthrough:///127.0.0.1:1234" {
		t.Errorf("client target = %q", got)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, binary+".term"); got != "terminated" {
		t.Fatalf("term marker = %q", got)
	}
}

func TestReplayEmulatorStartupFailure(t *testing.T) {
	f := newFixture(t)
	f.add(t, "startup", "GetSecret", strings.ReplaceAll(getScenario, "%[1]s", "startup"), false,
		result("fetch", "GetSecret", "{}"))
	binary := script(t, "printf 'private child stdout\\n'\nprintf 'private child stderr\\n' >&2\nexec /bin/sleep 30\n")
	start := func(string) (*grpc.ClientConn, func() error, error) {
		return startProcess(binary, 100*time.Millisecond, 100*time.Millisecond)
	}
	var stdout, stderr bytes.Buffer
	if code := runWithStarter(f.args("holdout"), &stdout, &stderr, start); code != 2 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
	want := `{"mode":"holdout","scenarios":1,"steps":1,"matching_steps":0,"match_rate":0}` + "\n"
	if stdout.String() != want || stderr.String() != "tool errors: 1\n" {
		t.Fatalf("stdout %q, stderr %q", &stdout, &stderr)
	}
}

func TestStartProcessKillsAfterShutdownBudget(t *testing.T) {
	binary := script(t, `trap '' TERM
printf 'google-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	const grace = 100 * time.Millisecond
	_, stop, err := startProcess(binary, 2*time.Second, grace)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < grace {
		t.Fatalf("termination took %s, expected the %s grace period", elapsed, grace)
	}
}
