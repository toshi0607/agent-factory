package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	sm "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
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
			conn, stop, err := startProcess(script(t, tc.script), tc.timeout, 100*time.Millisecond, "", "")
			if conn != nil || stop != nil || err == nil || err.Error() != tc.wantError {
				t.Fatalf("connection = %v, stop set = %v, error = %v", conn, stop != nil, err)
			}
		})
	}
}

func TestStartProcessTerminatesEmulator(t *testing.T) {
	binary := script(t, `[ "$1" = "-addr" ] && [ "$2" = "127.0.0.1:0" ] || exit 1
[ "$#" -eq 4 ] && [ "$3" = "-fixture" ] && [ "$4" = "one value" ] || exit 1
trap 'printf "terminated" > "$0.term"; exit 0' TERM
printf 'startup log\ngoogle-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	conn, stop, err := startProcess(binary, 2*time.Second, time.Second, "", "", "-fixture", "one value")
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
	start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
		return startProcess(binary, 100*time.Millisecond, 100*time.Millisecond, "", "")
	}
	var stdout, stderr bytes.Buffer
	if code := runWithStarter(f.args("holdout"), &stdout, &stderr, start); code != 2 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
	want := `{"mode":"holdout","scenarios":1,"steps":1,"matching_steps":0,"match_rate":0,"pending_steps":0}` + "\n"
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
	_, stop, err := startProcess(binary, 2*time.Second, grace, "", "")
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

func TestStartProcessUsesMinimalEnvironment(t *testing.T) {
	t.Setenv("REPLAY_TEST_PRIVATE", "private-value")
	t.Setenv("GOCOVERDIR", "/inherited-coverage")
	binary := script(t, `env > "$0.env"
printf 'google-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	_, stop, err := startProcess(binary, 2*time.Second, time.Second, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(readFile(t, binary+".env")), "\n") {
		key, value, _ := strings.Cut(line, "=")
		env[key] = value
	}
	for key := range env {
		switch key {
		case "PATH", "HOME", "TMPDIR", "PWD", "OLDPWD", "SHLVL", "_":
		default:
			t.Errorf("unexpected variable %s in the emulator environment", key)
		}
	}
	if env["PATH"] != os.Getenv("PATH") || env["HOME"] == "" || env["HOME"] == os.Getenv("HOME") || env["TMPDIR"] != env["HOME"] {
		t.Fatalf("environment = %v", env)
	}
	if _, err := os.Stat(env["HOME"]); !os.IsNotExist(err) {
		t.Fatalf("temporary home remains after stop: %v", err)
	}
}

func TestStartProcessKillsProcessGroup(t *testing.T) {
	binary := script(t, `(trap '' TERM; while :; do /bin/sleep 0.02; done) &
printf '%s' "$!" > "$0.child"
trap 'exit 0' TERM
printf 'google-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	_, stop, err := startProcess(binary, 2*time.Second, time.Second, "", "")
	if err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(readFile(t, binary+".child"))
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); syscall.Kill(child, 0) == nil; {
		if time.Now().After(deadline) {
			syscall.Kill(child, syscall.SIGKILL)
			t.Fatal("a process started by the emulator survived stop")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestReplayInterruptStopsEmulator(t *testing.T) {
	f := newFixture(t)
	for _, slug := range []string{"first", "second"} {
		f.add(t, slug, "GetSecret", strings.ReplaceAll(getScenario, "%[1]s", slug), false, result("fetch", "GetSecret", "{}"))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	starts, stops := 0, 0
	start := func(string, ...string) (*grpc.ClientConn, func() error, error) {
		starts++
		conn, stopServer, err := serve(t, secretServer{get: func(*sm.GetSecretRequest) (*sm.Secret, error) {
			cancel()
			return &sm.Secret{}, nil
		}})
		return conn, func() error { stops++; return stopServer() }, err
	}
	var stdout, stderr bytes.Buffer
	if code := runContext(ctx, f.args("holdout"), &stdout, &stderr, start); code != 2 || starts != 1 || stops != 1 {
		t.Fatalf("exit %d, starts %d, stops %d, stderr %q", code, starts, stops, &stderr)
	}
	if !strings.HasPrefix(stderr.String(), "tool errors: ") || strings.Count(stderr.String(), "\n") != 1 {
		t.Fatalf("holdout stderr = %q", &stderr)
	}
}

func TestStartProcessRelativeBinary(t *testing.T) {
	binary := script(t, `printf 'google-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	t.Chdir(filepath.Dir(filepath.Dir(binary)))
	_, stop, err := startProcess("./"+filepath.Join(filepath.Base(filepath.Dir(binary)), "emulator"), 2*time.Second, time.Second, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

func TestStartProcessDialsUnixSocket(t *testing.T) {
	// Unix socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("/tmp", "replay-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "emu space.sock")
	lis, err := net.Listen("unix", socket)
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("Unix bind restricted: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	sm.RegisterSecretManagerServiceServer(server, secretServer{})
	go server.Serve(lis)
	t.Cleanup(server.Stop)
	binary := script(t, "printf '%s%s\\n' 'google-cloud-emulator listening on unix:' \"$3\"\nexec /bin/sleep 30\n")
	conn, stop, err := startProcess(binary, 2*time.Second, time.Second, "", "", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err = sm.NewSecretManagerServiceClient(conn).GetSecret(ctx, &sm.GetSecretRequest{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("Unix RPC returned %v", err)
	}
}

func TestUnixEmulatorClientDialAddress(t *testing.T) {
	const socket = "/fixture/emu space.sock"
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	sm.RegisterSecretManagerServiceServer(server, secretServer{})
	go server.Serve(lis)
	t.Cleanup(server.Stop)
	conn, err := newEmulatorClient("unix:"+socket, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
		if addr != "unix://"+socket {
			return nil, fmt.Errorf("unexpected Unix address: %q", addr)
		}
		return lis.DialContext(ctx)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.Target(); got != "unix:///fixture/emu%20space.sock" {
		t.Fatalf("client target = %q", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err = sm.NewSecretManagerServiceClient(conn).GetSecret(ctx, &sm.GetSecretRequest{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("Unix target RPC returned %v", err)
	}
}

func TestSocketDirectoryRestriction(t *testing.T) {
	// A short root keeps the socket path within the platform limit.
	root, err := os.MkdirTemp("/tmp", "rs-")
	if err != nil {
		t.Skipf("short temporary directory unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	outside := t.TempDir()
	box := filepath.Join(root, "s-fixture")
	if err := os.Mkdir(box, 0o755); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(box, "file.sock")
	if err := os.WriteFile(regular, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(box, "link.sock")
	if err := os.Symlink(filepath.Join(outside, "target.sock"), link); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{
		"127.0.0.1:4000", "unix:" + filepath.Join(outside, "emu.sock"), "unix:" + filepath.Join(box, "..", "..", "emu.sock"),
		"unix:" + regular, "unix:" + link, "unix:" + filepath.Join(box, "missing.sock"),
	} {
		if err := validateListeningAddress(addr, root); err == nil {
			t.Errorf("accepted %q", addr)
		}
	}
	if err := validateListeningAddress("unix:"+filepath.Join(outside, "emu.sock"), ""); err != nil {
		t.Errorf("unrestricted Unix address rejected: %v", err)
	}

	socket := filepath.Join(box, "emu.sock")
	lis, err := net.Listen("unix", socket)
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("Unix bind restricted: %v", err)
	}
	if err != nil {
		t.Skipf("Unix socket unavailable: %v", err)
	}
	defer lis.Close()
	if err := validateListeningAddress("unix:"+socket, root); err != nil {
		t.Errorf("socket inside the directory rejected: %v", err)
	}
}

func TestStartupLimitFor(t *testing.T) {
	if got := startupLimitFor(""); got != 5*time.Second {
		t.Errorf("direct start limit = %v, want 5s", got)
	}
	if got := startupLimitFor("/sockets"); got != 30*time.Second {
		t.Errorf("emubox start limit = %v, want 30s", got)
	}
}

func TestEmulatorCoverageEnvironment(t *testing.T) {
	t.Setenv("GOCOVERDIR", "/inherited-coverage")
	dir := t.TempDir()
	binary := script(t, `printf '%s\n' "$GOCOVERDIR" > "$0.cover"
printf 'google-cloud-emulator listening on 127.0.0.1:1234\n'
while :; do /bin/sleep 0.02; done
`)
	_, stop, err := emulatorStarterFor("", dir)(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, binary+".cover"); got != dir+"\n" {
		t.Fatalf("child GOCOVERDIR = %q", got)
	}
}
