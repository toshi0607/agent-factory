package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCreateArgs(t *testing.T) {
	got := createArgs("fixture-box", "fixture-run", "fixture-image", "/built bins", "/sockets", 12, 34, false, []string{"-project-number", "example-project=123456789012"})
	want := []string{
		"create", "--rm", "--name", "fixture-box", "--label", "agent-factory.ticket-emu=fixture-run",
		"--pull", "never", "--network", "none", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "1024", "--memory", "4g",
		"--log-driver", "none", "--user", "12:34", "-v", "/built bins:/product:ro", "-v", "/sockets:/sock:rw",
		"--entrypoint", "/product/emulator", "fixture-image", "-addr", "unix:/sock/emu.sock",
		"-project-number", "example-project=123456789012",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Docker args = %q, want %q", got, want)
	}
	boxed := createArgs("fixture-box", "fixture-run", "fixture-image", "/built bins", "/sockets", 12, 34, true, got[len(got)-2:])
	withCover := slices.Insert(slices.Clone(want), slices.Index(want, "--entrypoint"), "-e", "GOCOVERDIR=/sock/cover")
	if !slices.Equal(boxed, withCover) {
		t.Fatalf("Docker coverage args = %q, want %q", boxed, withCover)
	}
}

func TestForwardListening(t *testing.T) {
	var out bytes.Buffer
	input := strings.Repeat("x", 1<<20) + "\nprivate startup detail\n" + listeningPrefix + "unix:/arbitrary.sock\n" +
		listeningPrefix + "unix:/sock/emu.sock\r\nprivate shutdown detail\n"
	var checked string
	err := forwardListening(strings.NewReader(input), &out, "/fresh/emu.sock", func(path string) error {
		checked = path
		return nil
	})
	if want := listeningPrefix + "unix:/fresh/emu.sock\n"; err != nil || out.String() != want || checked != "/fresh/emu.sock" {
		t.Fatalf("stdout = %q, error %v, want %q", out.String(), err, want)
	}

	out.Reset()
	err = forwardListening(strings.NewReader(listeningPrefix+"unix:/sock/emu.sock\n"), &out, "/fresh/emu.sock", func(string) error {
		return errors.New("fixture rejection")
	})
	if err == nil || out.Len() != 0 {
		t.Fatalf("rejected socket announced: %q, %v", out.String(), err)
	}
}

func TestCheckSocket(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{regular, link, filepath.Join(dir, "missing.sock")} {
		if checkSocket(path) == nil {
			t.Errorf("accepted %s", filepath.Base(path))
		}
	}

	short, err := os.MkdirTemp("/tmp", "eb-")
	if err != nil {
		t.Skipf("short temporary directory unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	socket := filepath.Join(short, "emu.sock")
	lis, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("Unix bind unavailable: %v", err)
	}
	defer lis.Close()
	if err := checkSocket(socket); err != nil {
		t.Fatalf("socket rejected: %v", err)
	}
	socketLink := filepath.Join(short, "link.sock")
	if err := os.Symlink(socket, socketLink); err != nil {
		t.Fatal(err)
	}
	if checkSocket(socketLink) == nil {
		t.Fatal("symlink to a socket accepted")
	}
}

func TestCollectCoverage(t *testing.T) {
	hash := strings.Repeat("a", 32)
	meta, counters := "covmeta."+hash, "covcounters."+hash+".123.456"
	sockets, dest := t.TempDir(), t.TempDir()
	cover := filepath.Join(sockets, "cover")
	if err := os.Mkdir(cover, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{meta, counters, "covmeta." + strings.ToUpper(hash), counters + ".extra", "ignored"} {
		if err := os.WriteFile(filepath.Join(cover, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(cover, "covcounters."+hash+".1.1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(counters, filepath.Join(cover, "covcounters."+hash+".2.2")); err != nil {
		t.Fatal(err)
	}
	collectCoverage(sockets, dest)
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != counters || entries[1].Name() != meta {
		t.Fatalf("collected %v", entries)
	}
}
