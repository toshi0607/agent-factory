package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestCreateArgs(t *testing.T) {
	got := createArgs("fixture-box", "fixture-image", "/built bins", "/sockets", 12, 34, []string{"-project-number", "example-project=123456789012"})
	want := []string{
		"create", "--name", "fixture-box", "--pull", "never", "--network", "none", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "1024", "--memory", "4g",
		"--log-driver", "none", "--user", "12:34", "-v", "/built bins:/product:ro", "-v", "/sockets:/sock:rw",
		"--entrypoint", "/product/emulator", "fixture-image", "-addr", "unix:/sock/emu.sock",
		"-project-number", "example-project=123456789012",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Docker args = %q, want %q", got, want)
	}
}

func TestForwardListening(t *testing.T) {
	var out bytes.Buffer
	input := strings.Repeat("x", 1<<20) + "\nprivate startup detail\n" + listeningPrefix + "unix:/arbitrary.sock\n" +
		listeningPrefix + "unix:/sock/emu.sock\r\nprivate shutdown detail\n"
	forwardListening(strings.NewReader(input), &out, "/fresh/emu.sock")
	if want := listeningPrefix + "unix:/fresh/emu.sock\n"; out.String() != want {
		t.Fatalf("stdout = %q, want %q", out.String(), want)
	}
}
