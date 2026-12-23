package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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

func TestDeliverySockets(t *testing.T) {
	root := t.TempDir()
	dir, other := filepath.Join(root, "d-1"), filepath.Join(root, "d-2")
	for _, path := range []string{dir, other, filepath.Join(dir, "nested")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	args := func(admin, dispatch string) []string {
		return []string{"-project-number", "example-project=1", "-clock", "virtual", "-admin", admin, "-dispatch-via", dispatch}
	}
	in := func(dir string) []string { return args("unix:"+dir+"/admin.sock", "unix:"+dir+"/recv.sock") }
	got, rewritten, err := deliverySockets(root, in(dir))
	if err != nil || got != dir || !slices.Equal(rewritten, in("/sock")) {
		t.Fatalf("deliverySockets = %q, %q, %v", got, rewritten, err)
	}
	plain := []string{"-project-number", "example-project=1"}
	if got, rewritten, err := deliverySockets(root, plain); err != nil || got != "" || !slices.Equal(rewritten, plain) {
		t.Fatalf("without sockets = %q, %q, %v", got, rewritten, err)
	}
	for name, tc := range map[string]struct {
		root string
		args []string
	}{
		"outside root":      {root, in(t.TempDir())},
		"root itself":       {root, in(root)},
		"nested directory":  {root, in(filepath.Join(dir, "nested"))},
		"parent traversal":  {root, in(dir + "/../../d-1")},
		"symlink":           {root, in(link)},
		"missing directory": {root, in(filepath.Join(root, "missing"))},
		"no socket root":    {"", in(dir)},
		"two directories":   {root, args("unix:"+dir+"/admin.sock", "unix:"+other+"/recv.sock")},
		"other name":        {root, args("unix:"+dir+"/emu.sock", "unix:"+dir+"/recv.sock")},
		"not a socket path": {root, args(dir+"/admin.sock", "unix:"+dir+"/recv.sock")},
		"admin only":        {root, in(dir)[:6]},
	} {
		if got, _, err := deliverySockets(tc.root, tc.args); err == nil {
			t.Errorf("%s: accepted %q", name, got)
		}
	}
}

func TestRunMountsDeliveryDirectory(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "eb-")
	if err != nil {
		t.Skipf("short temporary directory unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	bin, dir := t.TempDir(), filepath.Join(root, "d-1")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"recv.sock", "emu.sock"} {
		listener, err := net.Listen("unix", filepath.Join(dir, name))
		if err != nil {
			t.Skipf("Unix socket unavailable: %v", err)
		}
		defer listener.Close()
	}
	script := `#!/bin/sh
case "$1" in
    create) printf '%s\n' "$@" > "$0.args" ;;
    inspect) printf '2\n' ;;
    start) printf '` + listeningPrefix + `unix:/sock/emu.sock\n' ;;
    rm) ;;
    *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stdout strings.Builder
	if err := run(t.Context(), []string{"-addr", "127.0.0.1:0", "-label", "fixture", "-image", "fixture", "-binary-dir", bin,
		"-socket-root", root, "--", "-admin", "unix:" + dir + "/admin.sock", "-dispatch-via", "unix:" + dir + "/recv.sock"}, &stdout); err != nil {
		t.Fatal(err)
	}
	if want := "unix:" + dir + "/emu.sock"; !strings.Contains(stdout.String(), want) {
		t.Errorf("announced %q, want %s", stdout.String(), want)
	}
	data, err := os.ReadFile(filepath.Join(bin, "docker.args"))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var mounts []string
	for i, arg := range args {
		if arg == "-v" {
			mounts = append(mounts, args[i+1])
		}
	}
	if !slices.Equal(mounts, []string{bin + ":/product:ro", dir + ":/sock:rw"}) ||
		!slices.Equal(args[len(args)-4:], []string{"-admin", "unix:/sock/admin.sock", "-dispatch-via", "unix:/sock/recv.sock"}) {
		t.Errorf("create args = %q", args)
	}
	// Replay owns the directory, and emubox adds none of its own.
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != "d-1" {
		t.Errorf("socket root holds %v, error %v", entries, err)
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
	// Exceed the file cap with non-coverage names.
	for i := range 256 {
		name := fmt.Sprintf("000-junk-%03d", i)
		if err := os.WriteFile(filepath.Join(cover, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	collectCoverage(t.Context(), sockets, dest)
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != counters || entries[1].Name() != meta {
		t.Fatalf("collected %v", entries)
	}
}

func TestRunCleansSocketDirectory(t *testing.T) {
	for _, name := range []string{"removed", "removal in progress", "removal failed"} {
		t.Run(name, func(t *testing.T) {
			bin, sockets, dest := t.TempDir(), t.TempDir(), t.TempDir()
			hash := strings.Repeat("0", 32)
			script := `#!/bin/sh
set -eu
case "$1" in
    create)
        for arg do
            case "$arg" in
                *:/sock:rw) printf fixture > "${arg%:/sock:rw}/cover/covmeta.` + hash + `" ;;
            esac
        done
        ;;
    inspect) printf '2\n' ;;
    start) ;;
    rm) test "$REMOVAL" = removed ;;
    container)
        # Docker still lists a container for a while when --rm is removing it.
        if test "$REMOVAL" = "removal in progress" && test -e "$0.listed"; then
            echo "Error: No such container" >&2
            exit 1
        fi
        test "$REMOVAL" = "removal in progress" || exit 1
        touch "$0.listed"
        echo id
        ;;
    *) exit 1 ;;
esac
`
			if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			fail := name == "removal failed"
			t.Setenv("REMOVAL", name)
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			err := run(t.Context(), []string{"-addr", "127.0.0.1:0", "-label", "fixture",
				"-image", "fixture", "-binary-dir", bin, "-socket-root", sockets, "-cover-dir", dest}, io.Discard)
			if (err != nil) != fail {
				t.Fatalf("run error = %v, want failure %t", err, fail)
			}
			entries, err := os.ReadDir(sockets)
			if err != nil || len(entries) != 0 {
				t.Fatalf("socket directory contained %v, error %v", entries, err)
			}
			_, err = os.Stat(filepath.Join(dest, "covmeta."+hash))
			if (err != nil) != fail {
				t.Fatalf("coverage stat error = %v, want failure %t", err, fail)
			}
		})
	}
}
