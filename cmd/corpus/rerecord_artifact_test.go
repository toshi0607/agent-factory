package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRerecordPatchAllowlist(t *testing.T) {
	const recording = "corpus/recordings/secretmanager/alpha.jsonl"
	const open = "issues/open/alpha.md"
	for _, tc := range []struct {
		name, path, link string
		kind             byte
		size             int64
		ok               bool
	}{
		{"recording", recording, "", tar.TypeReg, 3, true},
		{"open ticket", open, "", tar.TypeReg, 1, true},
		{"closed ticket", "issues/closed/alpha-v2.md", "", tar.TypeReg, 0, true},
		{"long ticket", "issues/open/" + strings.Repeat("a", 110) + ".md", "", tar.TypeReg, 2, true},
		{"traversal", "corpus/recordings/secretmanager/../alpha.jsonl", "", tar.TypeReg, 0, false},
		{"absolute", "/" + recording, "", tar.TypeReg, 0, false},
		{"other path", "services/secretmanager/app.go", "", tar.TypeReg, 0, false},
		{"nested ticket", "issues/open/secretmanager/alpha.md", "", tar.TypeReg, 0, false},
		{"symlink", recording, "services/secretmanager/app.go", tar.TypeSymlink, 0, false},
		{"hard link", open, recording, tar.TypeLink, 0, false},
		{"directory", open, "", tar.TypeDir, 0, false},
		{"large recording", recording, "", tar.TypeReg, 4<<20 + 1, false},
		{"large ticket", open, "", tar.TypeReg, 1<<20 + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			w := tar.NewWriter(&data)
			if err := w.WriteHeader(&tar.Header{Name: tc.path, Linkname: tc.link, Typeflag: tc.kind, Size: tc.size, Mode: 0o777}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, strings.Repeat("a", int(tc.size))); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			existing := filepath.Join(root, "corpus/recordings/secretmanager/original.jsonl")
			putFile(t, existing, []byte("original"))
			archive := filepath.Join(t.TempDir(), "patch.tar")
			putFile(t, archive, data.Bytes())
			err := applyRerecord(root, archive)
			if (err == nil) != tc.ok {
				t.Fatalf("apply = %v, want success %v", err, tc.ok)
			}
			if tc.ok {
				if _, err := os.Stat(existing); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("old recording still present: %v", err)
				}
				got := filepath.Join(root, tc.path)
				info, err := os.Stat(got)
				if err != nil || info.Mode().Perm() != 0o644 || len(readBytes(t, got)) != int(tc.size) {
					t.Fatalf("applied file info = %v, %v", info, err)
				}
			} else if string(readBytes(t, existing)) != "original" {
				t.Fatal("invalid tar changed product")
			}
		})
	}
}

func TestRerecordPatchRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, string, string, string)
		ok      bool
	}{
		{"normal", func(*testing.T, string, string, string) {}, true},
		{"truncated", func(t *testing.T, _, archive, _ string) {
			data := readBytes(t, archive)
			putFile(t, archive, data[:len(data)-512])
		}, false},
		{"trailing data", func(t *testing.T, _, archive, _ string) {
			putFile(t, archive, append(readBytes(t, archive), 0))
		}, false},
		{"product symlink", func(t *testing.T, _, _, target string) {
			if err := os.Symlink(t.TempDir(), filepath.Join(target, "issues")); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := t.TempDir(), t.TempDir()
			archive := filepath.Join(t.TempDir(), "patch.tar")
			const fresh = "corpus/recordings/secretmanager/new-case.jsonl"
			const old = "corpus/recordings/secretmanager/old-case.jsonl"
			putFile(t, filepath.Join(source, fresh), []byte("new bytes"))
			putFile(t, filepath.Join(source, "issues/closed/stale.md"), []byte("closed"))
			putFile(t, filepath.Join(target, old), []byte("old bytes"))
			putFile(t, filepath.Join(target, "README.md"), []byte("unchanged"))
			if err := packRerecord(source, archive); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, source, archive, target)
			err := applyRerecord(target, archive)
			if (err == nil) != tc.ok {
				t.Fatalf("apply = %v, want success %v", err, tc.ok)
			}
			if !tc.ok {
				if string(readBytes(t, filepath.Join(target, old))) != "old bytes" {
					t.Fatal("invalid tar changed recordings")
				}
				return
			}
			if string(readBytes(t, filepath.Join(target, fresh))) != "new bytes" ||
				string(readBytes(t, filepath.Join(target, "issues/closed/stale.md"))) != "closed" ||
				string(readBytes(t, filepath.Join(target, "README.md"))) != "unchanged" {
				t.Fatal("patch applied incorrect content")
			}
		})
	}
}
