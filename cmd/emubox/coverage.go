package main

import (
	"io"
	"os"
	"path/filepath"

	"github.com/toshi0607/agent-factory/internal/coverreport"
	"github.com/toshi0607/agent-factory/internal/delivery"
)

// collectCoverage runs after container removal and before socket cleanup.
// Copies can cross filesystems. A failed copy leaves no partial file.
func collectCoverage(sockets, dest string) {
	root, err := os.OpenRoot(sockets)
	if err != nil {
		return
	}
	defer root.Close()
	info, err := root.Lstat("cover")
	if err != nil || !info.IsDir() {
		return
	}
	dir, err := root.Open("cover")
	if err != nil {
		return
	}
	defer dir.Close()
	const maxEntriesPerStart = 64
	names, _ := dir.Readdirnames(maxEntriesPerStart)
	remaining := int64(coverreport.MaxFileBytes)
	for _, name := range names {
		if !coverreport.IsCoverageFile(name) {
			continue
		}
		remaining -= copyCoverage(root, name, dest, remaining)
	}
}

func copyCoverage(root *os.Root, name, dest string, remaining int64) int64 {
	source := filepath.Join("cover", name)
	info, err := root.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() > remaining {
		return 0
	}
	f, err := root.Open(source)
	if err != nil {
		return 0
	}
	defer f.Close()
	_ = delivery.WriteAtomic(filepath.Join(dest, name), func(w io.Writer) error {
		_, err := io.CopyN(w, f, info.Size())
		return err
	})
	return info.Size()
}
