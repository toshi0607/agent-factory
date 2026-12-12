package main

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/toshi0607/agent-factory/internal/coverreport"
	"github.com/toshi0607/agent-factory/internal/delivery"
)

// collectCoverage runs after container removal and before socket cleanup.
// Copies can cross filesystems. A failed copy leaves no partial file.
func collectCoverage(ctx context.Context, sockets, dest string) {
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
	const maxFilesPerStart = 64
	files := 0
	remaining := int64(coverreport.MaxFileBytes)
	for entries := 0; entries < coverreport.MaxEntries && ctx.Err() == nil; {
		names, err := dir.Readdirnames(min(128, coverreport.MaxEntries-entries))
		entries += len(names)
		for _, name := range names {
			if !coverreport.IsCoverageFile(name) {
				continue
			}
			remaining -= copyCoverage(ctx, root, name, dest, remaining)
			files++
			if files == maxFilesPerStart || remaining == 0 || ctx.Err() != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func copyCoverage(ctx context.Context, root *os.Root, name, dest string, remaining int64) int64 {
	if ctx.Err() != nil {
		return 0
	}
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
		for left := info.Size(); left > 0; {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := io.CopyN(w, f, min(left, 1<<20))
			if err != nil {
				return err
			}
			left -= n
		}
		return ctx.Err()
	})
	return info.Size()
}
