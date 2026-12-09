package ticket

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// OpenKeys returns the sorted, distinct keys in the open ticket directory.
func OpenKeys(issuesDir string) ([]string, error) {
	files, errs, err := readOpen(filepath.Join(issuesDir, "open"))
	if err = errors.Join(err, errors.Join(errs...)); err != nil {
		return nil, err
	}
	keys := make(map[string]bool, len(files))
	for _, file := range files {
		keys[file.key] = true
	}
	return slices.Sorted(maps.Keys(keys)), nil
}

// Close moves matching open tickets to closed and returns their sorted file names.
// An existing closed copy with different content is replaced by the open file;
// an identical copy is kept and the open file is removed.
func Close(issuesDir string, keys []string) (moved []string, err error) {
	if len(keys) == 0 {
		return nil, nil
	}
	open := filepath.Join(issuesDir, "open")
	files, errs, err := readOpen(open)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err = errors.Join(err, errors.Join(errs...)); err != nil {
		return nil, err
	}
	wanted := make(map[string]bool, len(keys))
	for _, key := range keys {
		wanted[key] = true
	}
	files = slices.DeleteFunc(files, func(file openTicket) bool { return !wanted[file.key] })
	return closeFiles(issuesDir, files)
}

func closeFiles(issuesDir string, files []openTicket) (moved []string, err error) {
	if len(files) == 0 {
		return nil, nil
	}

	open := filepath.Join(issuesDir, "open")
	closed := filepath.Join(issuesDir, "closed")
	if info, err := os.Lstat(closed); err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("%s must be a closed ticket directory", closed)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	identical := make(map[string]bool)
	for _, file := range files {
		target := filepath.Join(closed, file.name)
		info, err := os.Lstat(target)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular ticket file", target)
		}
		dest, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		src, err := os.ReadFile(filepath.Join(open, file.name))
		if err != nil {
			return nil, err
		}
		identical[file.name] = bytes.Equal(dest, src)
	}

	if err := os.MkdirAll(closed, 0o755); err != nil {
		return nil, err
	}
	for _, file := range files {
		src := filepath.Join(open, file.name)
		if identical[file.name] {
			err = os.Remove(src)
		} else {
			err = os.Rename(src, filepath.Join(closed, file.name))
		}
		if err != nil {
			return moved, err
		}
		moved = append(moved, file.name)
	}
	return moved, nil
}
