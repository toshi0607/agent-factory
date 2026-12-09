package main

import (
	"archive/tar"
	"errors"
	"flag"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/factorystate"
)

const (
	maxPatchSize    = 512 << 20
	maxPatchEntries = 10000
)

var (
	errPatch      = errors.New("invalid re-recording patch")
	recordingPath = regexp.MustCompile(`^corpus/recordings/[a-z0-9-]{1,64}/[a-z0-9-]{3,60}\.jsonl$`)
	ticketPath    = regexp.MustCompile(`^issues/(open|closed)/[A-Za-z0-9][A-Za-z0-9._-]{0,249}\.md$`)
)

func rerecordArtifactCommand(command string, flags *flag.FlagSet, args []string) error {
	flags.SetOutput(io.Discard)
	switch command {
	case "check-rerecord-metric":
		file := flags.String("file", "", "re-recording metric file")
		if parse(flags, args, file) != nil {
			return errors.New("invalid metric flags")
		}
		return factorystate.CheckRerecordMetric(*file)
	case "rerecord-metric":
		training := flags.String("training-report", "", "training re-recording report")
		holdout := flags.String("holdout-report", "", "holdout re-recording report")
		before := flags.String("before", "", "previous training replay summary")
		after := flags.String("after", "", "ticket regeneration summary")
		commit := flags.String("product-commit", "", "product commit SHA")
		baseline := flags.String("baseline", "", "new baseline date")
		stamp := flags.String("time", "", "time (RFC3339 UTC)")
		out := flags.String("out", "", "metric output file")
		if parse(flags, args, training, holdout, before, after, commit, baseline, stamp, out) != nil {
			return errors.New("invalid metric flags")
		}
		return factorystate.WriteRerecordMetric(*training, *holdout, *before, *after, *commit, *baseline, *stamp, *out)
	default:
		product := flags.String("product", "", "product tree")
		file := flags.String("file", "", "patch tar file")
		if parse(flags, args, product, file) != nil {
			return errors.New("invalid patch flags")
		}
		if command == "pack-rerecord" {
			return packRerecord(*product, *file)
		}
		return applyRerecord(*product, *file)
	}
}

func patchFileLimit(name string) int64 {
	switch {
	case recordingPath.MatchString(name):
		return 4 << 20
	case ticketPath.MatchString(name) && !strings.Contains(path.Base(name), ".."):
		return 1 << 20
	default:
		return 0
	}
}

// patchTree lists only files managed by re-recording. Check directory types
// before traversing each branch so a product symlink cannot redirect a write.
func patchTree(root *os.Root) ([]string, error) {
	for _, dir := range []string{"corpus", "issues", "corpus/recordings", "issues/open", "issues/closed"} {
		info, err := root.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return nil, errPatch
		}
	}
	var names []string
	for _, dir := range []string{"corpus/recordings", "issues/open", "issues/closed"} {
		if _, err := root.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := fs.WalkDir(root.FS(), dir, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() && name == dir {
				return nil
			}
			if dir == "corpus/recordings" {
				if entry.IsDir() && path.Dir(name) == dir {
					return nil
				}
			} else if path.Dir(name) != dir || path.Ext(name) != ".md" {
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if patchFileLimit(name) == 0 || !entry.Type().IsRegular() || len(names) == maxPatchEntries {
				return errPatch
			}
			names = append(names, name)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(names)
	return names, nil
}

func packRerecord(product, file string) error {
	root, err := os.OpenRoot(product)
	if err != nil {
		return err
	}
	defer root.Close()
	names, err := patchTree(root)
	if err != nil {
		return err
	}
	return delivery.WriteAtomic(file, func(w io.Writer) error {
		archive := tar.NewWriter(w)
		var total int64 = 1024 // tar terminator
		for _, name := range names {
			info, err := root.Lstat(name)
			if err != nil || !info.Mode().IsRegular() || info.Size() > patchFileLimit(name) {
				return errPatch
			}
			total += 512 + (info.Size()+511)/512*512
			if len(name) > 100 {
				total += 1024 // at most one PAX path record plus its header
			}
			if total > maxPatchSize {
				return errPatch
			}
			if err := archive.WriteHeader(&tar.Header{
				Name: name, Mode: 0o644, Size: info.Size(), Typeflag: tar.TypeReg, Format: tar.FormatPAX,
			}); err != nil {
				return err
			}
			if err := copyPatchFile(root, name, archive, info.Size()); err != nil {
				return err
			}
		}
		return archive.Close()
	})
}

func copyPatchFile(root *os.Root, name string, dest io.Writer, size int64) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.CopyN(dest, f, size)
	return err
}

func applyRerecord(product, file string) error {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPatchSize || info.Size() < 1024 {
		return errPatch
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	stage, err := os.MkdirTemp("", "rerecord-patch-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	files, err := unpackRerecord(f, stage)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(product)
	if err != nil {
		return err
	}
	defer root.Close()
	existing, err := patchTree(root)
	if err != nil {
		return err
	}
	// Preflight parent paths for new files, including empty recording directories.
	for name := range files {
		dir := path.Dir(name)
		if info, err := root.Lstat(dir); err == nil && !info.IsDir() || err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errPatch
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data, err := os.ReadFile(filepath.Join(stage, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
			return err
		}
		if err := root.WriteFile(name, data, 0o644); err != nil {
			return err
		}
		if err := root.Chmod(name, 0o644); err != nil {
			return err
		}
	}
	for _, name := range existing {
		if !files[name] {
			if err := root.Remove(name); err != nil {
				return err
			}
		}
	}
	return nil
}

func unpackRerecord(f *os.File, stage string) (map[string]bool, error) {
	archive := tar.NewReader(f)
	files := make(map[string]bool)
	var padding int64
	for {
		position, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return nil, err
		}
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			end, seekErr := f.Seek(0, io.SeekCurrent)
			if seekErr != nil || end != position+padding+1024 {
				return nil, errPatch
			}
			break
		}
		if err != nil {
			return nil, errPatch
		}
		limit := patchFileLimit(header.Name)
		if limit == 0 || header.Typeflag != tar.TypeReg || header.Linkname != "" ||
			!validPatchPAX(header) ||
			header.Size < 0 || header.Size > limit || files[header.Name] || len(files) == maxPatchEntries {
			return nil, errPatch
		}
		padding = (512 - header.Size%512) % 512
		data, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
		if err != nil || int64(len(data)) != header.Size {
			return nil, errPatch
		}
		target := filepath.Join(stage, filepath.FromSlash(header.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return nil, err
		}
		files[header.Name] = true
	}
	if _, err := f.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		return nil, errPatch
	}
	return files, nil
}

// Long safe names may be encoded in a PAX path record. Reject all other
// extensions, including links, sparse files, and permission metadata.
func validPatchPAX(header *tar.Header) bool {
	if len(header.PAXRecords) == 0 {
		return true
	}
	return len(header.PAXRecords) == 1 && header.PAXRecords["path"] == header.Name
}
