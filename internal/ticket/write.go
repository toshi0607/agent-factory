package ticket

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Write refreshes current tickets and reports stale keys from the open directory.
func (s *Set) Write(dir string) (Metrics, []error) {
	metrics := s.metrics()
	open := filepath.Join(dir, "open")
	if err := os.MkdirAll(open, 0o755); err != nil {
		return metrics, []error{err}
	}

	existing, errs, err := readOpen(open)
	if err != nil {
		return metrics, []error{err}
	}
	stale := make(map[string]bool)
	previous := make(map[string]bool, len(existing))
	for _, file := range existing {
		previous[file.key] = true
		if _, current := s.issues[file.key]; !current {
			stale[file.key] = true
		}
	}
	metrics.Stale = append(metrics.Stale, slices.Sorted(maps.Keys(stale))...)

	for _, key := range slices.Sorted(maps.Keys(s.issues)) {
		i := s.issues[key]
		file := filepath.Join(open, i.filename())
		if err := writeTicket(dir, file, i.render(s.commit)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
		} else if !previous[key] {
			metrics.Opened = append(metrics.Opened, key)
		}
	}
	return metrics, errs
}

type openTicket struct {
	name, key string
}

func readOpen(open string) ([]openTicket, []error, error) {
	info, err := os.Lstat(open)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("%s must be an open ticket directory", open)
	}
	entries, err := os.ReadDir(open)
	if err != nil {
		return nil, []error{err}, nil
	}
	var files []openTicket
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".md" {
			continue
		}
		file := filepath.Join(open, entry.Name())
		key, err := readKey(file, entry.Type())
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
			continue
		}
		files = append(files, openTicket{entry.Name(), key})
	}
	return files, errs, nil
}

func readKey(file string, mode fs.FileMode) (string, error) {
	if !mode.IsRegular() {
		return "", errors.New("expected a regular ticket file")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	return ParseKey(data)
}

// Occurrence is one scenario step listed in a ticket's front matter.
type Occurrence struct {
	Name string `yaml:"name"`
	Step string `yaml:"step"`
}

// Info is the front matter of one open ticket file.
type Info struct {
	Name, Key, Origin string
	Scenarios         []Occurrence
}

// ReadOpen reads the front matter of every ticket in the open directory.
func ReadOpen(issuesDir string) ([]Info, error) {
	return readTicketInfos(filepath.Join(issuesDir, "open"))
}

func readTicketInfos(open string) ([]Info, error) {
	files, errs, err := readOpen(open)
	if err = errors.Join(err, errors.Join(errs...)); err != nil {
		return nil, err
	}
	infos := make([]Info, 0, len(files))
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(open, file.name))
		if err != nil {
			return nil, err
		}
		header, err := parseHeader(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.name, err)
		}
		infos = append(infos, Info{file.name, header.Key, header.Origin, header.Scenarios})
	}
	return infos, nil
}

type header struct {
	Key       string       `yaml:"key"`
	Origin    string       `yaml:"origin"`
	Scenarios []Occurrence `yaml:"scenarios"`
}

// ParseKey reads the key from a ticket document.
func ParseKey(data []byte) (string, error) {
	var h struct {
		Key string `yaml:"key"`
	}
	err := decodeFront(data, &h)
	return h.Key, err
}

func parseHeader(data []byte) (header, error) {
	var h header
	err := decodeFront(data, &h)
	return h, err
}

func decodeFront(data []byte, dest any) error {
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	data, ok := bytes.CutPrefix(data, []byte("---\n"))
	if !ok {
		return errors.New("missing ticket front matter")
	}
	front, _, ok := bytes.Cut(data, []byte("\n---\n"))
	if !ok {
		front, ok = bytes.CutSuffix(data, []byte("\n---"))
	}
	if !ok {
		return errors.New("unterminated ticket front matter")
	}
	var key struct {
		Key string `yaml:"key"`
	}
	if err := yaml.Unmarshal(front, &key); err != nil {
		return err
	}
	if strings.TrimSpace(key.Key) == "" {
		return errors.New("ticket front matter has no key")
	}
	return yaml.Unmarshal(front, dest)
}

func (i *issue) render(commit string) string {
	var out strings.Builder
	fmt.Fprintf(&out, "---\nkey: %s\norigin: recording-diff\nkind: %s\nservice: %s\nrpc: %s\npath: %s\ncorpus_commit: %s\nscenarios:\n",
		strconv.Quote(i.key), i.kind, i.service, i.rpc, strconv.Quote(i.path), strconv.Quote(commit))
	scenarios := slices.SortedFunc(maps.Keys(i.scenarios), func(a, b occurrence) int {
		return cmp.Or(strings.Compare(a.name, b.name), strings.Compare(a.step, b.step))
	})
	for _, occ := range scenarios {
		step, _ := yaml.Marshal(occ.step)
		fmt.Fprintf(&out, "  - {name: %s, step: %s}\n", occ.name, bytes.TrimSpace(step))
	}
	fmt.Fprintf(&out, "---\n## Baseline\n%s\n## Emulator\n%s\n", i.baseline, i.candidate)
	return out.String()
}

func writeTicket(dir, target, content string) error {
	f, err := os.CreateTemp(dir, ".replay-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.WriteString(f, content)
	if err = errors.Join(err, f.Chmod(0o644), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), target)
}
