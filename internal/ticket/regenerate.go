package ticket

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// Regenerate replaces the open recording-diff set with the replay's keys. A reopened
// ticket keeps its closed copy, so a later close replaces that copy.
func (s *Set) Regenerate(dir string) (opened, closed int, err error) {
	if info, err := os.Lstat(dir); err == nil && !info.IsDir() || err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, 0, errors.New("expected an issues directory")
	}
	openDir := filepath.Join(dir, "open")
	current, err := optionalTickets(openDir)
	if err != nil {
		return 0, 0, err
	}
	history, err := optionalTickets(filepath.Join(dir, "closed"))
	if err != nil {
		return 0, 0, err
	}
	currentByKey := make(map[string]string)
	closedByKey := make(map[string]string)
	closedByName := make(map[string]Info)
	names := make(map[string]string)
	var stale []openTicket
	for _, f := range history {
		if f.Origin == "recording-diff" && closedByKey[f.Key] == "" {
			closedByKey[f.Key] = f.Name
		}
		closedByName[f.Name] = f
	}
	for _, f := range current {
		if f.Origin != "recording-diff" {
			names[f.Name] = "" // Reserve the filename without assigning it to a replay key.
			continue
		}
		if currentByKey[f.Key] != "" {
			return 0, 0, fmt.Errorf("duplicate open ticket key %q", f.Key)
		}
		currentByKey[f.Key], names[f.Name] = f.Name, f.Key
		if s.issues[f.Key] == nil {
			if prior, ok := closedByName[f.Name]; ok && (prior.Key != f.Key || prior.Origin != f.Origin) {
				return 0, 0, fmt.Errorf("closed ticket filename collision: %s", f.Name)
			}
			stale = append(stale, openTicket{f.Name, f.Key})
		}
	}

	keys := slices.Sorted(maps.Keys(s.issues))
	targets := make(map[string]string, len(keys))
	for _, key := range keys {
		name := currentByKey[key]
		if name == "" {
			name = closedByKey[key]
			if name == "" {
				name = s.issues[key].filename()
			}
		}
		if owner, ok := names[name]; ok && owner != key {
			return 0, 0, fmt.Errorf("open ticket filename collision: %s", name)
		}
		names[name], targets[key] = key, name
	}
	if err := os.MkdirAll(openDir, 0o755); err != nil {
		return 0, 0, err
	}
	for _, key := range keys {
		if err := writeTicket(dir, filepath.Join(openDir, targets[key]), s.issues[key].render(s.commit)); err != nil {
			return opened, 0, err
		}
		if currentByKey[key] == "" {
			opened++
		}
	}
	moved, err := closeFiles(dir, stale)
	return opened, len(moved), err
}

func optionalTickets(dir string) ([]Info, error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return readTicketInfos(dir)
}

// Count is the number of distinct ticket keys produced by replay.
func (s *Set) Count() int {
	return len(s.issues)
}
