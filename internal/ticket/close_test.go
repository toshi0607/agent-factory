package ticket

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func TestClose(t *testing.T) {
	const alpha = "---\nkey: alpha\n---\nAlpha body\n"
	const zebra = "---\nkey: zebra\n---\nZebra body\n"
	for _, tc := range []struct {
		name       string
		keys       []string
		closed     map[string]string
		moved      []string
		wantClosed map[string]string
		fail       bool
	}{
		{
			name: "move in filename order", keys: []string{"zebra", "alpha", "alpha"},
			moved: []string{"a.md", "z.md"}, wantClosed: map[string]string{"a.md": alpha, "z.md": zebra},
		},
		{
			name: "identical target", keys: []string{"alpha"}, closed: map[string]string{"a.md": alpha},
			moved: []string{"a.md"}, wantClosed: map[string]string{"a.md": alpha},
		},
		{
			name: "reopened target is replaced", keys: []string{"alpha", "zebra"}, closed: map[string]string{"z.md": "earlier closure"},
			moved: []string{"a.md", "z.md"}, wantClosed: map[string]string{"a.md": alpha, "z.md": zebra},
		},
		{
			name: "non-regular target", keys: []string{"zebra"}, closed: map[string]string{"z.md/inner": "directory"},
			wantClosed: map[string]string{"z.md": "<directory>"}, fail: true,
		},
		{name: "unknown key", keys: []string{"unused"}, wantClosed: map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			open := map[string]string{"a.md": alpha, "z.md": zebra, "other.txt": "ignore this"}
			for folder, files := range map[string]map[string]string{"open": open, "closed": tc.closed} {
				for name, content := range files {
					path := filepath.Join(dir, folder, name)
					if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			moved, err := Close(dir, tc.keys)
			if (err != nil) != tc.fail || !slices.Equal(moved, tc.moved) {
				t.Fatalf("Close = %v, %v; want %v, error=%t", moved, err, tc.moved, tc.fail)
			}
			for _, file := range tc.moved {
				delete(open, file)
			}
			if got := readTickets(t, filepath.Join(dir, "open")); !reflect.DeepEqual(got, open) {
				t.Errorf("open = %v, want %v", got, open)
			}
			if got := readTickets(t, filepath.Join(dir, "closed")); !reflect.DeepEqual(got, tc.wantClosed) {
				t.Errorf("closed = %v, want %v", got, tc.wantClosed)
			}
			if !tc.fail {
				moved, err := Close(dir, tc.keys)
				if len(moved) != 0 || err != nil {
					t.Errorf("second Close = %v, %v", moved, err)
				}
			}
		})
	}
}

func readTickets(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := make(map[string]string)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return got
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			got[entry.Name()] = "<directory>"
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got[entry.Name()] = string(data)
	}
	return got
}

func TestReadOpen(t *testing.T) {
	dir := t.TempDir()
	const doc = "---\nkey: \"widgets|GetWidget|OK->UNIMPLEMENTED|\"\norigin: recording-diff\nscenarios:\n  - {name: widgets/fixture-read, step: \"1\"}\n---\nbody\n"
	const definition = "---\nkey: widgets|definition\norigin: definition\n---\n"
	for name, content := range map[string]string{"a.md": doc, "b.md": definition} {
		path := filepath.Join(dir, "open", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ReadOpen(dir)
	want := []Info{
		{"a.md", "widgets|GetWidget|OK->UNIMPLEMENTED|", "recording-diff", []Occurrence{{"widgets/fixture-read", "1"}}},
		{"b.md", "widgets|definition", "definition", nil},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadOpen = %+v, %v", got, err)
	}
}
