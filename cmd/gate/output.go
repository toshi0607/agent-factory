package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/toshi0607/agent-factory/internal/ticket"
)

func stageOutput(path string, write func(io.Writer) error) (string, error) {
	mode := os.FileMode(0o644)
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return "", err
	case !info.Mode().IsRegular():
		return "", errors.New("expected a regular output file")
	default:
		mode = info.Mode().Perm()
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".gate-*.tmp")
	if err != nil {
		return "", err
	}
	if err := errors.Join(write(f), f.Chmod(mode), f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func appendMetricsAndClose(opts options, line metricsLine) error {
	if err := os.MkdirAll(filepath.Dir(opts.metrics), 0o755); err != nil {
		return err
	}
	staged, err := stageOutput(opts.metrics, func(w io.Writer) error {
		if err := copyMetrics(w, opts.metrics); err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(line)
	})
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	if _, err := ticket.Close(opts.issues, line.TicketsClosed); err != nil {
		return err
	}
	return os.Rename(staged, opts.metrics)
}

func copyMetrics(w io.Writer, path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(w, f)
	if err != nil || n == 0 {
		return err
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], n-1); err != nil {
		return err
	}
	if last[0] != '\n' {
		_, err = io.WriteString(w, "\n")
	}
	return err
}
