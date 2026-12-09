package main

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/judge/google-cloud-emulator/p0"
)

func git(dir string, input []byte, args ...string) ([]byte, error) {
	return patchcheck.Git(dir, input, args...)
}

func taskAllows(task p0.Task, name string) bool {
	return p0.PathAllowed(task, name) && path.Base(name) != "unimplemented.json"
}

func inspectPatch(product, base string, task p0.Task, patch []byte) (int, error) {
	_, code, err := patchcheck.Inspect(product, base, patch, func(name string) bool { return taskAllows(task, name) })
	return code, err
}

func inspectTicketPatch(product, base string, patch []byte) (int, error) {
	_, code, err := patchcheck.Inspect(product, base, patch, func(name string) bool {
		root, _, _ := strings.Cut(path.Clean(name), "/")
		switch strings.ToLower(root) {
		case "corpus", "issues", "metrics", "agents.md":
			return false
		}
		return true
	})
	if rejection, ok := errors.AsType[*patchcheck.Rejection](err); ok {
		return code, fmt.Errorf("ticket patch rejected (%s): %q", rejection.Category, rejection.Path)
	}
	if err != nil {
		return code, errors.New("cannot inspect ticket patch")
	}
	return code, nil
}
