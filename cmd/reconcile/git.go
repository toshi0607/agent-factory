package main

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"

	"github.com/toshi0607/agent-factory/internal/policy"
)

const mainTarget = "refs/heads/main"

var (
	commitHash = regexp.MustCompile(`^[0-9a-f]{40}$`)
	patchHash  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type repository string

func (repo repository) git(ctx context.Context, input string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "--no-optional-locks", "--no-lazy-fetch"}, args...)...)
	command.Dir = string(repo)
	command.Stdin = strings.NewReader(input)
	// Git errors and commit messages may contain user-controlled text.
	out, err := command.Output()
	return string(out), err
}

func (repo repository) isAncestor(ctx context.Context, commit, ref string) (bool, error) {
	kind, err := repo.git(ctx, commit+"\n", "cat-file", "--batch-check=%(objecttype)")
	if err != nil {
		return false, errors.New("could not read a product Git object")
	}
	switch strings.TrimSpace(kind) {
	case commit + " missing", "tree", "blob", "tag":
		return false, nil
	case "commit":
	default:
		return false, errors.New("unexpected product Git object type")
	}
	_, err = repo.git(ctx, "", "merge-base", "--is-ancestor", commit, ref)
	if err == nil {
		return true, nil
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 {
		return false, nil
	}
	return false, errors.New("could not check product Git ancestry")
}

func (r *report) checkCommits(ctx context.Context, opt options, cfg policy.Reconcile, records []reflection) error {
	repo := repository(opt.product)
	ref, err := repo.git(ctx, "", "show-ref", "--verify", "--hash", "--", opt.ref)
	ref = strings.TrimSpace(ref)
	if err != nil || !commitHash.MatchString(ref) {
		return errors.New("could not resolve the product ref to a commit")
	}
	shallow, err := repo.git(ctx, "", "rev-parse", "--is-shallow-repository")
	if err != nil || strings.TrimSpace(shallow) != "false" {
		return errors.New("product Git ancestry requires a complete checkout")
	}
	anchor := strings.ToLower(cfg.AnchorCommit)
	ancestor, err := repo.isAncestor(ctx, anchor, ref)
	if err != nil {
		return err
	}

	if ancestor {
		commits, err := repo.git(ctx, "", "rev-list", "--first-parent", anchor+".."+ref)
		if err != nil {
			return errors.New("could not list first-parent product commits")
		}
		byCommit := make(map[string][]reflection)
		for _, record := range records {
			byCommit[record.Commit] = append(byCommit[record.Commit], record)
		}
		for hash := range strings.FieldsSeq(commits) {
			if err := r.checkCommit(ctx, repo, hash, cfg, byCommit[hash]); err != nil {
				return err
			}
		}
	} else {
		r.add("anchor-not-ancestor", anchor)
	}

	checked := make(map[string]bool)
	for _, rec := range records {
		hash := strings.ToLower(rec.Commit)
		if !commitHash.MatchString(hash) {
			r.add("record-without-commit", rec.object)
			continue
		}
		if checked[hash] {
			continue
		}
		checked[hash] = true
		exists, err := repo.isAncestor(ctx, hash, ref)
		if err != nil {
			return err
		}
		if !exists {
			r.add("record-without-commit", hash)
		}
	}
	if ancestor {
		r.Checks["commits"] = "checked"
	}
	return nil
}

func (r *report) checkCommit(ctx context.Context, repo repository, hash string, cfg policy.Reconcile, records []reflection) error {
	if !commitHash.MatchString(hash) {
		return errors.New("Git returned an invalid product commit ID")
	}
	r.Counts["commits"]++
	data, err := repo.git(ctx, "", "show", "-s", "--no-notes", "--format=%P%x00%(trailers:only,unfold)", hash, "--")
	if err != nil {
		return errors.New("could not read product commit trailers")
	}
	parents, trailers, ok := strings.Cut(data, "\x00")
	if !ok {
		return errors.New("Git did not return product commit trailers")
	}
	parent, _, _ := strings.Cut(strings.TrimSpace(parents), " ")
	_, workCount := trailer(trailers, "Factory-Work-Id")
	if workCount != 0 {
		patch, patchCount := trailer(trailers, "Factory-Patch-Sha256")
		if patchCount != 1 || !patchHash.MatchString(patch) ||
			!commitHash.MatchString(parent) || !hasReflection(records, parent, patch) {
			r.add("commit-without-record", hash)
		}
		return nil
	}

	args := []string{"diff-tree", "--no-commit-id", "--no-ext-diff", "--no-textconv", "-r", "--no-renames", "--name-only", "-z"}
	if parent == "" {
		args = append(args, "--root")
	} else if commitHash.MatchString(parent) {
		args = append(args, parent)
	} else {
		return errors.New("Git returned an invalid first parent")
	}
	paths, err := repo.git(ctx, "", append(args, hash, "--")...)
	if err != nil {
		return errors.New("could not read changed paths from product Git history")
	}
	for path := range strings.SplitSeq(paths, "\x00") {
		if cfg.MatchesPath(path) {
			r.add("unrecorded-change-in-factory-paths", hash)
			break
		}
	}
	return nil
}

func trailer(trailers, key string) (value string, count int) {
	for line := range strings.SplitSeq(trailers, "\n") {
		name, text, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), key) {
			value, count = strings.TrimSpace(text), count+1
		}
	}
	return value, count
}

func hasReflection(records []reflection, parent, patch string) bool {
	for _, rec := range records {
		if rec.Parent == parent && rec.PatchSHA256 == patch {
			return true
		}
	}
	return false
}
