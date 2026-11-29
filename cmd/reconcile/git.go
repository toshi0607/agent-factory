package main

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/policy"
)

const (
	mainTarget = "refs/heads/main"
	// settleTime lets a reflect run finish pushing and publishing its record.
	settleTime = 15 * time.Minute
)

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

// settling reports whether t is younger than the settle time. A time further
// in the future than the settle time is not treated as settling.
func settling(t, now time.Time) bool {
	return t.After(now.Add(-settleTime)) && !t.After(now.Add(settleTime))
}

func (r *report) commitDisagreement(kind, id string, at, now time.Time) {
	if settling(at, now) {
		r.deferFinding(kind, id)
	} else {
		r.add(kind, id)
	}
}

func (r *report) checkCommits(ctx context.Context, opt options, cfg policy.Reconcile, records []reflection, now time.Time) error {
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
			if err := r.checkCommit(ctx, repo, hash, cfg, byCommit[hash], now); err != nil {
				return err
			}
		}
	} else {
		r.add("anchor-not-ancestor", anchor)
	}

	oldest := make(map[string]time.Time)
	var hashes []string
	for _, rec := range records {
		hash := strings.ToLower(rec.Commit)
		if !commitHash.MatchString(hash) {
			r.commitDisagreement("record-without-commit", rec.object, rec.at, now)
			continue
		}
		if at, seen := oldest[hash]; !seen {
			hashes = append(hashes, hash)
			oldest[hash] = rec.at
		} else if rec.at.Before(at) {
			oldest[hash] = rec.at
		}
	}
	for _, hash := range hashes {
		exists, err := repo.isAncestor(ctx, hash, ref)
		if err != nil {
			return err
		}
		if !exists {
			r.commitDisagreement("record-without-commit", hash, oldest[hash], now)
		}
	}
	if ancestor {
		r.Checks["commits"] = "checked"
		if r.Counts["commits_outside_window"] > 0 {
			r.Checks["commits"] = "partial"
		}
	}
	return nil
}

func (r *report) checkCommit(ctx context.Context, repo repository, hash string, cfg policy.Reconcile, records []reflection, now time.Time) error {
	if !commitHash.MatchString(hash) {
		return errors.New("Git returned an invalid product commit ID")
	}
	data, err := repo.git(ctx, "", "show", "-s", "--no-notes", "--format=%ct%x00%P%x00%(trailers:only,unfold)", hash, "--")
	if err != nil {
		return errors.New("could not read product commit trailers")
	}
	stamp, rest, ok := strings.Cut(data, "\x00")
	parents, trailers, ok2 := strings.Cut(rest, "\x00")
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	if !ok || !ok2 || err != nil {
		return errors.New("Git did not return product commit time and trailers")
	}
	committed := time.Unix(seconds, 0).UTC()
	r.Counts["commits"]++
	parent, _, _ := strings.Cut(strings.TrimSpace(parents), " ")
	_, workCount := trailer(trailers, "Factory-Work-Id")
	if workCount != 0 {
		// Reflection records are loaded only for the previous and current months.
		if committed.Before(monthStart(now).AddDate(0, -1, 0)) {
			r.Counts["commits_outside_window"]++
			return nil
		}
		patch, patchCount := trailer(trailers, "Factory-Patch-Sha256")
		if patchCount != 1 || !patchHash.MatchString(patch) ||
			!commitHash.MatchString(parent) || !hasReflection(records, parent, patch) {
			r.commitDisagreement("commit-without-record", hash, committed, now)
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
