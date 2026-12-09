package main

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/factorystate"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/work"
)

const (
	mainTarget = "refs/heads/main"
	// settleTime lets a reflect run finish pushing and publishing its record.
	settleTime = 15 * time.Minute
	// reflectSettleTime applies while a run that owns the reflect stage is
	// still in progress.
	reflectSettleTime = 60 * time.Minute
	// maxExtraMonths limits the audit months loaded for commits outside the
	// previous and current months.
	maxExtraMonths = 12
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

// commitScan holds the state of one commit check.
type commitScan struct {
	now           time.Time
	reflectActive bool
	records       []reflection
	byCommit      map[string][]reflection
	src           auditSource
	// loaded holds the audit months already read; extra counts those read
	// for commits outside the previous and current months.
	loaded map[string]bool
	extra  int
}

// index adds records for the forward check under their lowercase commit ID.
func (scan *commitScan) index(records []reflection) {
	if scan.byCommit == nil {
		scan.byCommit = make(map[string][]reflection)
	}
	for _, record := range records {
		hash := strings.ToLower(record.Commit)
		scan.byCommit[hash] = append(scan.byCommit[hash], record)
	}
}

// settling reports whether t is within the last age, or at most ahead in
// the future.
func settling(t, now time.Time, age, ahead time.Duration) bool {
	return t.After(now.Add(-age)) && !t.After(now.Add(ahead))
}

func (r *report) commitDisagreement(kind, id string, at time.Time, scan *commitScan) {
	// A commit time is chosen by the committer, so a future one is never
	// settling. A record time comes from the audit line and may be slightly
	// ahead of this run's clock.
	var ahead time.Duration
	if kind == "record-without-commit" {
		ahead = settleTime
	}
	if settling(at, scan.now, settleTime, ahead) || scan.reflectActive && settling(at, scan.now, reflectSettleTime, ahead) {
		r.deferFinding(kind, id)
	} else {
		r.add(kind, id)
	}
}

// loadClaimedMonths loads the audit months a commit's committer time claims
// (that month and the next) when they are outside the loaded months. It
// returns false when the extra month limit would be exceeded or the time is
// not a valid audit month.
func (r *report) loadClaimedMonths(ctx context.Context, scan *commitScan, committed time.Time) (bool, error) {
	claimed, current := monthStart(committed), monthStart(scan.now)
	if !claimed.Before(current.AddDate(0, -1, 0)) && !claimed.After(current) {
		return true, nil
	}
	var months []string
	for _, offset := range []int{0, 1} {
		month := claimed.AddDate(0, offset, 0).Format(monthLayout)
		if !factorystate.ValidLedgerMonth(month) || len(month) != len(monthLayout) {
			return false, nil
		}
		if !scan.loaded[month] {
			months = append(months, month)
		}
	}
	if scan.extra+len(months) > maxExtraMonths {
		return false, nil
	}
	for _, month := range months {
		scan.loaded[month] = true
		scan.extra++
		objects, err := scan.src.store.ListAudits(ctx, month)
		if err != nil {
			return false, errors.New("could not list audit objects")
		}
		index := newAuditIndex()
		if err := index.add(ctx, scan.src, objects); err != nil {
			return false, err
		}
		r.Counts["audit_objects"] += len(objects)
		r.addAuditFindings(index)
		scan.index(index.reflected)
	}
	return true, nil
}

func (r *report) checkCommits(ctx context.Context, opt options, cfg policy.Reconcile, scan *commitScan) error {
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

	// The reverse check covers the records of the previous and current months.
	records := scan.records
	scan.index(records)
	if ancestor {
		commits, err := repo.git(ctx, "", "rev-list", "--first-parent", anchor+".."+ref)
		if err != nil {
			return errors.New("could not list first-parent product commits")
		}
		for hash := range strings.FieldsSeq(commits) {
			if err := r.checkCommit(ctx, repo, hash, cfg, scan); err != nil {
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
			r.commitDisagreement("record-without-commit", rec.object, rec.at, scan)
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
			r.commitDisagreement("record-without-commit", hash, oldest[hash], scan)
		}
	}
	if ancestor {
		r.Checks["commits"] = "checked"
	}
	return nil
}

func (r *report) checkCommit(ctx context.Context, repo repository, hash string, cfg policy.Reconcile, scan *commitScan) error {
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
		loaded, err := r.loadClaimedMonths(ctx, scan, committed)
		if err != nil {
			return err
		}
		patch, patchCount := trailer(trailers, "Factory-Patch-Sha256")
		gatePatch, validGate := gateTrailer(trailers)
		if !loaded || patchCount != 1 || !patchHash.MatchString(patch) || !validGate ||
			!commitHash.MatchString(parent) || !hasReflection(scan.byCommit[hash], parent, patch, gatePatch) {
			r.commitDisagreement("commit-without-record", hash, committed, scan)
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

func gateTrailer(trailers string) (string, bool) {
	taskID, tasks := trailer(trailers, "Factory-Task")
	key, keys := trailer(trailers, "Ticket-Key")
	gatePatch, gatePatches := trailer(trailers, "Gate-Patch-Sha256")
	if !strings.HasPrefix(taskID, "ticket:") && keys == 0 && gatePatches == 0 {
		return "", true
	}
	task, ok := work.Parse(taskID)
	return gatePatch, ok && task.Ticket != "" && tasks == 1 && keys == 1 && key != "" &&
		gatePatches == 1 && patchHash.MatchString(gatePatch)
}

func hasReflection(records []reflection, parent, patch, gatePatch string) bool {
	for _, rec := range records {
		if strings.EqualFold(rec.Parent, parent) && rec.PatchSHA256 == patch && rec.GatePatchSHA256 == gatePatch {
			return true
		}
	}
	return false
}
