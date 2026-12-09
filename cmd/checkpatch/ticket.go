package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/toshi0607/agent-factory/internal/delivery"
	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/internal/work"
	"github.com/toshi0607/agent-factory/poc/record"
)

type ticketOptions struct {
	manifest, replay, gate, policy, emubox, workID, now string
}

func (o ticketOptions) valid(runner string) bool {
	_, err := time.Parse(time.RFC3339, o.now)
	return err == nil && o.manifest != "" && o.replay != "" && o.gate != "" &&
		o.policy != "" && strings.TrimSpace(o.workID) != "" && (runner != "docker" || o.emubox != "")
}

type ticketInput struct {
	key, baseTree string
	manifest      delivery.Manifest
}

func loadTicketInput(opt options, repo, base, name string) (ticketInput, error) {
	var input ticketInput
	data, err := os.ReadFile(opt.manifest)
	if err != nil {
		return input, fmt.Errorf("read prepare manifest: %w", err)
	}
	if json.Unmarshal(data, &input.manifest) != nil || input.manifest.Task != opt.taskID ||
		!work.ValidCommit(input.manifest.BaseCommit) || !work.ValidCommit(input.manifest.CorpusCommit) {
		return input, errors.New("invalid ticket manifest task, base commit or corpus commit")
	}
	if opt.archive == "" {
		if input.manifest.BaseCommit != base {
			return input, errors.New("prepare manifest base commit differs from product base")
		}
	} else {
		actual, err := delivery.Inspect(opt.archive)
		if err != nil {
			return input, fmt.Errorf("inspect product archive: %w", err)
		}
		actual.Name = "product.tar.gz"
		matches := 0
		for _, file := range input.manifest.Files {
			if file == actual {
				matches++
			}
		}
		if matches != 1 {
			return input, errors.New("product archive differs from prepare manifest")
		}
	}
	_, input.key, err = work.ReadTicket(repo, base, name)
	if err != nil {
		return input, err
	}

	input.baseTree = filepath.Join(opt.work, "base-tree")
	if err := os.Mkdir(input.baseTree, 0o755); err != nil {
		return input, err
	}
	env := patchcheck.WorkTreeEnv(filepath.Join(repo, ".git"), input.baseTree)
	if _, err := patchcheck.GitWithEnv(input.baseTree, nil, env, "read-tree", base); err != nil {
		return input, err
	}
	_, err = patchcheck.GitWithEnv(input.baseTree, nil, env, "checkout-index", "--all", "--index")
	return input, err
}

func judgeTicket(ctx context.Context, opt options, tree string, env []string, input ticketInput, out *record.CheckResult) (int, error) {
	code, err := ticketRegression(ctx, opt, tree, out)
	if err := checkSnapshot(tree, env, out.JudgedTree); err != nil {
		return 2, err
	}
	if code != 0 || err != nil {
		return code, err
	}
	for _, build := range []struct {
		tree, name string
		failure    int
	}{
		{input.baseTree, "before", 2}, {tree, "after", 1},
	} {
		code, err := buildTicketEmulator(ctx, opt, build.tree, build.name)
		if err := checkSnapshot(tree, env, out.JudgedTree); err != nil {
			return 2, err
		}
		if err != nil {
			return 2, err
		}
		if code != 0 {
			return build.failure, fmt.Errorf("%s emulator build failed; see %s", build.name, filepath.Join(opt.work, build.name+"-build"))
		}
	}
	out.BuildOK = true
	return replayAndGate(ctx, opt, tree, env, input, out)
}

func replayAndGate(ctx context.Context, opt options, tree string, env []string, input ticketInput, out *record.CheckResult) (int, error) {
	before := filepath.Join(opt.work, "before")
	after := filepath.Join(opt.work, "after")
	for _, dir := range []string{before, after} {
		if err := os.CopyFS(filepath.Join(dir, "issues"), os.DirFS(filepath.Join(input.baseTree, "issues"))); err != nil {
			return 2, fmt.Errorf("copy base issues: %w", err)
		}
	}
	metricsPath := filepath.Join("metrics", "loop.jsonl")
	metrics := filepath.Join(after, metricsPath)
	if err := copyMetrics(tree, metricsPath, metrics); err != nil {
		return 2, err
	}

	// Stage only the inputs whose changes can become the gate patch.
	gateEnv := append(append([]string{}, env...), "GIT_WORK_TREE="+after, "GIT_INDEX_FILE="+filepath.Join(opt.work, "gate.index"))
	initial, err := stageTree(after, gateEnv)
	if err != nil {
		return 2, err
	}
	for _, dir := range []string{before, after} {
		if err := runTicketReplay(ctx, opt, input, dir); err != nil {
			return 2, err
		}
	}
	if err := checkSnapshot(tree, env, out.JudgedTree); err != nil {
		return 2, err
	}
	code, err := runTicketGate(ctx, opt, tree, input, before, after, metrics, out)
	if code != 0 || err != nil {
		return code, err
	}

	final, err := stageTree(after, gateEnv)
	if err != nil {
		return 2, err
	}
	patch, err := patchcheck.GitWithEnvLimit(after, gateEnv, maxGeneratedPatchSize,
		"diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary", initial, final, "--", "issues", metricsPath)
	if err != nil || len(patch) == 0 {
		return 2, errors.New("cannot produce gate patch")
	}
	if err := applyAndVerifyGatePatch(ctx, opt, tree, env, patch); err != nil {
		return 2, err
	}
	if err := delivery.WriteAtomic(filepath.Join(opt.work, "gate-patch.diff"), func(w io.Writer) error {
		_, err := w.Write(patch)
		return err
	}); err != nil {
		return 2, err
	}
	out.GatePatchSHA256 = fmt.Sprintf("%x", sha256.Sum256(patch))
	out.CheckPassed = true
	return 0, nil
}

func copyMetrics(tree, from, to string) error {
	data, err := os.ReadFile(filepath.Join(tree, from))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	info, err := os.Stat(filepath.Join(tree, from))
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, info.Mode().Perm())
}

func applyAndVerifyGatePatch(ctx context.Context, opt options, tree string, env []string, patch []byte) error {
	if _, err := patchcheck.GitWithEnv(tree, patch, env, "apply", "--index", "--binary", "--"); err != nil {
		return errors.New("cannot apply gate patch")
	}
	expected, err := stageTree(tree, env)
	if err != nil {
		return err
	}
	code, err := runGeneration(ctx, opt, tree, filepath.Join(opt.work, "gate-gen-out"), filepath.Join(opt.work, "gate-gen-script.log"))
	if err != nil || code != 0 {
		return errors.New("generation failed after applying the gate patch")
	}
	if err := checkSnapshot(tree, env, expected); err != nil {
		return errors.New("generation changed files after applying the gate patch")
	}
	return nil
}
