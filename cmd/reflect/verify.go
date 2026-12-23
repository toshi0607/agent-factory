package main

import (
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/toshi0607/agent-factory/internal/patchcheck"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recordservice"
	"github.com/toshi0607/agent-factory/internal/work"
	"github.com/toshi0607/agent-factory/judge/google-cloud-emulator/p0"
	"github.com/toshi0607/agent-factory/poc/record"
)

type decision struct {
	Accepted               bool     `json:"accepted"`
	Reason                 string   `json:"reason"`
	WorkID                 string   `json:"work_id"`
	Role                   string   `json:"role"`
	Task                   string   `json:"task"`
	BaseCommit             string   `json:"base_commit"`
	PatchSHA256            string   `json:"patch_sha256"`
	GenPatchSHA256         *string  `json:"gen_patch_sha256"`
	GatePatchSHA256        string   `json:"gate_patch_sha256,omitempty"`
	TicketKey              string   `json:"ticket_key,omitempty"`
	Paths                  []string `json:"paths"`
	GenPaths               []string `json:"gen_paths"`
	PolicySHA256           string   `json:"policy_sha256"`
	TreeSHA                string   `json:"tree_sha"`
	JudgedTree             *string  `json:"judged_tree"`
	AllowDependencyChanges bool     `json:"allow_dependency_changes"`
}

func verify(opt options) *failure {
	d := decision{
		WorkID: opt.workID, Role: opt.role, Task: opt.task, BaseCommit: opt.base,
		Paths: []string{}, GenPaths: []string{},
		AllowDependencyChanges: opt.allowDependencies,
	}
	problem := verifyPatch(opt, &d)
	d.Accepted = problem == nil
	d.Reason = "verified"
	if problem != nil {
		d.Reason = problem.reason
	}
	if err := writeJSON(opt.out, d); err != nil {
		return failed("cannot write decision")
	}
	return problem
}

func verifyPatch(opt options, d *decision) *failure {
	if !objectID.MatchString(opt.base) {
		return reject("base commit must be 40 lowercase hex characters")
	}
	repo, problem := openRepository(opt.product)
	if problem != nil {
		return problem
	}
	defer repo.close()
	if problem := repo.checkBase(opt.base); problem != nil {
		return problem
	}
	if !workID.MatchString(opt.workID) {
		return reject("invalid work id")
	}
	patches, problem := readPatches(opt)
	d.PatchSHA256, d.GenPatchSHA256 = patches.roleHash, patches.generatedHash
	d.GatePatchSHA256 = patches.gateHash
	if problem != nil {
		return problem
	}
	p, hash, problem := readPolicy(opt.policy)
	d.PolicySHA256 = hash
	if problem != nil {
		return problem
	}
	if problem := checkRole(p, opt.role); problem != nil {
		return problem
	}
	task, ok := work.Parse(opt.task)
	if !ok {
		return failed("unknown task")
	}
	if problem := checkJudge(opt.judge, task, patches, d, p.Reflect.RequireRegression); problem != nil {
		return problem
	}
	if _, problem := repo.inspect(p, task, patches, d); problem != nil {
		return problem
	}
	if task.Ticket != "" {
		return nil
	}
	return d.checkJudgedTree()
}

func (d *decision) checkJudgedTree() *failure {
	if d.JudgedTree == nil {
		return reject("judge result has no judged tree")
	}
	if d.TreeSHA != *d.JudgedTree {
		return reject("judged tree mismatch")
	}
	return nil
}

func checkRole(p policy.Policy, role string) *failure {
	if len(p.Roles[role].Write) == 0 {
		return failed("role does not exist or has no write patterns")
	}
	if strings.ContainsFunc(role, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) {
		return failed("role must be a single line")
	}
	return nil
}

func checkJudge(name string, task work.Task, patches patchData, d *decision, requireRegression bool) *failure {
	data, problem := readLimited(name, "judge result", maxJudgeSize)
	if problem != nil {
		return problem
	}
	var judge struct {
		record.CheckResult
		GenPatchSHA256 json.RawMessage `json:"gen_patch_sha256"`
	}
	if err := decodeJSON(data, &judge); err != nil {
		return reject("invalid judge result JSON")
	}
	if judge.Runner != "docker" {
		return reject("judge result was not produced in containers")
	}
	if judge.Task != d.Task {
		return reject("judge task mismatch")
	}
	if judge.PatchSHA256 != patches.roleHash {
		return reject("judge patch hash mismatch")
	}
	switch judge.Regression.Status {
	case "failed":
		return reject("judge regression failed")
	case "", "skipped":
		if requireRegression {
			return reject("judge result requires passed regression")
		}
	case "passed":
	default:
		return reject("invalid judge regression status")
	}
	for _, check := range []struct {
		name string
		ok   bool
	}{
		{"paths_ok", judge.PathsOK}, {"apply_ok", judge.ApplyOK}, {"gen_ok", judge.GenOK},
		{"build_ok", judge.BuildOK}, {"check_passed", judge.CheckPassed},
	} {
		if !check.ok {
			return reject("judge failed check: " + check.name)
		}
	}
	if len(judge.Failures) != 0 || judge.Error != "" {
		return reject("judge result reports failures or an error")
	}
	if judge.JudgedTree == "" {
		return reject("judge result has no judged tree")
	}
	d.JudgedTree = new(judge.JudgedTree)
	if task.Ticket != "" {
		var verdict struct {
			Pass bool `json:"pass"`
		}
		if json.Unmarshal(judge.GateVerdict, &verdict) != nil || !verdict.Pass {
			return reject("ticket work requires a passing gate verdict")
		}
		if patches.gateHash == "" {
			return reject("ticket work requires a gate patch")
		}
		if judge.GatePatchSHA256 != patches.gateHash {
			return reject("judge gate patch hash mismatch")
		}
	} else if patches.gateHash != "" || judge.GatePatchSHA256 != "" || len(judge.GateVerdict) != 0 {
		return reject("P0 work must not include a gate patch or verdict")
	}
	if patches.generatedHash == nil {
		if judge.GenPatchSHA256 != nil || len(judge.GenChangedPaths) != 0 {
			return reject("judge result requires a generated patch")
		}
		return nil
	}
	if judge.GenPatchSHA256 == nil {
		return reject("judge result lacks a generated patch hash")
	}
	var hash string
	if err := json.Unmarshal(judge.GenPatchSHA256, &hash); err != nil || hash != *patches.generatedHash {
		return reject("judge generated patch hash mismatch")
	}
	return nil
}

func (r *repository) inspect(p policy.Policy, task work.Task, patches patchData, d *decision) (string, *failure) {
	if task.Ticket != "" && d.Role != work.TicketRole {
		return "", reject("ticket work requires the fixer role")
	}
	clone, problem := r.clone()
	if problem != nil {
		return "", problem
	}
	if problem := inspectCandidate(clone, p, task, patches, d); problem != nil {
		return "", problem
	}
	if task.Ticket != "" {
		if problem := d.checkJudgedTree(); problem != nil {
			return "", problem
		}
		if problem := inspectGate(clone, p, task.Ticket, patches.gate, d); problem != nil {
			return "", problem
		}
	}
	return clone, nil
}

func inspectCandidate(clone string, p policy.Policy, task work.Task, patches patchData, d *decision) *failure {
	roleAllowed := func(name string) string {
		switch {
		case p.Protected(name):
			return "protected path"
		case p.DependencyFile(name):
			return "dependency file in role patch"
		case p.Generated(name):
			return "generated path in role patch"
		case !p.RoleMayWrite(d.Role, name):
			return "path outside role's writable paths"
		case task.Ticket == "" && !p0.PathAllowed(task.P0, name):
			return "path outside task's writable paths"
		}
		return ""
	}

	rolePaths, problem := inspectPatch(clone, d.BaseCommit, patches.role, roleAllowed)
	if problem != nil {
		return problem
	}
	d.Paths = rolePaths
	if _, err := patchcheck.Git(clone, nil, "checkout", "--detach", d.BaseCommit); err != nil {
		return failed("cannot check out base in local clone")
	}
	roleTree, _, problem := applyPatch(clone, d.BaseCommit, "role", patches.role, rolePaths)
	if problem != nil {
		return problem
	}
	if code, err := patchcheck.CheckSources(clone, d.BaseCommit, roleTree, recordservice.DeliveryDirectories()); err != nil {
		if rejection, ok := errors.AsType[*patchcheck.Rejection](err); ok && code == 1 {
			return rejectPath(rejection.Category, rejection.Path)
		}
		return failed("cannot inspect role sources")
	}
	if patches.generatedHash == nil {
		d.TreeSHA = roleTree
		return nil
	}

	roleCommit, err := createCommit(clone, roleTree, d.BaseCommit, "Apply role patch for inspection\n")
	if err != nil {
		return failed("cannot record role tree in local clone")
	}
	generatedAllowed := func(name string) string {
		switch {
		case p.Protected(name):
			return "protected path"
		case slices.Contains(rolePaths, name):
			return "path appears in both patches"
		case p.DependencyFile(name):
			if !d.AllowDependencyChanges {
				return "dependency file requires -allow-dependency-changes"
			}
			if name != "go.mod" && name != "go.sum" {
				return "nested dependency file"
			}
		case !p.GeneratedOutput(name):
			return "path outside generated paths"
		}
		return ""
	}

	genPaths, problem := inspectPatch(clone, roleCommit, patches.generated, generatedAllowed)
	if problem != nil {
		return problem
	}
	d.GenPaths = genPaths
	tree, _, problem := applyPatch(clone, roleCommit, "generated", patches.generated, genPaths)
	if problem != nil {
		return problem
	}
	d.TreeSHA = tree
	return nil
}

func inspectPatch(dir, base string, patch []byte, category func(string) string) ([]string, *failure) {
	var denied *failure
	paths, code, err := patchcheck.Inspect(dir, base, patch, func(name string) bool {
		switch {
		case !canonicalPath(name) || !utf8.ValidString(name) || path.Base(name) == ".git":
			denied = rejectPath("unsafe patch path", name)
		default:
			if reason := category(name); reason != "" {
				denied = rejectPath(reason, name)
			}
		}
		return denied == nil
	})
	switch {
	case err == nil:
		return paths, nil
	case denied != nil:
		return nil, denied
	case code == 2:
		return nil, failed("cannot inspect patch")
	}
	if rejection, ok := errors.AsType[*patchcheck.Rejection](err); ok {
		if rejection.Path != "" {
			return nil, rejectPath(rejection.Category, rejection.Path)
		}
		return nil, reject(rejection.Category)
	}
	return nil, reject("invalid or empty patch")
}

func applyPatch(dir, base, label string, patch []byte, paths []string) (string, []treeChange, *failure) {
	if _, err := patchcheck.Git(dir, patch, "apply", "--index", "--"); err != nil {
		if patchcheck.GitRejectionCode(err) == 1 {
			return "", nil, reject(label + " patch does not apply cleanly")
		}
		return "", nil, failed("cannot apply " + label + " patch")
	}
	id, err := patchcheck.Git(dir, nil, "write-tree")
	tree := strings.TrimSpace(string(id))
	if err != nil || !objectID.MatchString(tree) {
		return "", nil, failed("cannot write " + label + " tree")
	}
	// Verify the actual tree delta as well as Git's interpretation of patch headers.
	delta, err := patchcheck.Git(dir, nil, "diff-tree", "-r", "--no-commit-id", "--raw",
		"--no-renames", "--no-ext-diff", "--no-textconv", "-z", base, tree, "--")
	if err != nil {
		return "", nil, failed("cannot inspect " + label + " tree delta")
	}
	changes, problem := checkDelta(string(delta), paths, label)
	return tree, changes, problem
}

type treeChange struct {
	path, oldMode, newMode, oldBlob, newBlob string
}

const absentMode = "000000"

func checkDelta(delta string, paths []string, label string) ([]treeChange, *failure) {
	var changes []treeChange
	for delta != "" {
		header, rest, _ := strings.Cut(delta, "\x00")
		name, next, ok := strings.Cut(rest, "\x00")
		fields := strings.Fields(strings.TrimPrefix(header, ":"))
		if !ok || name == "" || len(fields) != 5 {
			return nil, failed("invalid Git tree delta")
		}
		oldMode, newMode := fields[0], fields[1]
		if _, found := slices.BinarySearch(paths, name); !found {
			return nil, rejectPath("unexpected path in "+label+" tree", name)
		}
		if !regularOrAbsent(oldMode) || !regularOrAbsent(newMode) {
			return nil, rejectPath("special file mode in "+label+" tree", name)
		}
		if oldMode != absentMode && newMode != absentMode && oldMode != newMode {
			return nil, rejectPath("mode change in "+label+" tree", name)
		}
		changes = append(changes, treeChange{name, oldMode, newMode, fields[2], fields[3]})
		delta = next
	}
	return changes, nil
}

func regularOrAbsent(mode string) bool {
	return mode == absentMode || mode == "100644" || mode == "100755"
}
