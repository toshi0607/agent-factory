package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
)

type event struct {
	name string
	data map[string]any
}

type inputs struct {
	root              *os.Root
	err               error
	unavailableEvents []event
	externalRun       externalRun
}

type object map[string]json.RawMessage

func (f *inputs) open(path string) (*os.File, error) {
	info, err := f.root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected regular file")
	}
	return f.root.Open(path)
}

func (f *inputs) read(path string) (object, string, error) {
	file, err := f.open(path)
	if err != nil {
		return nil, "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	var fields object
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, "", errors.New("expected a JSON object of at most 1 MiB")
	}
	return fields, fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func (f *inputs) unavailable(logical string, err error) {
	data := map[string]any{"file": logical}
	if errors.Is(err, os.ErrNotExist) {
		f.unavailableEvents = append(f.unavailableEvents, event{"missing", data})
	} else {
		f.unavailableEvents = append(f.unavailableEvents, event{"invalid", data})
		f.err = errors.Join(f.err, fmt.Errorf("invalid %s artifact", logical))
	}
}

func (f *inputs) json(logical string, paths ...string) (object, string) {
	invalid := false
	for _, path := range paths {
		fields, hash, err := f.read(path)
		if err == nil {
			return fields, hash
		}
		if !errors.Is(err, os.ErrNotExist) {
			f.unavailable(logical, err)
			invalid = true
		}
	}
	if !invalid {
		f.unavailable(logical, os.ErrNotExist)
	}
	return nil, ""
}

func (f *inputs) hash(logical, path string) string {
	file, err := f.open(path)
	if err != nil {
		f.unavailable(logical, err)
		return ""
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		f.unavailable(logical, err)
		return ""
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func (o object) nested(key string) object {
	var fields object
	_ = json.Unmarshal(o[key], &fields)
	return fields
}

func (o object) string(key string) string {
	var value *string
	if json.Unmarshal(o[key], &value) == nil && value != nil {
		return safeString(*value)
	}
	return ""
}

func copyFields[T string | uint64 | bool](dst map[string]any, src object, keys ...string) {
	for _, key := range keys {
		var value *T
		if json.Unmarshal(src[key], &value) != nil || value == nil {
			continue
		}
		if text, ok := any(*value).(string); ok {
			dst[key] = safeString(text)
		} else {
			dst[key] = *value
		}
	}
}

func (f *inputs) stageEvents(stage string) (string, []event) {
	var workID string
	var events []event
	switch stage {
	case "work":
		state, _ := f.json("state", "p0-state/state.json")
		workID = state.string("work_id")
		if state != nil {
			fields := map[string]any{}
			copyFields[string](fields, state, "work_id", "candidate", "role", "task", "base_commit", "factory_commit",
				"model", "session_id", "environment_id", "agent_id", "environment_request_sha256", "agent_request_sha256", "started_at")
			copyFields[uint64](fields, state, "budget_cents", "minutes_limit")
			events = append(events, event{"session_started", fields})
		}
		collected, _ := f.json("collected", "p0-record/record.json", "p0-collected/record.partial.json")
		if collected != nil {
			events = append(events, event{"session_collected", collectFields(collected)})
		}
		events = f.judge(events, "p0-check/checkresult.json")
	case "check":
		events = f.judge(events, "p0-check-result/checkresult.json")
	case "reflect":
		workID, events = f.reflect()
	case "external":
		workID, events = f.external()
	}
	return workID, append(events, f.unavailableEvents...)
}

func collectFields(collected object) map[string]any {
	fields := map[string]any{}
	copyFields[string](fields, collected, "stop_reason")
	usage := collected.nested("usage")
	copyFields[uint64](fields, usage, "input_tokens", "output_tokens", "cache_read_input_tokens",
		"cache_creation_5m_input_tokens", "cache_creation_1h_input_tokens")
	if cost := usage.nested("reported_cost").string("amount"); cost != "" {
		if _, err := strconv.ParseUint(cost, 10, 64); err != nil {
			cost = "invalid"
		}
		fields["reported_cost_cents"] = cost
	}
	patch := collected.nested("patch")
	copyFields[string](fields, object{"patch_sha256": patch["sha256"]}, "patch_sha256")
	copyFields[uint64](fields, object{"patch_bytes": patch["bytes"]}, "patch_bytes")
	return fields
}

func (f *inputs) judge(events []event, path string) []event {
	result, hash := f.json("check_result", path)
	if result == nil {
		return events
	}
	fields := map[string]any{"result_sha256": hash}
	copyFields[bool](fields, result, "check_passed")
	copyFields[string](fields, result, "patch_sha256")
	if status := result.nested("regression").string("status"); status != "" {
		fields["regression_status"] = status
	}
	return append(events, event{"judged", fields})
}

func (f *inputs) reflect() (string, []event) {
	decision, hash := f.json("decision", "p0-reflect/decision.json")
	commit, _ := f.json("commit", "p0-reflect/commit.json")
	push, _ := f.json("push", "p0-reflect/push.json")
	if decision == nil && commit == nil && push == nil {
		return "", nil
	}
	fields := map[string]any{}
	if decision != nil {
		fields["decision_sha256"] = hash
		copyFields[string](fields, decision, "work_id", "role", "task", "base_commit", "patch_sha256", "gen_patch_sha256", "gate_patch_sha256", "policy_sha256")
		if raw, ok := decision["gen_patch_sha256"]; ok && string(raw) == "null" {
			fields["gen_patch_sha256"] = nil
		}
	}
	copyFields[string](fields, commit, "commit", "tree", "parent", "target_ref")
	copyFields[string](fields, push, "commit", "target_ref", "previous")
	copyFields[bool](fields, push, "pushed")
	return decision.string("work_id"), []event{{"reflected", fields}}
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

type externalRun struct {
	mode, scenarioSet, pass string
}

// addFields allowlists metadata even when workflow validation failed and the
// audit job still needs to check the stop flag and record the job result.
func (r externalRun) addFields(fields map[string]any) {
	switch r.mode {
	case "acceptance":
		fields["mode"] = r.mode
	case "record":
		fields["mode"] = r.mode
		if r.scenarioSet == "training" || r.scenarioSet == "holdout" {
			fields["scenario_set"] = r.scenarioSet
		}
		if r.pass == "1" || r.pass == "2" {
			fields["pass"] = r.pass
		}
	}
}

func (f *inputs) external() (string, []event) {
	summary, _ := f.json("summary", "p0-external/summary.json")
	reservation, _ := f.json("reservation", "p0-external/reservation.json")
	reconcile, _ := f.json("reconcile", "p0-external/reconcile.json")
	var hash string
	var digest object
	if f.externalRun.mode == "record" {
		// The record-mode artifact holds at most a stripped audit copy. The
		// digest file carries the hash of the original that reconcile read.
		digest, _ = f.json("gateway_audit", "p0-external/audit-digest.json")
		if sum := digest.string("sha256"); sha256Hex.MatchString(sum) {
			hash = sum
		} else if digest != nil {
			f.unavailable("gateway_audit", errors.New("invalid audit digest"))
		}
	} else {
		hash = f.hash("gateway_audit", "p0-external/audit.jsonl")
	}
	if summary == nil && reservation == nil && reconcile == nil && hash == "" {
		return "", nil
	}
	fields := map[string]any{}
	f.externalRun.addFields(fields)
	copyFields[string](fields, reservation, "work_id", "month")
	copyFields[string](fields, summary, "work_id", "month")
	copyFields[uint64](fields, summary, "first_seq", "last_seq", "denials")
	copyFields[bool](fields, summary, "clean_shutdown", "stop_set")
	if categories := summary.nested("categories"); categories != nil {
		counts := make(map[string]any, len(categories))
		for _, category := range slices.Sorted(maps.Keys(categories)) {
			count := map[string]any{}
			copyFields[uint64](count, categories.nested(category), "forwarded", "refused")
			counts[safeString(category)] = count
		}
		fields["categories"] = counts
	}
	if reserved := reservation.nested("reserved"); reserved != nil {
		counts := make(map[string]any, len(reserved))
		for _, category := range slices.Sorted(maps.Keys(reserved)) {
			var count *uint64
			if json.Unmarshal(reserved[category], &count) == nil && count != nil {
				counts[safeString(category)] = *count
			}
		}
		fields["reserved"] = counts
	}
	switch outcome := reconcile.string("outcome"); outcome {
	case "match", "mismatch", "incomplete":
		fields["outcome"] = outcome
	}
	// Holdout artifacts reduce the reconcile arrays to counts.
	var leftovers []json.RawMessage
	var leftoverCount *uint64
	if json.Unmarshal(reconcile["leftover_resources"], &leftovers) == nil {
		fields["leftover_resources"] = len(leftovers)
	} else if json.Unmarshal(reconcile["leftover_resources"], &leftoverCount) == nil && leftoverCount != nil {
		fields["leftover_resources"] = *leftoverCount
	}
	if hash != "" {
		fields["audit_sha256"] = hash
		copyFields[uint64](fields, object{"audit_lines": digest["lines"]}, "audit_lines")
	}
	return summary.string("work_id"), []event{{"external", fields}}
}
