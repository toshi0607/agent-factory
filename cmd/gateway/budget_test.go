package main

import (
	"context"
	"errors"
	"io"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/toshi0607/agent-factory/internal/factorystate"
)

type fakeBudgetState struct {
	stop                           *factorystate.StopFlag
	stopErr, reserveErr, settleErr error
	found                          bool
	calls                          []string
	month, workID                  string
	counts, monthly                map[string]int
	meta                           factorystate.ReservationMeta
}

func (f *fakeBudgetState) Stopped(context.Context) (*factorystate.StopFlag, error) {
	f.calls = append(f.calls, "stop")
	return f.stop, f.stopErr
}

func (f *fakeBudgetState) Stop(_ context.Context, reason, stage, workID string) (bool, error) {
	if f.stop != nil {
		return true, nil
	}
	f.stop = &factorystate.StopFlag{Reason: reason, SetBy: stage, WorkID: workID}
	return false, nil
}

func (f *fakeBudgetState) Reserve(_ context.Context, month, workID string, counts, monthly map[string]int, meta factorystate.ReservationMeta) error {
	f.calls = append(f.calls, "reserve")
	f.month, f.workID, f.counts, f.monthly, f.meta = month, workID, counts, monthly, meta
	return f.reserveErr
}

func (f *fakeBudgetState) Settle(_ context.Context, month, workID string, counts map[string]int) (bool, error) {
	f.calls = append(f.calls, "settle")
	f.month, f.workID, f.counts = month, workID, counts
	return f.found, f.settleErr
}

func testCommands(store budgetState, stderr io.Writer) commands {
	return commands{
		getenv: func(name string) string {
			switch name {
			case "GITHUB_RUN_ID":
				return "42"
			case "GITHUB_RUN_ATTEMPT":
				return "2"
			}
			return gatewayEnv[name]
		},
		stdout: io.Discard, stderr: stderr,
		now:       func() time.Time { return time.Date(2026, 12, 1, 1, 0, 0, 0, time.FixedZone("JST", 9*60*60)) },
		openState: func() (budgetState, error) { return store, nil },
	}
}

func TestReserveCommand(t *testing.T) {
	for _, tc := range []struct {
		name        string
		state       fakeBudgetState
		code        int
		note        string
		preexisting bool
		calls       []string
	}{
		{name: "reserved", calls: []string{"stop", "reserve"}},
		{name: "duplicate", state: fakeBudgetState{reserveErr: &factorystate.ErrAlreadyReserved{WorkID: "work-1"}}, code: 2, calls: []string{"stop", "reserve"}},
		{name: "existing output", code: 2, preexisting: true, calls: []string{"stop"}},
		{name: "stop flag error", state: fakeBudgetState{stopErr: errors.New("unreadable")}, code: 2, calls: []string{"stop"}},
		{name: "stopped", state: fakeBudgetState{stop: &factorystate.StopFlag{}}, code: 3, note: "Factory stop flag was set.\n", calls: []string{"stop"}},
		{name: "budget exhausted", state: fakeBudgetState{reserveErr: &factorystate.ErrOverBudget{Category: "sm-read", Committed: big.NewInt(3000), Limit: 3000}}, code: 5, note: "monthly budget exhausted for sm-read\n", calls: []string{"stop", "reserve"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "reservation.json")
			if tc.preexisting {
				writeBudgetFile(t, out, "keep me")
			}
			var stderr strings.Builder
			c := testCommands(&tc.state, &stderr)
			code, err := c.run(t.Context(), []string{"reserve", "-policy", "../../policy/google-cloud-emulator.yaml", "-work-id", "work-1", "-out", out})
			if code != tc.code || (err != nil) != (code == 2) || stderr.String() != tc.note || !slices.Equal(tc.state.calls, tc.calls) {
				t.Fatalf("reserve = %d, %v, stderr %q, state calls %v", code, err, stderr.String(), tc.state.calls)
			}
			data, err := os.ReadFile(out)
			if tc.preexisting {
				if err != nil || string(data) != "keep me" {
					t.Fatalf("existing output = %q, %v", data, err)
				}
				return
			}
			if code != 0 {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed reserve left an output file: %v", err)
				}
				return
			}
			if err != nil || string(data) != "{\"month\":\"2026-11\",\"work_id\":\"work-1\",\"reserved\":{\"sm-read\":60,\"sm-write\":20,\"tasks-read\":60,\"tasks-write\":20}}\n" {
				t.Fatalf("output = %q, %v", data, err)
			}
			info, err := os.Stat(out)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Errorf("reservation mode = %o, want 600", got)
			}
			if tc.state.month != "2026-11" || tc.state.workID != "work-1" ||
				!maps.Equal(tc.state.counts, map[string]int{"sm-read": 60, "sm-write": 20, "tasks-read": 60, "tasks-write": 20}) ||
				!maps.Equal(tc.state.monthly, map[string]int{"sm-read": 12000, "sm-write": 12000, "tasks-read": 6000, "tasks-write": 6000}) ||
				tc.state.meta != (factorystate.ReservationMeta{RunID: "42", RunAttempt: "2"}) {
				t.Fatalf("reservation passed to ledger = %+v", tc.state)
			}
		})
	}
}

func TestReserveRecordBudget(t *testing.T) {
	for _, tc := range []struct {
		selection string
		code      int
	}{
		{"record_job_calls", 0},
		{"monthly_calls", 2},
	} {
		t.Run(tc.selection, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "reservation.json")
			state := new(fakeBudgetState)
			c := testCommands(state, io.Discard)
			code, err := c.reserve(t.Context(), []string{"-policy", "../../policy/google-cloud-emulator.yaml", "-work-id", "work-1", "-out", out, "-job-budget", tc.selection})
			if code != tc.code || (err == nil) != (code == 0) {
				t.Fatalf("reserve = %d, %v", code, err)
			}
			if code != 0 {
				if len(state.calls) != 0 {
					t.Fatalf("invalid reservation reached state: %v", state.calls)
				}
				return
			}
			reservation, err := readReservation(out)
			want := map[string]int{"sm-read": 1200, "sm-write": 1200, "tasks-read": 1200, "tasks-write": 1200}
			if err != nil || !maps.Equal(reservation.Reserved, want) || !maps.Equal(state.counts, want) {
				t.Fatalf("reservation = %+v, state counts %v, err %v", reservation, state.counts, err)
			}
		})
	}
}

func TestSettleCommand(t *testing.T) {
	const identity = `"work_id":"work-1","month":"2026-10"`
	const clean = `{` + identity + `,"clean_shutdown":true,"categories":{"sm-read":{"forwarded":2,"refused":4},"":{"forwarded":0,"refused":3}}}`
	for _, tc := range []struct {
		name, summary, note string
		wantError           string
		used                map[string]int
		found               bool
		settleErr           error
		code                int
	}{
		{name: "clean summary", summary: clean, used: map[string]int{"sm-read": 2}, found: true},
		{name: "receiver calls spend no budget", summary: strings.Replace(clean, `"clean_shutdown"`, `"receiver_calls":31,"clean_shutdown"`, 1), used: map[string]int{"sm-read": 2}, found: true},
		{name: "no calls", summary: `{` + identity + `,"clean_shutdown":true,"categories":{}}`, used: map[string]int{}, found: true},
		{name: "missing summary", note: "Gateway summary is missing.", used: map[string]int{"sm-read": 3}, found: true},
		{name: "unclean summary", summary: `{` + identity + `,"clean_shutdown":false,"audit_error":true,"categories":{"sm-read":{"forwarded":2}}}`, note: "Gateway did not shut down cleanly.", used: map[string]int{"sm-read": 3}, found: true},
		{name: "malformed summary", summary: `{`, code: 2},
		{name: "missing categories", summary: `{` + identity + `,"clean_shutdown":true}`, code: 2, wantError: "missing categories"},
		{name: "overflowing usage", summary: `{` + identity + `,"clean_shutdown":true,"categories":{"sm-read":{"forwarded":18446744073709551615}}}`, code: 2, wantError: "invalid forwarded count"},
		{name: "mismatched work ID", summary: strings.Replace(clean, "work-1", "work-2", 1), code: 2, wantError: "must match -reservation"},
		{name: "mismatched month", summary: strings.Replace(clean, "2026-10", "2026-11", 1), code: 2, wantError: "must match -reservation"},
		{name: "missing identity", summary: `{"clean_shutdown":false}`, code: 2, wantError: "must match -reservation"},
		{name: "unknown work ID", summary: clean, used: map[string]int{"sm-read": 2}, code: 2},
		{name: "excess usage", summary: clean, used: map[string]int{"sm-read": 2}, found: true, settleErr: &factorystate.ErrOverUsed{Category: "sm-read", Used: 2, Reserved: 1}, code: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := writeReservation(t, "work-1")
			summary := filepath.Join(t.TempDir(), "summary.json")
			if tc.summary != "" {
				writeBudgetFile(t, summary, tc.summary)
			}
			var stderr strings.Builder
			store := &fakeBudgetState{found: tc.found, settleErr: tc.settleErr}
			c := testCommands(store, &stderr)
			code, err := c.run(t.Context(), []string{"settle", "-reservation", res, "-summary", summary})
			if code != tc.code || (err != nil) != (code == 2) || !strings.HasPrefix(stderr.String(), tc.note) || (tc.note == "" && stderr.Len() != 0) {
				t.Fatalf("settle = %d, %v, stderr %q", code, err, stderr.String())
			}
			if tc.wantError != "" && !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("settle = %v, want %q", err, tc.wantError)
			}
			if tc.used == nil {
				if len(store.calls) != 0 {
					t.Fatalf("invalid settlement called state: %v", store.calls)
				}
				return
			}
			if !slices.Equal(store.calls, []string{"settle"}) || store.month != "2026-10" || store.workID != "work-1" || !maps.Equal(store.counts, tc.used) {
				t.Fatalf("settlement passed to ledger = %+v, want %v used", store, tc.used)
			}
		})
	}
}

func TestServeRejectsInvalidReservationOrRuntime(t *testing.T) {
	for _, tc := range []struct{ name, file, flag, value, want string }{
		{name: "missing file", flag: "-reservation", value: "absent.json", want: "could not read -reservation"},
		{name: "mismatch", file: "other-work", want: "does not match -reservation"},
		{name: "old month", file: "work-1", want: "current UTC month"},
		{name: "invalid work ID", flag: "-work-id", value: "../work", want: "invalid -work-id"},
		{name: "project", flag: "-project", value: "sensitive/project", want: "invalid -project"},
		{name: "run", flag: "-run", value: "sensitive/run", want: "invalid -run"},
		{name: "member", flag: "-test-member", value: "sensitive <test@example.com>", want: "invalid -test-member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := slices.Clone(requiredFlags)
			if tc.file != "" {
				args[slices.Index(args, "-reservation")+1] = writeReservation(t, tc.file)
			}
			if tc.flag != "" {
				args[slices.Index(args, tc.flag)+1] = tc.value
			}
			var stdout strings.Builder
			c := testCommands(nil, io.Discard)
			c.stdout = &stdout
			code, err := c.run(t.Context(), append([]string{"serve"}, args...))
			if code != 2 || err == nil || !strings.Contains(err.Error(), tc.want) ||
				(tc.value != "" && strings.Contains(err.Error(), tc.value)) || stdout.Len() != 0 {
				t.Fatalf("serve = %d, %v, stdout %q", code, err, stdout.String())
			}
		})
	}
}

func writeReservation(t *testing.T, workID string) string {
	t.Helper()
	return writeReservationForMonth(t, workID, "2026-10")
}

func writeReservationForMonth(t *testing.T, workID, month string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "reservation.json")
	writeBudgetFile(t, path, `{"month":"`+month+`","work_id":"`+workID+`","reserved":{"sm-read":3}}`)
	return path
}

func writeBudgetFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReserveRecordScenarioServices(t *testing.T) {
	const tasksScenario = `name: cloudtasks/get-queue
rpc_under_test: GetQueue
cost: free
steps:
  - id: get
    rpc: google.cloud.tasks.v2.CloudTasks/GetQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-get-queue-a'}
cleanup: []
`
	const smScenario = `name: secretmanager/get-secret
rpc_under_test: GetSecret
cost: free
steps:
  - id: get
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-get-secret-a'}
cleanup: []
`
	for _, tc := range []struct {
		name      string
		tasks, sm bool
		want      map[string]int
	}{
		{"queues only", true, false, map[string]int{"tasks-read": 1200, "tasks-write": 1200}},
		{"secrets only", false, true, map[string]int{"sm-read": 1200, "sm-write": 1200}},
		{"mixed", true, true, map[string]int{"tasks-read": 1200, "tasks-write": 1200, "sm-read": 1200, "sm-write": 1200}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.tasks {
				if err := os.Mkdir(filepath.Join(dir, "cloudtasks"), 0o700); err != nil {
					t.Fatal(err)
				}
				writeBudgetFile(t, filepath.Join(dir, "cloudtasks/get-queue.yaml"), tasksScenario)
			}
			if tc.sm {
				if err := os.Mkdir(filepath.Join(dir, "secretmanager"), 0o700); err != nil {
					t.Fatal(err)
				}
				writeBudgetFile(t, filepath.Join(dir, "secretmanager/get-secret.yaml"), smScenario)
			}
			state := new(fakeBudgetState)
			out := filepath.Join(t.TempDir(), "reservation.json")
			code, err := testCommands(state, io.Discard).reserve(t.Context(), []string{
				"-policy", "../../policy/google-cloud-emulator.yaml", "-work-id", "work-1", "-out", out,
				"-job-budget", "record_job_calls", "-scenarios", dir,
			})
			res, readErr := readReservation(out)
			if code != 0 || err != nil || readErr != nil || !maps.Equal(state.counts, tc.want) || !maps.Equal(res.Reserved, tc.want) {
				t.Fatalf("reserve = %d, %v, %v, ledger = %v, file = %v", code, err, readErr, state.counts, res.Reserved)
			}
		})
	}
}
