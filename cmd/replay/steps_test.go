package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sm "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestStepsOut(t *testing.T) {
	const early = `{"scenario":"secretmanager/amber-comet","step":"fetch","rpc":"GetSecret","result":"match"}`
	const middle = `{"scenario":"secretmanager/copper-moon","step":"fetch","rpc":"GetSecret","result":"match"}`
	const match = `{"scenario":"secretmanager/violet-orbit","step":"z-fetch","rpc":"GetSecret","result":"match"},{"scenario":"secretmanager/violet-orbit","step":"a-update","rpc":"UpdateSecret","result":"match"}`
	const mismatch = `{"scenario":"secretmanager/violet-orbit","step":"z-fetch","rpc":"GetSecret","result":"mismatch"},{"scenario":"secretmanager/violet-orbit","step":"a-update","rpc":"UpdateSecret","result":"pending"}`
	for _, tc := range []struct {
		name, want string
		mismatch   bool
		stopError  bool
		empty      bool
	}{
		{name: "matching and cleanup omitted", want: early + "," + middle + "," + match},
		{name: "mismatch and pending", mismatch: true, want: early + "," + middle + "," + mismatch},
		{name: "tool error omits entire scenario", stopError: true, want: early + "," + match},
		{name: "empty array", empty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if !tc.empty {
				chain := strings.NewReplacer("id: fetch", "id: z-fetch", "steps.fetch", "steps.z-fetch", "id: update", "id: a-update")
				cleanup := result("delete", "DeleteSecret", "{}")
				cleanup.Cleanup = true
				tag := `{"etag":"fixture-tag"}`
				baselineTag := tag
				if tc.mismatch {
					baselineTag = "{}"
				}
				f.add(t, "violet-orbit", "UpdateSecret", strings.ReplaceAll(chain.Replace(chainScenario), "%[1]s", "violet-orbit"), false,
					result("z-fetch", "GetSecret", baselineTag), result("a-update", "UpdateSecret", "{}"), cleanup)
				for _, slug := range []string{"copper-moon", "amber-comet"} {
					f.add(t, slug, "GetSecret", strings.ReplaceAll(getScenario, "%[1]s", slug), false,
						result("fetch", "GetSecret", tag))
				}
			}
			out := filepath.Join(t.TempDir(), "steps.json")
			for range 2 {
				starts := 0
				start := func(_ string, args ...string) (*grpc.ClientConn, func() error, error) {
					starts++
					if !slices.Equal(args, []string{"-fixture", "one value"}) {
						t.Errorf("emulator args = %q", args)
					}
					conn, stop, err := serve(t, secretServer{
						get:    func(*sm.GetSecretRequest) (*sm.Secret, error) { return &sm.Secret{Etag: "fixture-tag"}, nil },
						update: func(*sm.UpdateSecretRequest) (*sm.Secret, error) { return &sm.Secret{}, nil },
						delete: func(*sm.DeleteSecretRequest) (*emptypb.Empty, error) { return &emptypb.Empty{}, nil },
					})
					if tc.stopError && starts == 2 && err == nil {
						return conn, func() error { return errors.Join(stop(), errors.New("stop failed")) }, nil
					}
					return conn, stop, err
				}
				var stdout, stderr bytes.Buffer
				wantCode := 0
				if tc.stopError {
					wantCode = 2
				}
				args := f.args("training", "-steps-out", out, "-emulator-arg", "-fixture", "-emulator-arg=one value")
				if code := runWithStarter(args, &stdout, &stderr, start); code != wantCode {
					t.Fatalf("exit %d, stdout %s, stderr %s", code, &stdout, &stderr)
				}
				if got, want := readFile(t, out), "["+tc.want+"]\n"; got != want {
					t.Fatalf("step results = %s, want %s", got, want)
				}
				var report trainingMetrics
				var results []stepResult
				if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal([]byte(readFile(t, out)), &results); err != nil {
					t.Fatal(err)
				}
				wantSteps := report.Steps
				if tc.stopError {
					wantSteps--
				}
				if len(results) != wantSteps {
					t.Errorf("steps in file = %d, want %d", len(results), wantSteps)
				}
			}
		})
	}
}

func TestStepsOutHoldoutUsage(t *testing.T) {
	f := newFixture(t)
	out := filepath.Join(t.TempDir(), "steps.json")
	for _, value := range []string{"", out} {
		if code := run(f.args("holdout", "-steps-out", value), io.Discard, io.Discard); code != 1 {
			t.Errorf("exit %d, want 1", code)
		}
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("step output exists: %v", err)
	}
}
