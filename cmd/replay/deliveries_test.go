package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const deliverySteps = `steps:
  - id: queue
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: projects/${PROJECT}/locations/example-region
      queue:
        name: projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q
        retry_config: {max_attempts: 4, min_backoff: 1s, max_backoff: 1s}
  - id: named
    rpc: google.cloud.tasks.v2.CloudTasks/CreateTask
    request:
      parent: projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q
      task:
        name: projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q/tasks/${RUN}-http-case-t
        schedule_time: ${NOW+2s}
        http_request: {url: '${RECEIVER}/500.500.200/retried', body: aGVsbG8=}
  - id: other
    rpc: google.cloud.tasks.v2.CloudTasks/CreateTask
    request:
      parent: projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q
      task: {http_request: {url: '${RECEIVER}/200/first'}}
  - id: pause
    rpc: harness/Sleep
    request: {duration: 1s}
  - id: deliveries
    rpc: harness/AwaitDeliveries
    request: {count: 4, max_wait: 20s}
cleanup:
  - id: delete
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q'}
`

const tasksPrefix = "google.cloud.tasks.v2.CloudTasks/"

// fakeTasks is a small emulator with the product's clock and dispatch contract.
type fakeTasks struct {
	cloudtaskspb.UnimplementedCloudTasksServer
	t   *testing.T
	via string

	mu       sync.Mutex
	now      time.Time
	timers   []fakeTimer
	advances []time.Duration
	tasks    int
	noRetry  bool
	delay    time.Duration // Real time of each advance that moves the clock.
}

type fakeTimer struct {
	due     time.Time
	url     string
	task    string
	body    []byte
	attempt int
}

func (f *fakeTasks) CreateQueue(_ context.Context, req *cloudtaskspb.CreateQueueRequest) (*cloudtaskspb.Queue, error) {
	return req.Queue, nil
}

func (f *fakeTasks) DeleteQueue(context.Context, *cloudtaskspb.DeleteQueueRequest) (*emptypb.Empty, error) {
	return new(emptypb.Empty), nil
}

func (f *fakeTasks) CreateTask(_ context.Context, req *cloudtaskspb.CreateTaskRequest) (*cloudtaskspb.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tasks++
	task := req.Task
	if task.Name == "" {
		task.Name = fmt.Sprintf("%s/tasks/%d", req.Parent, 1000+f.tasks)
	}
	if task.ScheduleTime == nil {
		task.ScheduleTime = timestamppb.New(f.now)
	}
	f.timers = append(f.timers, fakeTimer{due: task.ScheduleTime.AsTime(), url: task.GetHttpRequest().Url, task: task.Name[strings.LastIndex(task.Name, "/")+1:], body: task.GetHttpRequest().Body})
	return task, nil
}

// advance fires the due timers in order. The caller holds f.mu.
func (f *fakeTasks) advance(d time.Duration) (fired int) {
	f.advances = append(f.advances, d)
	target := f.now.Add(d)
	for {
		slices.SortStableFunc(f.timers, func(a, b fakeTimer) int { return a.due.Compare(b.due) })
		if len(f.timers) == 0 || f.timers[0].due.After(target) {
			f.now = target
			return fired
		}
		timer := f.timers[0]
		f.timers = f.timers[1:]
		if timer.due.After(f.now) {
			f.now = timer.due
		}
		fired++
		if status := f.deliver(timer); (status < 200 || status > 299) && !f.noRetry {
			timer.attempt++
			timer.due = f.now.Add(time.Second)
			f.timers = append(f.timers, timer)
		}
	}
}

func (f *fakeTasks) deliver(timer fakeTimer) int {
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", f.via)
	}}}
	req, err := http.NewRequest(http.MethodPost, strings.Replace(timer.url, "https://", "http://", 1), bytes.NewReader(timer.body))
	if err != nil {
		f.t.Error(err)
		return 0
	}
	for name, value := range map[string]string{
		"User-Agent": "Google-Cloud-Tasks", "X-Emulator-Original-Url": timer.url,
		"X-CloudTasks-QueueName": "r0-http-case-q", "X-CloudTasks-TaskName": timer.task, "X-CloudTasks-TaskEta": fmt.Sprint(f.now.UnixMicro()),
		"X-CloudTasks-TaskRetryCount": fmt.Sprint(timer.attempt), "X-CloudTasks-TaskExecutionCount": fmt.Sprint(timer.attempt),
	} {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		f.t.Error(err)
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (f *fakeTasks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fired := 0
	if r.Method+" "+r.URL.Path == "POST /clock/advance" {
		var body struct{ Duration string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.t.Error(err)
		}
		d, err := time.ParseDuration(body.Duration)
		if err != nil {
			f.t.Error(err)
		}
		if d > 0 {
			time.Sleep(f.delay)
		}
		fired = f.advance(d)
	}
	json.NewEncoder(w).Encode(map[string]any{"now": f.now.Format(time.RFC3339Nano), "mode": "virtual", "fired": fired})
}

// start follows the emulatorStarter contract.
func (f *fakeTasks) start(_ string, args ...string) (*grpc.ClientConn, func() error, error) {
	flags := make(map[string]string)
	for i := 0; i+1 < len(args); i += 2 {
		flags[args[i]] = args[i+1]
	}
	if flags["-clock"] != "virtual" || flags["-clock-start"] != "2026-01-01T00:00:00Z" {
		f.t.Errorf("emulator args = %q", args)
	}
	f.now, _ = time.Parse(time.RFC3339, flags["-clock-start"])
	f.via = strings.TrimPrefix(flags["-dispatch-via"], "unix:")
	if info, err := os.Stat(f.via); err != nil || info.Mode().Perm() != 0o666 {
		f.t.Errorf("receiver socket before the emulator start = %v, %v", info, err)
	}
	admin, err := net.Listen("unix", strings.TrimPrefix(flags["-admin"], "unix:"))
	if err != nil {
		return nil, nil, err
	}
	adminServer := &http.Server{Handler: f}
	go adminServer.Serve(admin)
	api, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	server := grpc.NewServer()
	cloudtaskspb.RegisterCloudTasksServer(server, f)
	go server.Serve(api)
	conn, err := newEmulatorClient(api.Addr().String())
	return conn, func() error {
		server.Stop()
		adminServer.Close()
		return conn.Close()
	}, err
}

func loadDeliveryScenario(t *testing.T) scenario.Scenario {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "cloudtasks/http-case.yaml"), "name: cloudtasks/http-case\nrpc_under_test: CreateTask\ncost: free\n"+deliverySteps)
	s, violations, err := scenario.LoadFile(root, "cloudtasks/http-case.yaml")
	if err != nil || len(violations) != 0 {
		t.Fatalf("scenario: %v, %+v", err, violations)
	}
	return s
}

// shortSocketDir avoids the length limit of Unix socket paths.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rp-")
	if err != nil {
		t.Skipf("short temporary directory unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestReplayDeliveries(t *testing.T) {
	s := loadDeliveryScenario(t)
	delivery := func(label string, attempt int, body, task string) string {
		return fmt.Sprintf(`{"label":%q,"attempt":%d,"method":"POST","body":%q,"headers":{"names":["user-agent","x-cloudtasks-queuename","x-cloudtasks-tasketa","x-cloudtasks-taskexecutioncount","x-cloudtasks-taskname","x-cloudtasks-taskretrycount"],"user_agent":"Google-Cloud-Tasks","queue_name":"r0-http-case-q",%s,"task_retry_count":"%[2]d","task_execution_count":"%[2]d"}}`, label, attempt, body, task)
	}
	const named = `"task_name":"r0-http-case-t"`
	const queue = "projects/example-project/locations/example-region/queues/r0-http-case-q"
	recorded := map[string]recording.Step{}
	for _, step := range []struct{ id, rpc, response string }{
		{"queue", tasksPrefix + "CreateQueue", `{"name":"` + queue + `","retry_config":{"max_attempts":4,"min_backoff":"1s","max_backoff":"1s"}}`},
		// Recorded times and the generated ID differ from replay; the compared fields do not.
		{"named", tasksPrefix + "CreateTask", `{"name":"` + queue + `/tasks/r0-http-case-t","schedule_time":"2026-12-24T01:00:02Z","http_request":{"url":"${RECEIVER}/500.500.200/retried","body":"aGVsbG8="}}`},
		{"other", tasksPrefix + "CreateTask", `{"name":"` + queue + `/tasks/1002","schedule_time":"2026-12-24T01:00:01Z","http_request":{"url":"${RECEIVER}/200/first"}}`},
		{"pause", harness.Sleep, `{}`},
		{"deliveries", harness.AwaitDeliveries, `{"deliveries":[` + strings.Join([]string{
			delivery("first", 0, "", `"generated_task_name":"98765"`),
			delivery("retried", 0, "aGVsbG8=", named), delivery("retried", 1, "aGVsbG8=", named), delivery("retried", 2, "aGVsbG8=", named),
		}, ",") + `]}`},
		{"delete", tasksPrefix + "DeleteQueue", `{}`},
	} {
		recorded[step.id] = recording.Step{ID: step.id, RPC: step.rpc, Request: json.RawMessage(`{}`), Response: json.RawMessage(step.response), Cleanup: step.id == "delete"}
	}
	rules, err := loadComparePolicy("../../policy/google-cloud-emulator.yaml", "training")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		noRetry  bool
		matching int
		pending  int
		failed   int // Steps with a transport failure, which skip the zero advance.
		advanced time.Duration
		delay    time.Duration
	}{
		// The last attempt is due 4 s after the start: 1 s of Sleep and twelve steps.
		{"match", false, 5, 0, 0, 4 * time.Second, 0},
		{"emulator without retries", true, 4, 0, 0, 21 * time.Second, 0},
		// Sleep fails as a mismatch, AwaitDeliveries is pending, and the cleanup
		// still runs. The interrupted advances finish later: 1 s and one step.
		{"harness steps over the time limit", false, 3, 1, 2, 1250 * time.Millisecond, 300 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sockets := shortSocketDir(t)
			if tc.delay != 0 {
				setHarnessLimit(t, tc.delay/3)
			}
			fake := &fakeTasks{t: t, noRetry: tc.noRetry, delay: tc.delay}
			opts := options{socketDir: sockets, stepsOut: "steps.json"}
			matching, pending, results, errs := replayScenario(t.Context(), opts, fake.start, s, recorded, rules, nil)
			if len(errs) != 0 || matching != tc.matching || pending != tc.pending {
				t.Fatalf("matching %d, pending %d, errors %v, results %+v", matching, pending, errs, results)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			var total time.Duration
			zero := 0
			for _, d := range fake.advances {
				total += d
				if d == 0 {
					zero++
				} else if d != awaitStep && d != time.Second {
					t.Errorf("advanced by %s", d)
				}
			}
			if total != tc.advanced || zero != len(recorded)-tc.failed {
				t.Errorf("advanced %s with %d zero advances", total, zero)
			}
			if entries, err := os.ReadDir(sockets); err != nil || len(entries) != 0 {
				t.Errorf("sockets left behind: %v, %v", entries, err)
			}
		})
	}
}

func TestReplayDeliveryRequestsAreRedacted(t *testing.T) {
	s := loadDeliveryScenario(t)
	env, err := newDeliveryEnv(shortSocketDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer env.close()
	fake := &fakeTasks{t: t}
	conn, stop, err := fake.start("", env.args()...)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	got, transportFailed, err := execute(t.Context(), conn, env, s.Steps[1], false, map[string]proto.Message{})
	if err != nil || transportFailed {
		t.Fatal(cmp.Or(err, fmt.Errorf("transport failed: %+v", got.Error)))
	}
	for name, data := range map[string]json.RawMessage{"request": got.Request, "response": got.Response} {
		if text := string(data); !strings.Contains(text, `"${RECEIVER}/500.500.200/retried"`) || strings.Contains(text, "receiver.invalid") ||
			!strings.Contains(text, "2026-01-01T00:00:02Z") {
			t.Errorf("%s = %s", name, text)
		}
	}
}

func TestReplayClockFailureIsTransportFailure(t *testing.T) {
	s := loadDeliveryScenario(t)
	env, err := newDeliveryEnv(shortSocketDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer env.close()
	fake := &fakeTasks{t: t}
	conn, stop, err := fake.start("", env.args()...)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// An emulator that replaces its admin socket cannot redirect the client.
	admin := filepath.Join(env.dir, adminSocket)
	if err := os.Remove(admin); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(env.dir, receiverSocket), admin); err != nil {
		t.Fatal(err)
	}
	for _, step := range []scenario.Step{s.Steps[0], s.Steps[1], s.Steps[3], s.Steps[4]} {
		got, transportFailed, err := execute(t.Context(), conn, env, step, false, map[string]proto.Message{})
		if err != nil || !transportFailed || got.Error == nil || got.Error.Code != "UNAVAILABLE" || got.Response != nil {
			t.Errorf("%s = %+v, %t, %v", step.ID, got, transportFailed, err)
		}
	}
}

func setHarnessLimit(t *testing.T, limit time.Duration) {
	t.Helper()
	original := harnessLimit
	t.Cleanup(func() { harnessLimit = original })
	harnessLimit = limit
}

func TestReplayHarnessStepTimeLimit(t *testing.T) {
	s := loadDeliveryScenario(t)
	env, err := newDeliveryEnv(shortSocketDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer env.close()
	// No task exists, so AwaitDeliveries needs 80 advances. Each one is far below
	// the limit, and together they take at least 1.6 s.
	fake := &fakeTasks{t: t, delay: 20 * time.Millisecond}
	conn, stop, err := fake.start("", env.args()...)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	setHarnessLimit(t, 300*time.Millisecond)
	run := func(ctx context.Context, step scenario.Step) (recording.Step, bool) {
		t.Helper()
		got, transportFailed, err := execute(ctx, conn, env, step, false, map[string]proto.Message{})
		if err != nil {
			t.Fatal(err)
		}
		return got, transportFailed
	}
	got, transportFailed := run(t.Context(), s.Steps[4])
	if !transportFailed || got.Response != nil || got.Error == nil || got.Error.Code != "UNAVAILABLE" || got.Error.Message != "emulator transport failed" {
		t.Fatalf("await = %+v, transport failed %t", got, transportFailed)
	}
	fake.mu.Lock()
	fake.delay = 0
	advances := len(fake.advances)
	fake.mu.Unlock()
	if advances < 2 || advances >= 80 {
		t.Errorf("%d advances before the limit", advances)
	}
	// Each step has its own limit, and a later step still runs.
	if got, transportFailed := run(t.Context(), s.Steps[0]); transportFailed || got.Response == nil {
		t.Errorf("next RPC = %+v", got)
	}
	if got, transportFailed := run(t.Context(), s.Steps[3]); transportFailed || got.Response == nil {
		t.Errorf("next harness step = %+v", got)
	}
}
