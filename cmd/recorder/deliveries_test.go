package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/receiver"
	"github.com/toshi0607/agent-factory/internal/recording"
)

const testReceiverBase = "https://receiver.example"

// fakeReceiver is the gateway's receiver path with an in-memory log per key.
type fakeReceiver struct {
	readErr, deleteErr error
	base               string // testReceiverBase by default.

	mu      sync.Mutex
	keys    []string // Distinct keys in order of first use.
	logs    map[string][]receiver.Record
	deleted []string // Hashes.
}

func (f *fakeReceiver) register(server *grpc.Server) {
	method := func(name string, handle func(key string) (proto.Message, error)) grpc.MethodDesc {
		return grpc.MethodDesc{MethodName: name, Handler: func(_ any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			key := new(wrapperspb.StringValue)
			if err := decode(key); err != nil {
				return nil, err
			}
			return interceptor(ctx, key, &grpc.UnaryServerInfo{FullMethod: "/" + harness.ReceiverLogService + "/" + name},
				func(context.Context, any) (any, error) {
					f.mu.Lock()
					defer f.mu.Unlock()
					return handle(key.Value)
				})
		}}
	}
	server.RegisterService(&grpc.ServiceDesc{ServiceName: harness.ReceiverLogService, HandlerType: (*any)(nil), Methods: []grpc.MethodDesc{
		method("Read", f.read), method("Delete", f.delete),
	}}, f)
}

func (f *fakeReceiver) read(key string) (proto.Message, error) {
	if !slices.Contains(f.keys, key) {
		f.keys = append(f.keys, key)
	} else if f.readErr != nil {
		return nil, f.readErr
	}
	base := f.base
	if base == "" {
		base = testReceiverBase
	}
	records := f.logs[harness.KeyHash(key)]
	if records == nil {
		records = []receiver.Record{}
	}
	log, err := json.Marshal(map[string]any{"records": records})
	if err != nil {
		return nil, err
	}
	response := harness.NewMessage("ReadLogResponse")
	harness.Set(response, "address", harness.ReceiverAddress(base, testRun, harness.KeyHash(key)))
	harness.Set(response, "log", log)
	return response, nil
}

func (f *fakeReceiver) delete(key string) (proto.Message, error) {
	f.deleted = append(f.deleted, harness.KeyHash(key))
	return harness.NewMessage("ReadLogResponse"), f.deleteErr
}

// deliver logs the arrivals of a task as the Worker would.
func (f *fakeReceiver) deliver(t *testing.T, url, task string, body []byte, eta string) {
	parts := strings.Split(strings.TrimPrefix(url, testReceiverBase+"/r/"), "/")
	if len(parts) != 4 || parts[0] != testRun {
		t.Errorf("task URL %q", url)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logs == nil {
		f.logs = make(map[string][]receiver.Record)
	}
	log := f.logs[parts[1]]
	for attempt := range strings.Split(parts[2], ".") {
		log = append(log, receiver.Record{
			Seq: len(log) + 1, Label: parts[3], Script: parts[2], Method: "POST", Attempt: attempt, Body: body,
			Headers: map[string]string{
				"user-agent": "Google-Cloud-Tasks", "x-cloudtasks-queuename": testRun + "-deliver-q", "x-cloudtasks-taskname": task,
				"x-cloudtasks-tasketa": eta, "x-cloudtasks-taskretrycount": fmt.Sprint(attempt), "x-cloudtasks-taskexecutioncount": fmt.Sprint(attempt),
			},
		})
	}
	f.logs[parts[1]] = log
}

const deliverScenario = `rpc_under_test: CreateTask
steps:
  - id: queue
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: projects/${PROJECT}/locations/example-region
      queue:
        name: projects/${PROJECT}/locations/example-region/queues/${RUN}-deliver-q
        retry_config: {max_attempts: 4, min_backoff: 1s, max_backoff: 1s}
  - id: task
    rpc: google.cloud.tasks.v2.CloudTasks/CreateTask
    request:
      parent: projects/${PROJECT}/locations/example-region/queues/${RUN}-deliver-q
      task:
        name: projects/${PROJECT}/locations/example-region/queues/${RUN}-deliver-q/tasks/${RUN}-deliver-t
        schedule_time: ${NOW+1s}
        http_request: {url: '${RECEIVER}/500.500.200/retried', body: aGVsbG8=}
  - id: pause
    rpc: harness/Sleep
    request: {duration: 0.01s}
  - id: deliveries
    rpc: harness/AwaitDeliveries
    request: {count: 3, max_wait: 0.2s}
cleanup:
  - id: delete
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-deliver-q'}
`

func deliveryGateway(t *testing.T, deliver bool) *fakeGateway {
	g := new(fakeGateway)
	g.queues = fakeQueueGateway{
		createQueue: func(req *cloudtaskspb.CreateQueueRequest) (*cloudtaskspb.Queue, error) { return req.Queue, nil },
		createTask: func(req *cloudtaskspb.CreateTaskRequest) (*cloudtaskspb.Task, error) {
			if ahead := time.Until(req.Task.ScheduleTime.AsTime()); ahead <= 0 || ahead > time.Second {
				t.Errorf("schedule_time is %s ahead", ahead)
			}
			if deliver {
				g.receiver.deliver(t, req.Task.GetHttpRequest().Url, req.Task.Name[strings.LastIndex(req.Task.Name, "/")+1:],
					req.Task.GetHttpRequest().Body, fmt.Sprint(time.Now().UnixNano()))
			}
			return req.Task, nil
		},
		listQueues: func(*cloudtaskspb.ListQueuesRequest) (*cloudtaskspb.ListQueuesResponse, error) {
			return new(cloudtaskspb.ListQueuesResponse), nil
		},
		deleteQueue: func(*cloudtaskspb.DeleteQueueRequest) (*emptypb.Empty, error) { return new(emptypb.Empty), nil },
	}
	return g
}

func fastReceiverPoll(t *testing.T) {
	t.Helper()
	old := receiverPoll
	receiverPoll = 10 * time.Millisecond
	t.Cleanup(func() { receiverPoll = old })
}

func TestRecorderDeliveries(t *testing.T) {
	fastReceiverPoll(t)
	var texts []string
	for range 2 {
		g := deliveryGateway(t, true)
		result, exit, out, calls := recorderTest(t, g, map[string]string{"cloudtasks/deliver": deliverScenario}, true)
		if exit != 0 || result.Recorded != 1 || result.Residual != 0 || result.ReceiverLogsLeft != 0 ||
			result.Calls["tasks-write"] != 3 || result.Calls["tasks-read"] != 1 || len(result.Calls) > 4 ||
			!slices.Equal(calls, []string{"Read", "CreateQueue", "CreateTask", "Read", "DeleteQueue", "ListQueues", "Delete"}) {
			t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
		}
		if len(g.receiver.keys) != 1 || !slices.Equal(g.receiver.deleted, []string{harness.KeyHash(g.receiver.keys[0])}) {
			t.Fatalf("keys %d, deleted %v", len(g.receiver.keys), g.receiver.deleted)
		}
		data, err := os.ReadFile(filepath.Join(out, "cloudtasks", "deliver.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{g.receiver.keys[0], harness.KeyHash(g.receiver.keys[0]), "receiver.example", testRun, testProject} {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("recording contains %q", secret)
			}
		}
		if n := bytes.Count(data, []byte(`"${RECEIVER}/500.500.200/retried"`)); n != 2 {
			t.Errorf("%d redacted URLs in %s", n, data)
		}
		reader, err := recording.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		for {
			step, err := reader.Next()
			if err != nil {
				break
			}
			if step.ID == "deliveries" {
				texts = append(texts, string(step.Response))
			}
		}
	}
	// Different keys and task ETAs leave no trace.
	if len(texts) != 2 || texts[0] != texts[1] || strings.Count(texts[0], `"label":"retried"`) != 3 ||
		!strings.Contains(texts[0], recording.ExampleRun+"-deliver-t") || !strings.Contains(texts[0], "x-cloudtasks-tasketa") {
		t.Fatalf("deliveries = %q", texts)
	}
}

func TestRecorderReceiverFailures(t *testing.T) {
	fastReceiverPoll(t)
	for _, tc := range []struct {
		name     string
		deliver  bool
		change   func(*fakeReceiver)
		wantExit int
		check    func(report) bool
		wantLast string
	}{
		{"no arrivals within the wait", false, func(*fakeReceiver) {}, 0, func(r report) bool { return r.Recorded == 1 }, "Delete"},
		{"log not deleted", true, func(f *fakeReceiver) { f.deleteErr = status.Error(codes.Unavailable, "down") }, 0,
			func(r report) bool { return r.Recorded == 1 && r.ReceiverLogsLeft == 1 && !r.Incomplete }, "Delete"},
		{"log unreadable after the task", true, func(f *fakeReceiver) { f.readErr = status.Error(codes.Unavailable, "down") }, 1,
			func(r report) bool {
				return r.Recorded == 0 && r.Incomplete && r.Abandoned == 1 && slices.Equal(r.Transient, []transient{{"cloudtasks/deliver", "deliveries", "UNAVAILABLE"}})
			}, "Delete"},
		{"unexpected address", true, func(f *fakeReceiver) { f.base = "https://receiver.example:8443" }, 1,
			func(r report) bool {
				return r.Recorded == 0 && slices.Equal(r.Invalid, []refusal{{"cloudtasks/deliver", "receiver", reasonAddress}})
			}, "Read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := deliveryGateway(t, tc.deliver)
			tc.change(&g.receiver)
			result, exit, _, calls := recorderTest(t, g, map[string]string{"cloudtasks/deliver": deliverScenario}, true)
			if exit != tc.wantExit || !tc.check(result) || len(calls) == 0 || calls[len(calls)-1] != tc.wantLast {
				t.Fatalf("exit %d, report %+v, calls %v", exit, result, calls)
			}
		})
	}
}

func TestRecorderReceiverNotConfigured(t *testing.T) {
	g := deliveryGateway(t, true)
	refused := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if method == harness.ReadLog {
			return status.Error(codes.PermissionDenied, "gateway refused: receiver")
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	result, _, _, calls := recorderRun(t, t.Context(), g, map[string]string{"cloudtasks/deliver": deliverScenario}, true,
		[]grpc.DialOption{grpc.WithChainUnaryInterceptor(refused)})
	if result.Recorded != 0 || len(calls) != 0 || !slices.Equal(result.Refused, []refusal{{"cloudtasks/deliver", "receiver", "receiver"}}) {
		t.Fatalf("report %+v, calls %v", result, calls)
	}
}
