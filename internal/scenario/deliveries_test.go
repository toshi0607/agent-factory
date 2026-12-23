package scenario_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/receiver"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const deliveryScenario = `name: cloudtasks/http-case
rpc_under_test: CreateTask
cost: free
steps:
  - id: queue
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: projects/${PROJECT}/locations/example-region
      queue:
        name: projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q
        retry_config: {max_attempts: 4, min_backoff: 1s, max_backoff: 4s}
  - id: task
    rpc: google.cloud.tasks.v2.CloudTasks/CreateTask
    request:
      parent: projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q
      task:
        schedule_time: ${NOW+2s}
        http_request:
          url: ${RECEIVER}/500.500.200/first
          body: aGVsbG8=
  - id: pause
    rpc: harness/Sleep
    request: {duration: 0.5s}
  - id: deliveries
    rpc: harness/AwaitDeliveries
    request: {count: 3, max_wait: 30s}
cleanup:
  - id: delete
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q'}
`

func deliveryEngine(t *testing.T) *extpolicy.Engine {
	t.Helper()
	p, err := policy.Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestCheckDeliveries(t *testing.T) {
	engine := deliveryEngine(t)
	const (
		retry  = "        retry_config: {max_attempts: 4, min_backoff: 1s, max_backoff: 4s}\n"
		target = "url: ${RECEIVER}/500.500.200/first"
		update = `  - id: update
    rpc: google.cloud.tasks.v2.CloudTasks/UpdateQueue
    request:
      queue: {name: 'projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q'`
	)
	task := deliveryScenario[strings.Index(deliveryScenario, "  - id: task\n"):strings.Index(deliveryScenario, "  - id: pause\n")]
	var many strings.Builder
	for _, id := range []string{"b", "c", "d", "e", "f"} {
		many.WriteString(strings.NewReplacer("id: task", "id: task-"+id, "500.500.200/first", "503/"+id).Replace(task))
	}
	for _, tt := range []struct {
		name, old, replacement string
		want                   string // Rule, or empty for no violation.
	}{
		{"valid", "", "", ""},
		{"JSON names", "http_request", "httpRequest", ""},
		{"invalid status", "500.500.200", "500.301", "receiver"},
		{"empty status", "500.500.200", "500..200", "receiver"},
		{"uppercase label", "200/first", "200/First", "receiver"},
		{"text before the variable", target, "url: x${RECEIVER}/200/first", "receiver"},
		{"variable in label", target, "url: ${RECEIVER}/200/${RUN}", "receiver"},
		{"receiver in body", "body: aGVsbG8=", "body: '${RECEIVER}'", "receiver"},
		{"receiver in header", "body: aGVsbG8=", "headers: {x-test-a: '${RECEIVER}'}", "receiver"},
		{"other target", target, "url: https://receiver.example/200/first", "receiver"},
		{"clock beyond limit", "${NOW+2s}", "${NOW+11s}", "variable"},
		{"negative clock offset", "${NOW+2s}", "${NOW+-1s}", "variable"},
		{"clock outside schedule time", "body: aGVsbG8=", "headers: {x-test-a: '${NOW+1s}'}", "clock"},
		{"fixed future schedule time", "${NOW+2s}", "'9000-01-01T00:00:00Z'", "policy"},
		{"no retry config", retry, "", "delivery-queue"},
		{"too many attempts", "max_attempts: 4", "max_attempts: 5", "delivery-queue"},
		{"unlimited attempts", "max_attempts: 4", "max_attempts: -1", "delivery-queue"},
		{"short backoff", "min_backoff: 1s", "min_backoff: 0.9s", "delivery-queue"},
		{"long backoff", "max_backoff: 4s", "max_backoff: 5s", "delivery-queue"},
		{"missing backoff", ", max_backoff: 4s", "", "delivery-queue"},
		{"task in another queue", "queues/${RUN}-http-case-q\n      task:", "queues/${RUN}-http-case-other\n      task:", "delivery-queue"},
		{"update drops retry config", "  - id: pause\n", update + "}\n  - id: pause\n", "delivery-queue"},
		{"update masks retry config", "  - id: pause\n", update + "}\n      update_mask: retryConfig\n  - id: pause\n", "delivery-queue"},
		{"update keeps retry config", "  - id: pause\n", update + ", rate_limits: {max_dispatches_per_second: 1}}\n      update_mask: rateLimits\n  - id: pause\n", ""},
		{"update with bounded retry config", "  - id: pause\n", update + ", retry_config: {max_attempts: 1, min_backoff: 2s, max_backoff: 2s}}\n  - id: pause\n", ""},
		{"retry config from a response", "  - id: pause\n", update + ", retry_config: {max_attempts: '${steps.queue.response.retry_config.max_attempts}', min_backoff: 2s, max_backoff: 2s}}\n  - id: pause\n", "delivery-queue"},
		{"large body", "aGVsbG8=", base64.StdEncoding.EncodeToString(make([]byte, 8<<10+1)), "task-body"},
		{"body at limit", "aGVsbG8=", base64.StdEncoding.EncodeToString(make([]byte, 8<<10)), ""},
		{"many headers", "body: aGVsbG8=", "headers: {x-test-a: a, x-test-b: a, x-test-c: a, x-test-d: a, x-test-e: a, x-test-f: a, x-test-g: a, x-test-h: a, x-test-i: a}", "task-headers"},
		{"long header value", "body: aGVsbG8=", "headers: {x-test-a: " + strings.Repeat("a", 257) + "}", "task-headers"},
		{"header value at limit", "body: aGVsbG8=", "headers: {x-test-a: " + strings.Repeat("a", 256) + "}", ""},
		{"old schedule time", "${NOW+2s}", "'2001-01-01T00:00:00Z'", "policy"},
		{"zero dispatch deadline", "        http_request:", "        dispatch_deadline: 0s\n        http_request:", "policy"},
		{"too many deliveries", "  - id: pause\n", many.String() + "  - id: pause\n", "deliveries"},
		{"long sleep", "duration: 0.5s", "duration: 10.1s", "harness"},
		{"missing duration", "duration: 0.5s", "", "harness"},
		{"count beyond limit", "count: 3", "count: 21", "harness"},
		{"zero count", "count: 3", "count: 0", "harness"},
		{"long wait", "max_wait: 30s", "max_wait: 31s", "harness"},
		{"unknown harness RPC", "harness/Sleep", "harness/Other", "rpc"},
		{"long total wait", "cleanup:\n", `  - id: more
    rpc: harness/AwaitDeliveries
    request: {count: 1, max_wait: 30s}
cleanup:
`, "harness-wait"},
		{"harness step in cleanup", "cleanup:\n", "cleanup:\n  - {id: wait, rpc: harness/Sleep, request: {duration: 1s}}\n", "rpc"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := strings.Replace(deliveryScenario, tt.old, tt.replacement, 1)
			if tt.old != "" && body == deliveryScenario {
				t.Fatal("the change does not apply")
			}
			root := t.TempDir()
			put(t, root, "cloudtasks/http-case.yaml", body)
			report, err := scenario.Check(root, engine, runtime, 0)
			if err != nil {
				t.Fatal(err)
			}
			found := tt.want == ""
			for _, v := range report.Violations {
				found = found || v.Rule == tt.want
				if tt.want == "" {
					t.Errorf("unexpected violation %+v", v)
				}
			}
			if !found {
				t.Fatalf("violations %+v, want rule %q", report.Violations, tt.want)
			}
		})
	}
}

// TestScriptGrammar keeps the policy, corpus check, and replay receiver in step.
func TestScriptGrammar(t *testing.T) {
	engine := deliveryEngine(t)
	for script, valid := range map[string]bool{
		"200": true, "404.429.500.503.200": true, strings.TrimSuffix(strings.Repeat("500.", 10), "."): true,
		strings.TrimSuffix(strings.Repeat("500.", 11), "."): false,
		"500..200": false, "200.": false, ".200": false, "301": false, "500.301": false, "200200": false, "500x200": false, "...": false,
	} {
		rt := runtime
		rt.Receiver, rt.Now = harness.ExampleReceiverBase, time.Now()
		recv := receiver.New(rt.Receiver, rt.Run)
		url := recv.Address() + "/" + script + "/first"
		wire, err := proto.Marshal(&cloudtaskspb.CreateTaskRequest{
			Parent: "projects/" + rt.Project + "/locations/example-region/queues/" + rt.Run + "-q",
			Task:   &cloudtaskspb.Task{MessageType: &cloudtaskspb.Task_HttpRequest{HttpRequest: &cloudtaskspb.HttpRequest{Url: url}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if d := engine.Decide(rt, "/google.cloud.tasks.v2.CloudTasks/CreateTask", wire); d.Allowed != valid {
			t.Errorf("%s: policy = %+v", script, d)
		}
		arrival := httptest.NewRequest(http.MethodPost, strings.TrimPrefix(url, rt.Receiver), nil)
		arrival.Host = strings.TrimPrefix(rt.Receiver, "https://")
		recv.ServeHTTP(httptest.NewRecorder(), arrival)
		if got := len(recv.Records()) == 1; got != valid {
			t.Errorf("%s: replay receiver accepted = %t", script, got)
		}
		root := t.TempDir()
		put(t, root, "cloudtasks/http-case.yaml", strings.Replace(deliveryScenario, "500.500.200", script, 1))
		_, violations, err := scenario.LoadFile(root, "cloudtasks/http-case.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(violations) == 0; got != valid {
			t.Errorf("%s: corpus check violations = %+v", script, violations)
		}
	}
}

func TestDeliveryFeaturesNeedDeliveryService(t *testing.T) {
	root := t.TempDir()
	put(t, root, name+".yaml", strings.Replace(clean, "cleanup:\n", `  - {id: wait, rpc: harness/Sleep, request: {duration: 1s}}
  - id: receiver
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-example-case-a${RECEIVER}'}
cleanup:
`, 1))
	report, err := scenario.Check(root, fixtureEngine(t), runtime, 0)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]string{}
	for _, v := range report.Violations {
		rules[v.Step] += v.Rule + " "
	}
	if !strings.Contains(rules["wait"], "rpc") || !strings.Contains(rules["receiver"], "variable") {
		t.Fatalf("violations = %+v", report.Violations)
	}
}

func TestResolveDeliveryVariables(t *testing.T) {
	root := t.TempDir()
	put(t, root, "cloudtasks/http-case.yaml", deliveryScenario)
	s, violations, err := scenario.LoadFile(root, "cloudtasks/http-case.yaml")
	if err != nil || len(violations) != 0 {
		t.Fatalf("LoadFile = %+v, %v", violations, err)
	}
	if !s.UsesReceiver() || !s.Steps[1].UsesClock() || s.Steps[0].UsesClock() {
		t.Fatal("receiver or clock use was not detected")
	}
	request, err := s.Steps[1].Resolve(scenario.Variables{
		Project: "p", Run: "r", Receiver: "https://receiver.example/r/r/hash", Now: time.Date(2026, 1, 1, 0, 0, 0, 1999, time.UTC),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := protojson.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`https://receiver.example/r/r/hash/500.500.200/first`, `2026-01-01T00:00:02.000001Z`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("request %s does not contain %s", data, want)
		}
	}
	cost := s.CallCost(false)
	if len(cost) != 4 || cost["google.cloud.tasks.v2.CloudTasks/CreateTask"] != 1 {
		t.Fatalf("CallCost = %v, want no harness calls", cost)
	}
}
