package extpolicy_test

import (
	"bytes"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"cloud.google.com/go/iam/apiv1/iampb"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/genproto/googleapis/type/expr"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
)

const (
	sm         = "google.cloud.secretmanager.v1.SecretManagerService"
	tasks      = "google.cloud.tasks.v2.CloudTasks"
	project    = "projects/example-project"
	location   = project + "/locations/example-region"
	run        = "runabc"
	secret     = project + "/secrets/" + run + "-secret"
	queue      = location + "/queues/" + run + "-queue"
	task       = queue + "/tasks/" + run + "-task"
	member     = "tester@example-project.iam.gserviceaccount.com"
	receiver   = "https://receiver.example"
	iamRole    = "roles/secretmanager.secretAccessor"
	replicaKey = "secret.replication.user_managed.replicas.customer_managed_encryption.kms_key_name"
)

var runtime = extpolicy.Runtime{Project: "example-project", Run: run, TestMember: member}

func example(t *testing.T) policy.Policy {
	t.Helper()
	p, err := policy.Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, p policy.Policy) *extpolicy.Engine {
	t.Helper()
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func wire(t *testing.T, request proto.Message) []byte {
	t.Helper()
	payload, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func assertRule(t *testing.T, got extpolicy.Decision, rule string) {
	t.Helper()
	if got.RuleID != rule || got.Allowed != (rule == "") {
		t.Fatalf("Decide allowed = %t, rule = %q, reason = %q, want rule %q", got.Allowed, got.RuleID, got.Reason, rule)
	}
	if rule != "" && (got.Reason == "" || got.Forward != nil) {
		t.Fatalf("refusal must have a reason and no forward bytes: %+v", got)
	}
	if rule == "" && got.Reason != "" {
		t.Fatalf("allowed decision has refusal reason: %+v", got)
	}
}

func TestRequestSizeLimit(t *testing.T) {
	engine := load(t, example(t))
	const limit = 1 << 20
	req := &secretmanagerpb.AddSecretVersionRequest{Parent: secret, Payload: &secretmanagerpb.SecretPayload{Data: make([]byte, limit)}}
	overhead := proto.Size(req) - limit
	for _, tt := range []struct {
		name, rule string
		size       int
	}{
		{"at limit", "", limit},
		{"above limit", "decode", limit + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req.Payload.Data = req.Payload.Data[:tt.size-overhead]
			data := wire(t, req)
			if len(data) != tt.size {
				t.Fatalf("wire size = %d, want %d", len(data), tt.size)
			}
			assertRule(t, engine.Decide(runtime, "/"+sm+"/AddSecretVersion", data), tt.rule)
		})
	}
}

func TestResourceRefusalReason(t *testing.T) {
	engine := load(t, example(t))
	prefix := strings.Repeat("a", 200)
	const suffix = "beyond-reason-limit"
	data := wire(t, &secretmanagerpb.GetSecretRequest{Name: prefix + suffix})
	d := engine.Decide(runtime, "/"+sm+"/GetSecret", data)
	assertRule(t, d, "resource:name")
	if !strings.Contains(d.Reason, prefix) || strings.Contains(d.Reason, suffix) {
		t.Fatalf("Reason = %q, want only the first 200 bytes of the resource name", d.Reason)
	}
	if !slices.Equal(d.Resources, []string{prefix}) {
		t.Fatalf("Resources = %q, want only the first 200 bytes of the resource name", d.Resources)
	}
}

func TestResourceRefusalAuditPreservesUTF8(t *testing.T) {
	engine := load(t, example(t))
	prefix := strings.Repeat("a", 199)
	data := wire(t, &secretmanagerpb.GetSecretRequest{Name: prefix + "あ"})
	d := engine.Decide(runtime, "/"+sm+"/GetSecret", data)
	assertRule(t, d, "resource:name")
	if !slices.Equal(d.Resources, []string{prefix}) {
		t.Fatalf("Resources = %q, want a complete UTF-8 prefix within 200 bytes", d.Resources)
	}
}

func TestResourceWildcardAndAuditLimits(t *testing.T) {
	engine := load(t, example(t))
	prefix := project + "/secrets/" + run + "-"
	for _, tc := range []struct {
		name string
		size int
		rule string
	}{
		{"maximum", 255, ""},
		{"too long", 256, "resource:name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := prefix + strings.Repeat("a", tc.size-len(run)-1)
			d := engine.Decide(runtime, "/"+sm+"/GetSecret", wire(t, &secretmanagerpb.GetSecretRequest{Name: name}))
			assertRule(t, d, tc.rule)
			if !slices.Equal(d.Resources, []string{name[:200]}) {
				t.Fatalf("Resources = %q, want the first 200 bytes", d.Resources)
			}
			if !slices.Equal(d.ResourceSHA256, []string{extpolicy.ResourceDigest(name)}) || len(d.ResourceSHA256[0]) != 64 {
				t.Fatalf("ResourceSHA256 = %q, want the digest of the full name", d.ResourceSHA256)
			}
		})
	}

	p := example(t)
	spec := p.External.Services[sm].Methods["GetSecret"]
	id := strings.Repeat("x", 1024)
	spec.Conditions = []policy.ExternalCondition{{ID: id, Expr: "false"}}
	p.External.Services[sm].Methods["GetSecret"] = spec
	engine = load(t, p)
	name := prefix + strings.Repeat("a", 200)
	d := engine.Decide(runtime, "/"+sm+"/GetSecret", wire(t, &secretmanagerpb.GetSecretRequest{Name: name}))
	assertRule(t, d, ("condition:" + id)[:256])
	if !slices.Equal(d.Resources, []string{name[:200]}) {
		t.Fatalf("condition refusal Resources = %q, want the first 200 bytes", d.Resources)
	}
}

func TestSecretManagerResources(t *testing.T) {
	engine := load(t, example(t))
	for _, tt := range []struct {
		name, method, rule string
		req                proto.Message
	}{
		{"create", "CreateSecret", "", &secretmanagerpb.CreateSecretRequest{Parent: project, SecretId: run + "-secret"}},
		{"create prefix", "CreateSecret", "resource:name", &secretmanagerpb.CreateSecretRequest{Parent: project, SecretId: "secret"}},
		{"create project", "CreateSecret", "resource:parent", &secretmanagerpb.CreateSecretRequest{Parent: "projects/other-project", SecretId: run + "-secret"}},
		{"create traversal", "CreateSecret", "resource:name", &secretmanagerpb.CreateSecretRequest{Parent: project, SecretId: run + "-child/../secret"}},
		{"list", "ListSecrets", "", &secretmanagerpb.ListSecretsRequest{Parent: project, Filter: "name:" + run + "-", PageSize: 100, PageToken: "next"}},
		{"list wrong filter", "ListSecrets", "condition:list-filter", &secretmanagerpb.ListSecretsRequest{Parent: project, Filter: "name:other-"}},
		{"list no filter", "ListSecrets", "condition:list-filter", &secretmanagerpb.ListSecretsRequest{Parent: project}},
		{"list page size", "ListSecrets", "condition:list-page-size", &secretmanagerpb.ListSecretsRequest{Parent: project, Filter: "name:" + run + "-", PageSize: 101}},
		{"list project", "ListSecrets", "resource:parent", &secretmanagerpb.ListSecretsRequest{Parent: "projects/other-project"}},
		{"get", "GetSecret", "", &secretmanagerpb.GetSecretRequest{Name: secret}},
		{"get empty", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{}},
		{"get prefix", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{Name: project + "/secrets/not-" + run + "-secret"}},
		{"get project", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{Name: "projects/other-project/secrets/" + run + "-secret"}},
		{"get trailing segment", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{Name: secret + "/versions/latest"}},
		{"get empty wildcard", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{Name: project + "/secrets/" + run + "-"}},
		{"get empty segment", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{Name: project + "//secrets/" + run + "-secret"}},
		{"get percent", "GetSecret", "resource:name", &secretmanagerpb.GetSecretRequest{Name: secret + "%2F"}},
		{"delete", "DeleteSecret", "", &secretmanagerpb.DeleteSecretRequest{Name: secret}},
		{"delete prefix", "DeleteSecret", "resource:name", &secretmanagerpb.DeleteSecretRequest{Name: project + "/secrets/secret"}},
		{"delete project", "DeleteSecret", "resource:name", &secretmanagerpb.DeleteSecretRequest{Name: "projects/other-project/secrets/" + run + "-secret"}},
		{"add version", "AddSecretVersion", "", &secretmanagerpb.AddSecretVersionRequest{Parent: secret}},
		{"add version prefix", "AddSecretVersion", "resource:parent", &secretmanagerpb.AddSecretVersionRequest{Parent: project + "/secrets/secret"}},
		{"add version project", "AddSecretVersion", "resource:parent", &secretmanagerpb.AddSecretVersionRequest{Parent: "projects/other-project/secrets/" + run + "-secret"}},
		{"access version", "AccessSecretVersion", "", &secretmanagerpb.AccessSecretVersionRequest{Name: secret + "/versions/latest"}},
		{"access version prefix", "AccessSecretVersion", "resource:name", &secretmanagerpb.AccessSecretVersionRequest{Name: project + "/secrets/secret/versions/1"}},
		{"access version project", "AccessSecretVersion", "resource:name", &secretmanagerpb.AccessSecretVersionRequest{Name: "projects/other-project/secrets/" + run + "-secret/versions/1"}},
		{"access version traversal", "AccessSecretVersion", "resource:name", &secretmanagerpb.AccessSecretVersionRequest{Name: secret + "/versions/.."}},
		{"access version dot", "AccessSecretVersion", "resource:name", &secretmanagerpb.AccessSecretVersionRequest{Name: secret + "/versions/."}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := engine.Decide(runtime, "/"+sm+"/"+tt.method, wire(t, tt.req))
			assertRule(t, d, tt.rule)
			if d.Service != sm || d.Method != tt.method || d.Category == "" || d.Upstream != "secretmanager.googleapis.com:443" {
				t.Fatalf("unexpected routing metadata: %+v", d)
			}
			if tt.name == "create" && !slices.Equal(d.Resources, []string{project, secret}) {
				t.Fatalf("Resources = %q, want project and composed name", d.Resources)
			}
		})
	}
}

func TestAllowlistRejectsKnownFields(t *testing.T) {
	p := example(t)
	engine := load(t, p)
	for _, tc := range []struct {
		name, method, rule string
		req                proto.Message
	}{
		{"secret tags", "CreateSecret", "field:secret.tags", &secretmanagerpb.CreateSecretRequest{Secret: &secretmanagerpb.Secret{Tags: map[string]string{"example": "value"}}}},
		{"secret name", "CreateSecret", "field:secret.name", &secretmanagerpb.CreateSecretRequest{Secret: &secretmanagerpb.Secret{Name: secret}}},
		{"secret audit configs", "SetIamPolicy", "field:policy.audit_configs", &iampb.SetIamPolicyRequest{Policy: &iampb.Policy{AuditConfigs: []*iampb.AuditConfig{{}}}}},
		{"IAM update mask", "SetIamPolicy", "field:update_mask", &iampb.SetIamPolicyRequest{UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"bindings"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertRule(t, engine.Decide(runtime, "/"+sm+"/"+tc.method, wire(t, tc.req)), tc.rule)
		})
	}
}

func TestReducedAllowlistsRejectKnownFields(t *testing.T) {
	// The example lists every declared field of these input types. Narrow each
	// policy to exercise rejection of a known field by the allowlist.
	for _, tc := range []struct {
		service, method, path string
		fields                []string
		req                   proto.Message
	}{
		{sm, "GetSecret", "name", nil, &secretmanagerpb.GetSecretRequest{Name: secret}},
		{sm, "ListSecrets", "filter", []string{"parent"}, &secretmanagerpb.ListSecretsRequest{Parent: project, Filter: "name:" + run + "-"}},
		{sm, "DeleteSecret", "etag", []string{"name"}, &secretmanagerpb.DeleteSecretRequest{Name: secret, Etag: "tag"}},
		{sm, "AddSecretVersion", "payload.data", []string{"parent", "payload"}, &secretmanagerpb.AddSecretVersionRequest{Parent: secret, Payload: &secretmanagerpb.SecretPayload{Data: []byte("payload")}}},
		{sm, "AccessSecretVersion", "name", nil, &secretmanagerpb.AccessSecretVersionRequest{Name: secret + "/versions/1"}},
		{tasks, "DeleteQueue", "name", nil, &cloudtaskspb.DeleteQueueRequest{Name: queue}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			p := example(t)
			resources := p.External.Services[tc.service].Methods[tc.method].Resources
			if tc.fields == nil {
				resources = []policy.ExternalResource{{ID: "project", Expr: `"` + project + `"`, Pattern: "project"}}
			}
			setOnlyMethod(p, tc.service, tc.method, policy.ExternalMethod{Category: "test", Fields: tc.fields, Resources: resources})
			d := load(t, p).Decide(runtime, "/"+tc.service+"/"+tc.method, wire(t, tc.req))
			assertRule(t, d, "field:"+tc.path)
		})
	}
}

func TestIAMPolicy(t *testing.T) {
	engine := load(t, example(t))
	allowed := &iampb.Binding{Role: iamRole, Members: []string{"serviceAccount:" + member}}
	for _, tt := range []struct {
		name, resource, rule string
		bindings             []*iampb.Binding
	}{
		{"multiple bindings", secret, "", []*iampb.Binding{allowed, allowed}},
		{"public", secret, "condition:iam-members", []*iampb.Binding{allowed, {Role: iamRole, Members: []string{"serviceAccount:" + member, "allUsers"}}}},
		{"other member", secret, "condition:iam-members", []*iampb.Binding{allowed, {Role: iamRole, Members: []string{"serviceAccount:other@example-project.iam.gserviceaccount.com"}}}},
		{"other role", secret, "condition:iam-roles", []*iampb.Binding{allowed, {Role: "roles/owner", Members: allowed.Members}}},
		{"conditional", secret, "field:policy.bindings.condition", []*iampb.Binding{allowed, {Role: iamRole, Members: allowed.Members, Condition: &expr.Expr{}}}},
		{"other secret", project + "/secrets/secret", "resource:resource", []*iampb.Binding{allowed}},
		{"other project", "projects/other-project/secrets/" + run + "-secret", "resource:resource", []*iampb.Binding{allowed}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &iampb.SetIamPolicyRequest{Resource: tt.resource, Policy: &iampb.Policy{Bindings: tt.bindings}}
			assertRule(t, engine.Decide(runtime, "/"+sm+"/SetIamPolicy", wire(t, req)), tt.rule)
		})
	}
}

func TestCreateTask(t *testing.T) {
	engine := load(t, example(t))
	runtime := runtime
	runtime.Receiver, runtime.Now = receiver, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	hash := strings.Repeat("0a", 32)
	target := receiver + "/r/" + run + "/" + hash + "/500.500.200/first-1"
	type change func(*cloudtaskspb.CreateTaskRequest, *cloudtaskspb.HttpRequest)
	url := func(url string) change {
		return func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) { http.Url = url }
	}
	replaced := func(old, replacement string) change { return url(strings.Replace(target, old, replacement, 1)) }
	header := func(name string) change {
		return func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) {
			http.Headers = map[string]string{name: "value"}
		}
	}
	schedule := func(ahead time.Duration) change {
		return func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) {
			req.Task.ScheduleTime = timestamppb.New(runtime.Now.Add(ahead))
		}
	}
	deadline := func(d time.Duration) change {
		return func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) {
			req.Task.DispatchDeadline = durationpb.New(d)
		}
	}
	rawSchedule := func(seconds int64, nanos int32) change {
		return func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) {
			req.Task.ScheduleTime = &timestamppb.Timestamp{Seconds: seconds, Nanos: nanos}
		}
	}
	rawDeadline := func(seconds int64, nanos int32) change {
		return func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) {
			req.Task.DispatchDeadline = &durationpb.Duration{Seconds: seconds, Nanos: nanos}
		}
	}
	headers := func(count int, value string) change {
		return func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) {
			http.Headers = map[string]string{}
			for i := range count {
				http.Headers["x-test-"+strings.Repeat("a", 38)+strconv.Itoa(10+i)] = value
			}
		}
	}
	body := func(size int) change {
		return func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) {
			http.Body = make([]byte, size)
		}
	}
	names := func(parent, name string) change {
		return func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) {
			req.Parent, req.Task.Name = parent, name
		}
	}
	for _, tt := range []struct {
		name   string
		change change
		rule   string
	}{
		{"receiver and name", names(queue, task), ""},
		{"omitted name", names(queue, ""), ""},
		{"other host", replaced("receiver.example", "other.example"), "condition:task-receiver"},
		{"host suffix", replaced("receiver.example", "receiver.example.other"), "condition:task-receiver"},
		{"user information", replaced("receiver.example", "receiver.example@other.example"), "condition:task-receiver"},
		{"plain http", replaced("https:", "http:"), "condition:task-receiver"},
		{"base only", url(receiver + "/"), "condition:task-receiver"},
		{"other run", replaced("/"+run+"/", "/runxyz/"), "condition:task-receiver"},
		{"log path", replaced("/r/", "/log/"), "condition:task-receiver"},
		{"short hash", replaced(hash, hash[1:]), "condition:task-receiver"},
		{"uppercase hash", replaced(hash, strings.ToUpper(hash)), "condition:task-receiver"},
		{"script letters", replaced("500.500.200", "500.abc"), "condition:task-receiver"},
		{"long script", replaced("500.500.200", strings.Repeat("200.", 10)), "condition:task-receiver"},
		{"missing label", replaced("/first-1", ""), "condition:task-receiver"},
		{"long label", replaced("first-1", strings.Repeat("a", 41)), "condition:task-receiver"},
		{"extra segment", replaced("first-1", "first-1/more"), "condition:task-receiver"},
		{"query", replaced("first-1", "first-1?x=1"), "condition:task-receiver"},
		{"fragment", replaced("first-1", "first-1#x"), "condition:task-receiver"},
		{"trailing newline", replaced("first-1", "first-1\n"), "condition:task-receiver"},
		{"oversized URL", replaced("first-1", strings.Repeat("a", 500_000)), "condition:task-receiver"},
		{"missing target", func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) { req.Task.MessageType = nil }, "condition:task-receiver"},
		{"content type", header("Content-Type"), ""},
		{"test header", header("X-Test-Case"), ""},
		{"authorization header", header("Authorization"), "condition:task-headers"},
		{"host header", header("Host"), "condition:task-headers"},
		{"header prefix only", header("x-test-"), "condition:task-headers"},
		{"many headers", func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) {
			http.Headers = map[string]string{}
			for i := range 5000 {
				http.Headers["x-test-"+strconv.Itoa(i)] = ""
			}
		}, "condition:task-headers"},
		{"schedule at limit", schedule(10 * time.Second), ""},
		{"eight headers at the value limit", headers(8, strings.Repeat("v", 256)), ""},
		{"nine headers", headers(9, "v"), "condition:task-headers"},
		{"header value beyond limit", headers(1, strings.Repeat("v", 257)), "condition:task-headers"},
		{"multibyte header value beyond limit", headers(1, strings.Repeat("é", 129)), "condition:task-headers"},
		{"huge header value", headers(1, strings.Repeat("v", 500_000)), "condition:task-headers"},
		{"body at limit", body(8192), ""},
		{"body beyond limit", body(8193), "condition:task-body"},
		{"schedule one hour ago", schedule(-time.Hour), ""},
		{"schedule more than one hour ago", schedule(-time.Hour - 1), "condition:task-schedule"},
		{"schedule at the epoch", rawSchedule(0, 0), "condition:task-schedule"},
		{"overflowing schedule", rawSchedule(math.MaxInt64, 0), "field:task.schedule_time"},
		{"schedule with negative nanos", rawSchedule(runtime.Now.Unix()+11, -2e9), "field:task.schedule_time"},
		{"schedule before year 1", rawSchedule(math.MinInt64, 0), "field:task.schedule_time"},
		{"schedule beyond limit", schedule(10*time.Second + 1), "condition:task-schedule"},
		{"deadline at limit", deadline(30 * time.Second), ""},
		{"smallest deadline", deadline(1), ""},
		{"zero deadline", deadline(0), "condition:task-dispatch-deadline"},
		{"negative deadline", deadline(-time.Hour), "condition:task-dispatch-deadline"},
		{"deadline with mixed signs", rawDeadline(31, -2e9), "field:task.dispatch_deadline"},
		{"overflowing deadline", rawDeadline(math.MaxInt64, 0), "field:task.dispatch_deadline"},
		{"deadline beyond limit", deadline(30*time.Second + 1), "condition:task-dispatch-deadline"},
		{"wrong queue prefix", names(location+"/queues/queue", ""), "resource:parent"},
		{"other project", names("projects/other-project/locations/example-region/queues/"+run+"-queue", ""), "resource:parent"},
		{"wrong task prefix", names(queue, queue+"/tasks/task"), "resource:name"},
		{"task in other queue", names(queue, location+"/queues/"+run+"-other/tasks/"+run+"-task"), "condition:task-parent"},
		{"OIDC", func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) {
			http.AuthorizationHeader = &cloudtaskspb.HttpRequest_OidcToken{OidcToken: &cloudtaskspb.OidcToken{}}
		}, "field:task.http_request.oidc_token"},
		{"OAuth", func(_ *cloudtaskspb.CreateTaskRequest, http *cloudtaskspb.HttpRequest) {
			http.AuthorizationHeader = &cloudtaskspb.HttpRequest_OauthToken{OauthToken: &cloudtaskspb.OAuthToken{}}
		}, "field:task.http_request.oauth_token"},
		{"App Engine", func(req *cloudtaskspb.CreateTaskRequest, _ *cloudtaskspb.HttpRequest) {
			req.Task.MessageType = &cloudtaskspb.Task_AppEngineHttpRequest{AppEngineHttpRequest: &cloudtaskspb.AppEngineHttpRequest{}}
		}, "field:task.app_engine_http_request"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			http := &cloudtaskspb.HttpRequest{Url: target}
			req := &cloudtaskspb.CreateTaskRequest{Parent: queue, Task: &cloudtaskspb.Task{
				MessageType: &cloudtaskspb.Task_HttpRequest{HttpRequest: http},
			}}
			tt.change(req, http)
			d := engine.Decide(runtime, "/"+tasks+"/CreateTask", wire(t, req))
			assertRule(t, d, tt.rule)
			if d.Allowed {
				want := []string{req.Parent}
				if req.Task.Name != "" {
					want = append(want, req.Task.Name)
				}
				if !slices.Equal(d.Resources, want) {
					t.Fatalf("Resources = %q, want %q", d.Resources, want)
				}
			}
		})
	}
	t.Run("no receiver configured", func(t *testing.T) {
		runtime := runtime
		runtime.Receiver = ""
		for _, target := range []string{target, strings.TrimPrefix(target, receiver)} {
			req := &cloudtaskspb.CreateTaskRequest{Parent: queue, Task: &cloudtaskspb.Task{
				MessageType: &cloudtaskspb.Task_HttpRequest{HttpRequest: &cloudtaskspb.HttpRequest{Url: target}},
			}}
			assertRule(t, engine.Decide(runtime, "/"+tasks+"/CreateTask", wire(t, req)), "condition:task-receiver")
		}
	})
}

func TestQueueResources(t *testing.T) {
	engine := load(t, example(t))
	for _, tt := range []struct {
		name, method, rule string
		req                proto.Message
	}{
		{"create", "CreateQueue", "", &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: &cloudtaskspb.Queue{Name: queue}}},
		{"create wrong prefix", "CreateQueue", "resource:name", &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: &cloudtaskspb.Queue{Name: location + "/queues/queue"}}},
		{"create other location", "CreateQueue", "condition:queue-parent", &cloudtaskspb.CreateQueueRequest{Parent: project + "/locations/other-region", Queue: &cloudtaskspb.Queue{Name: queue}}},
		{"create target override", "CreateQueue", "field:queue.http_target", &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: &cloudtaskspb.Queue{Name: queue, HttpTarget: &cloudtaskspb.HttpTarget{}}}},
		{"create App Engine override", "CreateQueue", "field:queue.app_engine_routing_override", &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: &cloudtaskspb.Queue{Name: queue, AppEngineRoutingOverride: &cloudtaskspb.AppEngineRouting{}}}},
		{"create logging config", "CreateQueue", "field:queue.stackdriver_logging_config", &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: &cloudtaskspb.Queue{Name: queue, StackdriverLoggingConfig: &cloudtaskspb.StackdriverLoggingConfig{SamplingRatio: 1}}}},
		{"update App Engine override", "UpdateQueue", "field:queue.app_engine_routing_override", &cloudtaskspb.UpdateQueueRequest{Queue: &cloudtaskspb.Queue{Name: queue, AppEngineRoutingOverride: &cloudtaskspb.AppEngineRouting{}}}},
		{"update wrong prefix", "UpdateQueue", "resource:name", &cloudtaskspb.UpdateQueueRequest{Queue: &cloudtaskspb.Queue{Name: location + "/queues/queue"}}},
		{"get", "GetQueue", "", &cloudtaskspb.GetQueueRequest{Name: queue}},
		{"purge", "PurgeQueue", "", &cloudtaskspb.PurgeQueueRequest{Name: queue}},
		{"pause", "PauseQueue", "", &cloudtaskspb.PauseQueueRequest{Name: queue}},
		{"resume", "ResumeQueue", "", &cloudtaskspb.ResumeQueueRequest{Name: queue}},
		{"purge wrong prefix", "PurgeQueue", "resource:name", &cloudtaskspb.PurgeQueueRequest{Name: location + "/queues/queue"}},
		{"get task", "GetTask", "", &cloudtaskspb.GetTaskRequest{Name: task, ResponseView: cloudtaskspb.Task_FULL}},
		{"list tasks", "ListTasks", "", &cloudtaskspb.ListTasksRequest{Parent: queue, PageSize: 1, ResponseView: cloudtaskspb.Task_FULL}},
		{"delete task", "DeleteTask", "", &cloudtaskspb.DeleteTaskRequest{Name: queue + "/tasks/" + run + "-task"}},
		{"delete task without prefix", "DeleteTask", "resource:name", &cloudtaskspb.DeleteTaskRequest{Name: queue + "/tasks/task"}},
		{"run task", "RunTask", "", &cloudtaskspb.RunTaskRequest{Name: task, ResponseView: cloudtaskspb.Task_FULL}},
		{"run task without prefix", "RunTask", "resource:name", &cloudtaskspb.RunTaskRequest{Name: queue + "/tasks/task"}},
		{"delete", "DeleteQueue", "", &cloudtaskspb.DeleteQueueRequest{Name: queue}},
		{"delete wrong prefix", "DeleteQueue", "resource:name", &cloudtaskspb.DeleteQueueRequest{Name: location + "/queues/queue"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertRule(t, engine.Decide(runtime, "/"+tasks+"/"+tt.method, wire(t, tt.req)), tt.rule)
		})
	}
}

func TestCMEKAndTopics(t *testing.T) {
	const key = project + "/locations/example-region/keyRings/example-ring/cryptoKeys/example-key"
	cmek := &secretmanagerpb.CustomerManagedEncryption{KmsKeyName: key}
	userManaged := &secretmanagerpb.Replication{Replication: &secretmanagerpb.Replication_UserManaged_{
		UserManaged: &secretmanagerpb.Replication_UserManaged{Replicas: []*secretmanagerpb.Replication_UserManaged_Replica{
			{Location: "example-region"}, {Location: "other-region", CustomerManagedEncryption: cmek},
		}},
	}}
	p := example(t)
	engine := load(t, p)
	for _, tt := range []struct {
		name, rule string
		config     *secretmanagerpb.Secret
	}{
		{"user managed", "field:secret.replication.user_managed", &secretmanagerpb.Secret{Replication: userManaged}},
		{"automatic", "field:secret.replication.automatic.customer_managed_encryption", &secretmanagerpb.Secret{Replication: &secretmanagerpb.Replication{Replication: &secretmanagerpb.Replication_Automatic_{Automatic: &secretmanagerpb.Replication_Automatic{CustomerManagedEncryption: cmek}}}}},
		{"regional", "field:secret.customer_managed_encryption", &secretmanagerpb.Secret{CustomerManagedEncryption: cmek}},
		{"topics", "field:secret.topics", &secretmanagerpb.Secret{Topics: []*secretmanagerpb.Topic{{Name: project + "/topics/example-topic"}}}},
		{"ordinary secret", "", &secretmanagerpb.Secret{}},
		{"secret with TTL", "", &secretmanagerpb.Secret{Expiration: &secretmanagerpb.Secret_Ttl{Ttl: &durationpb.Duration{Seconds: 60, Nanos: 1}}}},
		{"secret with expiration time", "", &secretmanagerpb.Secret{Expiration: &secretmanagerpb.Secret_ExpireTime{ExpireTime: &timestamppb.Timestamp{Seconds: 1, Nanos: 1}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &secretmanagerpb.CreateSecretRequest{Parent: project, SecretId: run + "-secret", Secret: tt.config}
			assertRule(t, engine.Decide(runtime, "/"+sm+"/CreateSecret", wire(t, req)), tt.rule)
		})
	}

	methods := p.External.Services[sm].Methods
	spec := methods["CreateSecret"]
	spec.Fields = append(spec.Fields, "secret.replication.user_managed", "secret.replication.user_managed.replicas",
		"secret.replication.user_managed.replicas.location", "secret.replication.user_managed.replicas.customer_managed_encryption", replicaKey)
	methods["CreateSecret"] = spec
	if _, err := extpolicy.Load(p, protoregistry.GlobalFiles); err == nil || !strings.Contains(err.Error(), replicaKey) {
		t.Fatalf("Load with unchecked replica key = %v", err)
	}

	p.External.ResourcePatterns["key"] = "projects/{project}/locations/*/keyRings/*/cryptoKeys/*"
	spec.Resources = append(spec.Resources, policy.ExternalResource{
		ID: "key", Pattern: "key",
		Expr: "request.secret.replication.user_managed.replicas.filter(r, has(r.customer_managed_encryption)).map(r, r.customer_managed_encryption.kms_key_name)",
	})
	methods["CreateSecret"] = spec
	engine = load(t, p)
	req := &secretmanagerpb.CreateSecretRequest{Parent: project, SecretId: run + "-secret", Secret: &secretmanagerpb.Secret{Replication: userManaged}}
	d := engine.Decide(runtime, "/"+sm+"/CreateSecret", wire(t, req))
	assertRule(t, d, "")
	if !slices.Equal(d.Resources, []string{project, secret, key}) {
		t.Fatalf("Resources = %q, want project, composed name and KMS key", d.Resources)
	}
	cmek.KmsKeyName = "projects/other-project/locations/example-region/keyRings/example-ring/cryptoKeys/example-key"
	assertRule(t, engine.Decide(runtime, "/"+sm+"/CreateSecret", wire(t, req)), "resource:key")

	spec.Fields = slices.DeleteFunc(spec.Fields, func(path string) bool { return path == replicaKey })
	methods["CreateSecret"] = spec
	if _, err := extpolicy.Load(p, protoregistry.GlobalFiles); err == nil || !strings.Contains(err.Error(), "references field \""+replicaKey+"\" outside fields") {
		t.Fatalf("Load with replica key outside fields = %v", err)
	}
}

func TestMethodDecodeAndDecisionOrder(t *testing.T) {
	engine := load(t, example(t))
	bad := []byte{0xff}
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 999, protowire.VarintType), 1)
	nested := &secretmanagerpb.Secret{Topics: []*secretmanagerpb.Topic{{Name: project + "/topics/example-topic"}}}
	nested.ProtoReflect().SetUnknown(unknown)
	binding := &iampb.Binding{}
	binding.ProtoReflect().SetUnknown(unknown)
	for _, tt := range []struct {
		name, method, rule string
		data               []byte
	}{
		{"unlisted method first", "/" + sm + "/RotateSecret", "method", bad},
		{"unlisted service", "/google.pubsub.v1.Publisher/Publish", "method", nil},
		{"no leading slash", sm + "/GetSecret", "method", nil},
		{"case sensitive", "/" + sm + "/getSecret", "method", nil},
		{"extra path", "/" + sm + "/GetSecret/", "method", nil},
		{"malformed", "/" + sm + "/GetSecret", "decode", bad},
		{"oversize", "/" + sm + "/GetSecret", "decode", make([]byte, (1<<20)+1)},
		{"top level unknown", "/" + sm + "/GetSecret", "unknown-field", unknown},
		{"nested unknown before allowlist", "/" + sm + "/CreateSecret", "unknown-field", wire(t, &secretmanagerpb.CreateSecretRequest{Secret: nested})},
		{"repeated nested unknown", "/" + sm + "/SetIamPolicy", "unknown-field", wire(t, &iampb.SetIamPolicyRequest{Policy: &iampb.Policy{Bindings: []*iampb.Binding{{}, binding}}})},
		{"allowlist before resources", "/" + sm + "/CreateSecret", "field:secret.topics", wire(t, &secretmanagerpb.CreateSecretRequest{Secret: &secretmanagerpb.Secret{Topics: nested.Topics}})},
		{"resources before conditions", "/" + sm + "/SetIamPolicy", "resource:resource", wire(t, &iampb.SetIamPolicyRequest{})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertRule(t, engine.Decide(runtime, tt.method, tt.data), tt.rule)
		})
	}
	assertRule(t, load(t, policy.Policy{}).Decide(runtime, "/"+sm+"/GetSecret", nil), "method")
	assertRule(t, (*extpolicy.Engine)(nil).Decide(runtime, "/"+sm+"/GetSecret", nil), "method")
}

func TestRuntimeShape(t *testing.T) {
	engine := load(t, example(t))
	data := wire(t, &secretmanagerpb.GetSecretRequest{Name: secret})
	for _, tt := range []struct {
		name string
		rt   extpolicy.Runtime
		rule string
	}{
		{"valid", runtime, ""},
		{"invalid project", extpolicy.Runtime{Project: "example/project", Run: run, TestMember: member}, "decode"},
		{"invalid run", extpolicy.Runtime{Project: runtime.Project, Run: "a123", TestMember: member}, "decode"},
		{"invalid receiver", extpolicy.Runtime{Project: runtime.Project, Run: run, TestMember: member, Receiver: "http://receiver.example"}, "decode"},
		{"invalid member", extpolicy.Runtime{Project: runtime.Project, Run: run, TestMember: "Tester <" + member + ">"}, "decode"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertRule(t, engine.Decide(tt.rt, "/"+sm+"/GetSecret", data), tt.rule)
		})
	}
}

func TestCanonicalForward(t *testing.T) {
	engine := load(t, example(t))
	const method = "/" + sm + "/CreateSecret"
	appendString := func(data []byte, number protowire.Number, value string) []byte {
		return protowire.AppendString(protowire.AppendTag(data, number, protowire.BytesType), value)
	}
	for _, tt := range []struct {
		name, rule string
		data       []byte
	}{
		{"reordered", "", appendString(appendString(nil, 2, run+"-secret"), 1, project)},
		{"last duplicate allowed", "", appendString(appendString(appendString(nil, 2, "secret"), 1, project), 2, run+"-secret")},
		{"last duplicate refused", "resource:name", appendString(appendString(appendString(nil, 1, project), 2, run+"-secret"), 2, "secret")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := engine.Decide(runtime, method, tt.data)
			assertRule(t, d, tt.rule)
			if !d.Allowed {
				return
			}
			var decoded secretmanagerpb.CreateSecretRequest
			if err := proto.Unmarshal(tt.data, &decoded); err != nil {
				t.Fatal(err)
			}
			want, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&decoded)
			if err != nil || !bytes.Equal(d.Forward, want) || bytes.Equal(d.Forward, tt.data) {
				t.Fatalf("Forward = %x, want canonical %x distinct from %x (err %v)", d.Forward, want, tt.data, err)
			}
		})
	}
}

func TestQueueRetryBounds(t *testing.T) {
	engine := load(t, example(t))
	for _, tc := range []struct {
		name, rule string
		retry      *cloudtaskspb.RetryConfig
	}{
		{"omitted", "", nil},
		{"lower endpoint", "", &cloudtaskspb.RetryConfig{MaxAttempts: 1, MinBackoff: &durationpb.Duration{Seconds: 1}}},
		{"upper endpoint", "", &cloudtaskspb.RetryConfig{MaxAttempts: 4, MaxBackoff: &durationpb.Duration{Seconds: 4}}},
		{"unlimited attempts", "condition:retry-attempts", &cloudtaskspb.RetryConfig{MaxAttempts: -1}},
		{"too many attempts", "condition:retry-attempts", &cloudtaskspb.RetryConfig{MaxAttempts: 5}},
		{"min below one second", "condition:retry-min-backoff", &cloudtaskspb.RetryConfig{MinBackoff: &durationpb.Duration{Nanos: 999999999}}},
		{"min with mixed signs", "field:queue.retry_config.min_backoff", &cloudtaskspb.RetryConfig{MinBackoff: &durationpb.Duration{Seconds: -1, Nanos: 2e9 + 1e8}}},
		{"overflowing min", "field:queue.retry_config.min_backoff", &cloudtaskspb.RetryConfig{MinBackoff: &durationpb.Duration{Seconds: math.MaxInt64}}},
		{"max with mixed signs", "field:queue.retry_config.max_backoff", &cloudtaskspb.RetryConfig{MaxBackoff: &durationpb.Duration{Seconds: 5, Nanos: -2e9}}},
		// No condition reads max_retry_duration, so the service judges it.
		{"unread invalid duration", "", &cloudtaskspb.RetryConfig{MaxRetryDuration: &durationpb.Duration{Seconds: 5, Nanos: -2e9}}},
		{"max above four seconds", "condition:retry-max-backoff", &cloudtaskspb.RetryConfig{MaxBackoff: &durationpb.Duration{Seconds: 4, Nanos: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &cloudtaskspb.Queue{Name: queue, RetryConfig: tc.retry}
			create := &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: body}
			update := &cloudtaskspb.UpdateQueueRequest{Queue: body, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"retry_config"}}}
			assertRule(t, engine.Decide(runtime, "/"+tasks+"/CreateQueue", wire(t, create)), tc.rule)
			assertRule(t, engine.Decide(runtime, "/"+tasks+"/UpdateQueue", wire(t, update)), tc.rule)
		})
	}
}

func TestQueueIAMAndLists(t *testing.T) {
	engine := load(t, example(t))
	const viewer = "roles/cloudtasks.viewer"
	for _, tc := range []struct{ role, member, rule string }{
		{viewer, "serviceAccount:" + member, ""},
		{iamRole, "serviceAccount:" + member, "condition:iam-roles"},
		{viewer, "allUsers", "condition:iam-members"},
	} {
		req := &iampb.SetIamPolicyRequest{Resource: queue, Policy: &iampb.Policy{
			Bindings: []*iampb.Binding{{Role: tc.role, Members: []string{tc.member}}},
		}}
		assertRule(t, engine.Decide(runtime, "/"+tasks+"/SetIamPolicy", wire(t, req)), tc.rule)
	}
	list := &cloudtaskspb.ListQueuesRequest{Parent: location, PageSize: 100, Filter: "name:" + run + "-"}
	assertRule(t, engine.Decide(runtime, "/"+tasks+"/ListQueues", wire(t, list)), "")
	list.Parent = "projects/other-project/locations/example-region"
	assertRule(t, engine.Decide(runtime, "/"+tasks+"/ListQueues", wire(t, list)), "resource:parent")
	listTasks := &cloudtaskspb.ListTasksRequest{Parent: queue, PageSize: 100}
	assertRule(t, engine.Decide(runtime, "/"+tasks+"/ListTasks", wire(t, listTasks)), "")
	for _, size := range []int32{0, 101} {
		listTasks.PageSize = size
		assertRule(t, engine.Decide(runtime, "/"+tasks+"/ListTasks", wire(t, listTasks)), "condition:list-tasks-page-size")
	}
	mask := &cloudtaskspb.UpdateQueueRequest{Queue: &cloudtaskspb.Queue{Name: queue},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"app_engine_routing_override"}},
	}
	assertRule(t, engine.Decide(runtime, "/"+tasks+"/UpdateQueue", wire(t, mask)), "condition:queue-update-mask")
}
