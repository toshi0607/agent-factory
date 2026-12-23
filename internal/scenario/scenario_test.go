package scenario_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const (
	service = "google.cloud.secretmanager.v1.SecretManagerService"
	name    = "secretmanager/example-case"
	secret  = "projects/${PROJECT}/secrets/${RUN}-example-case-a"
	clean   = `name: secretmanager/example-case
rpc_under_test: GetSecret
cost: free
steps:
  - id: create
    rpc: google.cloud.secretmanager.v1.SecretManagerService/CreateSecret
    request:
      parent: projects/${PROJECT}
      secretId: ${RUN}-example-case-a
  - id: get
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetSecret
    request:
      name: projects/${PROJECT}/secrets/${RUN}-example-case-a
cleanup:
  - id: delete
    rpc: google.cloud.secretmanager.v1.SecretManagerService/DeleteSecret
    request:
      name: projects/${PROJECT}/secrets/${RUN}-example-case-a
`
)

var runtime = extpolicy.Runtime{Project: recording.ExampleProject, Run: "runtest", TestMember: recording.ExampleTestMember}

func fixtureEngine(t *testing.T) *extpolicy.Engine {
	t.Helper()
	resource := func(expr, pattern string) policy.ExternalResource {
		return policy.ExternalResource{ID: pattern, Expr: expr, Pattern: pattern}
	}
	makeMethod := func(fields []string, resources ...policy.ExternalResource) policy.ExternalMethod {
		return policy.ExternalMethod{Category: "calls", Fields: fields, Resources: resources}
	}
	methods := map[string]policy.ExternalMethod{
		"GetSecret":    makeMethod([]string{"name"}, resource("request.name", "secret")),
		"DeleteSecret": makeMethod([]string{"name"}, resource("request.name", "secret")),
		"CreateSecret": makeMethod([]string{"parent", "secret_id"},
			resource("request.parent", "project"), resource(`request.parent + "/secrets/" + request.secret_id`, "secret")),
		"ListSecrets":      makeMethod([]string{"parent", "page_size"}, resource("request.parent", "project")),
		"UpdateSecret":     makeMethod([]string{"secret", "secret.name"}, resource("request.secret.name", "secret")),
		"GetIamPolicy":     makeMethod([]string{"resource"}, resource("request.resource", "secret")),
		"AddSecretVersion": makeMethod([]string{"parent", "payload", "payload.data"}, resource("request.parent", "secret")),
	}
	list := methods["ListSecrets"]
	list.Conditions = []policy.ExternalCondition{{ID: "page-size", Expr: "request.page_size <= 10"}}
	methods["ListSecrets"] = list
	engine, err := extpolicy.Load(policy.Policy{External: &policy.External{
		StopAfterDenials: 1,
		ResourcePatterns: map[string]string{"secret": "projects/{project}/secrets/{run}-*", "project": "projects/{project}"},
		Budgets: policy.ExternalBudgets{
			MonthlyCalls: policy.CallLimits{"calls": 50}, JobCalls: policy.CallLimits{"calls": 10},
		},
		Services: map[string]policy.ExternalService{service: {Upstream: "secretmanager.googleapis.com:443", Methods: methods}},
	}}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func put(t *testing.T, root, file, contents string) {
	t.Helper()
	target := filepath.Join(root, file)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func extraStep(rpc, request string) string {
	return strings.Replace(clean, "cleanup:", "  - id: extra\n    rpc: "+rpc+"\n    request: "+request+"\ncleanup:", 1)
}

func TestCheck(t *testing.T) {
	engine := fixtureEngine(t)
	replace := func(a, b string) string { return strings.Replace(clean, a, b, 1) }
	for _, tc := range []struct {
		name, data, path, rule, detail string
		min                            int
		duplicate                      bool
	}{
		{name: "clean", data: clean},
		{name: "invalid path", data: clean, path: "secretmanager/nested/example-case.yaml", rule: "path"},
		{name: "invalid extension", data: clean, path: "secretmanager/example-case.yml", rule: "path"},
		{name: "invalid slug", data: clean, path: "secretmanager/UP.yaml", rule: "path"},
		{name: "name mismatch", data: replace(name, "secretmanager/another-case"), rule: "name"},
		{name: "duplicate name", data: clean, duplicate: true, rule: "duplicate-name"},
		{name: "malformed YAML", data: replace("cost: free", "cost: ["), rule: "yaml"},
		{name: "unknown YAML key", data: replace("cost: free", "cost: free\nextra: true"), rule: "yaml"},
		{name: "multiple documents", data: clean + "---\n{}\n", rule: "yaml"},
		{name: "unknown service", data: clean, path: "unknown/example-case.yaml", rule: "service"},
		{name: "cost", data: replace("cost: free", "cost: paid"), rule: "cost"},
		{name: "bad id", data: replace("id: get", "id: Get"), rule: "id"},
		{name: "duplicate cleanup id", data: replace("id: delete", "id: get"), rule: "duplicate-id"},
		{name: "unknown target", data: replace("rpc_under_test: GetSecret", "rpc_under_test: Missing"), rule: "rpc-under-test"},
		{name: "cleanup only target", data: replace("rpc_under_test: GetSecret", "rpc_under_test: DeleteSecret"), rule: "rpc-under-test-step"},
		{name: "unknown step RPC", data: replace(service+"/GetSecret", service+"/Missing"), rule: "rpc", detail: "not a linked RPC"},
		{name: "foreign unary RPC", data: extraStep("google.cloud.tasks.v2.CloudTasks/GetQueue", "{}"), rule: "rpc", detail: "belong"},
		{name: "streaming RPC", data: extraStep("google.pubsub.v1.Subscriber/StreamingPull", "{}"), rule: "rpc", detail: "streaming"},
		{name: "unknown proto field", data: replace("    request:\n      name:", "    request:\n      unknown: true\n      name:"), rule: "request", detail: "unknown field"},
		{name: "missing request", data: replace("    request:\n      name: "+secret, ""), rule: "request", detail: "mapping"},
		{name: "JSON type", data: extraStep(service+"/ListSecrets", `{parent: 'projects/${PROJECT}', pageSize: true}`), rule: "request", detail: "pageSize"},
		{name: "unknown variable", data: replace("${PROJECT}", "${UNKNOWN}"), rule: "variable"},
		{name: "bad variable syntax", data: replace("${PROJECT}", "${PROJECT"), rule: "variable", detail: "unterminated"},
		{name: "forward reference", data: extraStep(service+"/DeleteSecret", `{name: '`+secret+`${steps.delete.response.name}'}`), rule: "reference", detail: "earlier"},
		{name: "missing field path", data: extraStep(service+"/DeleteSecret", `{name: '`+secret+`${steps.get.response.missing}'}`), rule: "reference", detail: "field path"},
		{name: "index on scalar", data: extraStep(service+"/DeleteSecret", `{name: '`+secret+`${steps.get.response.name[0]}'}`), rule: "reference", detail: "field path"},
		{name: "name prefix", data: replace(secret, "projects/example-project/secrets/other"), rule: "resource", detail: "name must"},
		{name: "resource prefix", data: extraStep(service+"/GetIamPolicy", `{resource: wrong}`), rule: "resource", detail: "resource must"},
		{name: "parent prefix", data: extraStep(service+"/AddSecretVersion", `{parent: wrong}`), rule: "resource", detail: "parent must"},
		{name: "nested name prefix", data: extraStep(service+"/UpdateSecret", `{secret: {name: wrong}}`), rule: "resource", detail: "secret.name must"},
		{name: "combined create name", data: replace("secretId: ${RUN}-example-case-a", "secretId: ${RUN}-wrong"), rule: "resource", detail: "parent + secret_id"},
		{name: "list parent", data: extraStep(service+"/ListSecrets", `{parent: '`+secret+`'}`), rule: "resource", detail: "ListSecrets parent"},
		{name: "cleanup mismatch", data: strings.TrimSuffix(clean, "\n") + "x\n", rule: "cleanup"},
		{name: "missing cleanup", data: strings.Split(clean, "cleanup:")[0] + "cleanup: []\n", rule: "cleanup"},
		{name: "policy missing RPC", data: extraStep(service+"/RotateSecret", `{parent: '`+secret+`'}`), rule: "policy", detail: "method:"},
		{name: "gateway field", data: extraStep(service+"/DeleteSecret", `{name: '`+secret+`', etag: example}`), rule: "policy", detail: "field:etag"},
		{name: "gateway resource", data: extraStep(service+"/GetSecret", `{name: '`+secret+`/versions/1'}`), rule: "policy", detail: "resource:secret"},
		{name: "gateway condition", data: extraStep(service+"/ListSecrets", `{parent: 'projects/${PROJECT}', page_size: 11}`), rule: "policy", detail: "condition:page-size"},
		{name: "too few scenarios", data: clean, min: 2, rule: "min-per-rpc", detail: "GetSecret has 1"},
		{name: "split too small", data: clean, min: 1, rule: "split", detail: "GetSecret splits into 0 training and 1 holdout"},
		{name: "oversized file", data: clean + "#" + strings.Repeat("x", scenario.MaxFileSize), rule: "size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := tc.path
			if file == "" {
				file = name + ".yaml"
			}
			put(t, dir, file, tc.data)
			wantCount := 1
			if tc.duplicate {
				put(t, dir, "secretmanager/zduplicate.yaml", clean)
				wantCount++
			}
			report, err := scenario.Check(dir, engine, runtime, tc.min)
			if err != nil || report.Scenarios != wantCount {
				t.Fatalf("check = %+v, %v", report, err)
			}
			if tc.rule == "" {
				if len(report.Violations) != 0 || report.PerRPC["GetSecret"] != 1 {
					t.Fatalf("check = %+v", report)
				}
			} else if !slices.ContainsFunc(report.Violations, func(v scenario.Violation) bool {
				return v.Rule == tc.rule && strings.Contains(v.Detail, tc.detail)
			}) {
				t.Fatalf("want %s (%s), got %+v", tc.rule, tc.detail, report.Violations)
			}
		})
	}
}

func TestCheckAggregatesFilesAndSteps(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "secretmanager/a.yaml", "name: [\n")
	put(t, dir, name+".yaml", extraStep(service+"/GetSecret",
		`{name: '`+secret+`${A}${B}', unknown: '${C}'}`))
	report, err := scenario.Check(dir, fixtureEngine(t), runtime, 7)
	if err != nil || report.Scenarios != 2 {
		t.Fatalf("check = %+v, %v", report, err)
	}
	for _, rule := range []string{"path", "yaml", "variable", "request", "min-per-rpc"} {
		if !slices.ContainsFunc(report.Violations, func(v scenario.Violation) bool { return v.Rule == rule }) {
			t.Errorf("missing %s in %+v", rule, report)
		}
	}
	vars := 0
	for _, v := range report.Violations {
		if v.Rule == "variable" {
			vars++
		}
	}
	if vars != 3 {
		t.Fatalf("got %d variable violations, want 3", vars)
	}
}

func TestResolve(t *testing.T) {
	const list = `  - id: list
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}'}
`
	const add = `  - id: add
    rpc: google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion
    request:
      parent: 'projects/${PROJECT}/secrets/${RUN}-example-case-${steps.list.response.secrets[0].labels}'
      payload: {data: '${steps.list.response.secrets[0].etag}'}
`
	dir := t.TempDir()
	body := strings.Replace(clean, "cleanup:", list+add+"cleanup:", 1)
	put(t, dir, name+".yaml", body)
	all, violations, err := scenario.Load(dir)
	if err != nil || len(violations) != 0 {
		t.Fatalf("load violations = %v, error = %v", violations, err)
	}
	vars := scenario.Variables{Project: runtime.Project, Run: runtime.Run, TestMember: runtime.TestMember}
	for _, tc := range []struct {
		name      string
		response  proto.Message
		wantValue string
		wantError string
	}{
		{"nested field", &smpb.ListSecretsResponse{Secrets: []*smpb.Secret{{Labels: map[string]string{"test": "value"}, Etag: "aGk="}}}, "hi", ""},
		{"earlier error", nil, "", "steps.list.response.secrets[0].labels"},
		{"index out of bounds", &smpb.ListSecretsResponse{}, "", "steps.list.response.secrets[0].labels"},
		{"absent field", &smpb.ListSecretsResponse{Secrets: []*smpb.Secret{{}}}, "", "steps.list.response.secrets[0].labels"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := all[0].Steps[3].Resolve(vars, map[string]proto.Message{"list": tc.response})
			if tc.wantError != "" {
				ref, ok := errors.AsType[*scenario.ResolutionError](err)
				if !ok || ref.Variable != tc.wantError {
					t.Fatalf("Resolve = %v, %v", req, err)
				}
				return
			}
			want := &smpb.AddSecretVersionRequest{
				Parent:  `projects/example-project/secrets/runtest-example-case-{"test":"value"}`,
				Payload: &smpb.SecretPayload{Data: []byte(tc.wantValue)},
			}
			if err != nil || !proto.Equal(req, want) {
				t.Fatalf("Resolve = %v, %v, want %v", req, err, want)
			}
		})
	}
}

func TestCheckResponsePlaceholderTypes(t *testing.T) {
	dir := t.TempDir()
	body := `name: secretmanager/example-case
rpc_under_test: GetIamPolicy
cost: free
steps:
  - id: list
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request: {parent: 'projects/${PROJECT}'}
  - id: iam
    rpc: google.cloud.secretmanager.v1.SecretManagerService/GetIamPolicy
    request: {resource: 'projects/${PROJECT}/secrets/${RUN}-example-case-a'}
  - id: add
    rpc: google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion
    request:
      parent: 'projects/${PROJECT}/secrets/${RUN}-example-case-${steps.list.response.next_page_token}'
      payload: {data: '${steps.iam.response.etag}'}
  - id: next
    rpc: google.cloud.secretmanager.v1.SecretManagerService/ListSecrets
    request:
      parent: 'projects/${PROJECT}'
      page_size: '${steps.iam.response.version}'
cleanup: []
`
	put(t, dir, name+".yaml", body)
	report, err := scenario.Check(dir, fixtureEngine(t), runtime, 0)
	if err != nil || len(report.Violations) > 0 {
		t.Fatalf("check = %+v, %v", report, err)
	}
}

func TestCheckSplitThreshold(t *testing.T) {
	dir := t.TempDir()
	for i := range 8 {
		slug := fmt.Sprintf("example-case-%d", i)
		put(t, dir, "secretmanager/"+slug+".yaml", strings.ReplaceAll(clean, "example-case", slug))
	}
	report, err := scenario.Check(dir, fixtureEngine(t), runtime, 8)
	if err != nil || len(report.Violations) != 0 || report.PerRPC["GetSecret"] != 8 {
		t.Fatalf("check = %+v, %v", report, err)
	}
}

func TestLoadCapsFileCount(t *testing.T) {
	dir := t.TempDir()
	for i := range scenario.MaxFiles + 1 {
		put(t, dir, fmt.Sprintf("secretmanager/case-%04d.yaml", i), "{}\n")
	}
	if _, _, err := scenario.Load(dir); err == nil || !strings.Contains(err.Error(), "more than 1000") {
		t.Fatalf("load error = %v", err)
	}
}

func TestSplit(t *testing.T) {
	a, b := "GetSecret", "DeleteSecret"
	scenarios := []scenario.Scenario{
		{Name: "a", RPCUnderTest: a}, {Name: "b", RPCUnderTest: a}, {Name: "c", RPCUnderTest: a},
		{Name: "d", RPCUnderTest: b}, {Name: "e", RPCUnderTest: b}, {Name: "f", RPCUnderTest: b},
		{Name: "g", RPCUnderTest: b}, {Name: "h", RPCUnderTest: b}, {Name: "i", RPCUnderTest: b},
		{Name: "j", RPCUnderTest: b}, {Name: "k", RPCUnderTest: "singleton"},
	}
	names := func(all []scenario.Scenario) []string {
		var result []string
		for _, s := range all {
			result = append(result, s.Name)
		}
		return result
	}
	training, holdout := scenario.Split(scenarios)
	if got, want := names(holdout), []string{"j", "d", "f", "c", "b", "k"}; !slices.Equal(got, want) {
		t.Fatalf("holdout = %v, want %v", got, want)
	}
	slices.Reverse(scenarios)
	reversedTraining, reversedHoldout := scenario.Split(scenarios)
	if !slices.Equal(names(training), names(reversedTraining)) || !slices.Equal(names(holdout), names(reversedHoldout)) {
		t.Fatal("split changed when input was reversed")
	}
}

func TestResolveFixedVariablesInLists(t *testing.T) {
	step := scenario.Step{RPC: service + "/SetIamPolicy", Request: map[string]any{
		"resource": "projects/${PROJECT}/secrets/${RUN}-example-case-a",
		"policy": map[string]any{"bindings": []any{map[string]any{
			"members": []any{"serviceAccount:${TEST_MEMBER}"},
		}}},
	}}
	vars := scenario.Variables{Project: runtime.Project, Run: runtime.Run, TestMember: runtime.TestMember}
	req, err := step.Resolve(vars, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := req.ProtoReflect()
	p := msg.Get(msg.Descriptor().Fields().ByName("policy")).Message()
	b := p.Get(p.Descriptor().Fields().ByName("bindings")).List().Get(0).Message()
	member := b.Get(b.Descriptor().Fields().ByName("members")).List().Get(0).String()
	if member != "serviceAccount:"+runtime.TestMember {
		t.Errorf("member = %q", member)
	}
	if resource := msg.Get(msg.Descriptor().Fields().ByName("resource")).String(); resource !=
		"projects/example-project/secrets/runtest-example-case-a" {
		t.Errorf("resource = %q", resource)
	}
}

func TestCallCostPerListScope(t *testing.T) {
	const tasks = "google.cloud.tasks.v2.CloudTasks/"
	queue := func(location string) string {
		return "projects/${PROJECT}/locations/" + location + "/queues/${RUN}-two-regions-a"
	}
	s := scenario.Scenario{
		Name: "cloudtasks/two-regions",
		Steps: []scenario.Step{
			{RPC: tasks + "UpdateQueue", Request: map[string]any{"queue": map[string]any{"name": queue("region-b")}}},
			{RPC: tasks + "GetQueue", Request: map[string]any{"name": queue("region-a")}},
		},
		Cleanup: []scenario.Step{{RPC: tasks + "DeleteQueue", Request: map[string]any{"name": queue("region-b")}}},
	}
	if got, want := s.SweepParents("p"), []string{"projects/p/locations/region-a", "projects/p/locations/region-b"}; !slices.Equal(got, want) {
		t.Fatalf("sweep parents = %q, want %q", got, want)
	}
	want := map[string]int{tasks + "UpdateQueue": 1, tasks + "GetQueue": 1, tasks + "DeleteQueue": 2, tasks + "ListQueues": 6}
	if got := s.CallCost(true); !maps.Equal(got, want) {
		t.Fatalf("call cost = %v, want %v", got, want)
	}
}
