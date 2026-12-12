package mutate

import (
	"strings"
	"testing"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const coveragePolicy = "testdata/policy.yaml"

// handSite enumerates one request of a service that has no corpus layout.
func handSite(t *testing.T, rpc string, request map[string]any) map[string]draft {
	t.Helper()
	md, err := scenario.Method(rpc)
	if err != nil {
		t.Fatal(err)
	}
	g := &generator{engine: testEngine(t, coveragePolicy), runtimes: []extpolicy.Runtime{testRuntime}}
	step := scenario.Step{ID: "site", RPC: rpc, Request: request}
	b := &base{scenario: scenario.Scenario{Name: "x/hand-site", RPCUnderTest: string(md.Name()), Steps: []scenario.Step{step}},
		service: "x", slug: "hand-site", runPrefix: "${RUN}-hand-site-"}
	s := &site{gen: g, base: b, step: step, method: md, rpc: rpc, request: request, create: createShapeOf(md)}
	out := make(map[string]draft)
	for _, d := range s.enumerate() {
		out[d.path+"|"+d.op+"|"+itoa(d.variant)] = d
	}
	return out
}

func itoa(i int) string { return string(rune('0' + i)) }

func TestIAMAndRepeatedOperators(t *testing.T) {
	all := draftsWith(t, coveragePolicy, `name: secretmanager/iam-ops
rpc_under_test: SetIamPolicy
cost: free
steps:
  - id: set
    rpc: `+service+`SetIamPolicy
    request:
      resource: 'projects/${PROJECT}/secrets/${RUN}-iam-ops-a'
      policy:
        version: 1
        bindings: [{role: roles/secretmanager.secretAccessor, members: ['serviceAccount:${TEST_MEMBER}', 'serviceAccount:${TEST_MEMBER}']}]
cleanup: []
`)
	bindings := func(id string) []any { return value(t, all, id, "policy").(map[string]any)["bindings"].([]any) }
	members := func(id string) []any { return bindings(id)[0].(map[string]any)["members"].([]any) }
	if len(members("set|policy.bindings.members|repeated-empty|0")) != 0 ||
		len(members("set|policy.bindings.members|repeated-duplicate|0")) != 3 ||
		len(members("set|policy.bindings.members|repeated-reverse|0")) != 2 {
		t.Fatal("repeated operators")
	}
	if got := bindings("set|policy.bindings|repeated-element-empty|0"); len(got) != 2 || len(got[1].(map[string]any)) != 0 {
		t.Fatalf("element-empty = %v", got)
	}
	if got := value(t, all, "set|policy.version|iam-version|4", "policy").(map[string]any)["version"]; got != int64(4) {
		t.Fatalf("iam-version = %v", got)
	}
	role := func(id string) string { return bindings(id)[0].(map[string]any)["role"].(string) }
	if role("set|policy.bindings.role|string-trailing-space|0") != "roles/secretmanager.secretAccessor " ||
		role("set|policy.bindings.role|string-non-ascii|0") != "roles/secretmanager.secretAccessoré" ||
		len(role("set|policy.bindings.role|string-long|0")) != 256 || len(role("set|policy.bindings.role|string-long|1")) != 16385 {
		t.Fatal("string operators")
	}

	get := draftsWith(t, coveragePolicy, `name: secretmanager/get-iam-ops
rpc_under_test: GetIamPolicy
cost: free
steps:
  - id: get
    rpc: `+service+`GetIamPolicy
    request: {resource: 'projects/${PROJECT}/secrets/${RUN}-get-iam-ops-a'}
cleanup: []
`)
	if got := value(t, get, "get|options.requested_policy_version|iam-version|3", "options"); got.(map[string]any)["requested_policy_version"] != int64(3) {
		t.Fatalf("requested version = %v", got)
	}
	permissions := draftsWith(t, coveragePolicy, `name: secretmanager/permission-ops
rpc_under_test: TestIamPermissions
cost: free
steps:
  - id: test
    rpc: `+service+`TestIamPermissions
    request: {resource: 'projects/${PROJECT}/secrets/${RUN}-permission-ops-a', permissions: [secretmanager.versions.access]}
cleanup: []
`)
	if got := value(t, permissions, "test|permissions|iam-permission-variants|2", "permissions").([]any); len(got) != 2 || got[1] != "*" {
		t.Fatalf("permissions = %v", got)
	}
}

func TestFilterAndOutputOnlyOperators(t *testing.T) {
	list := draftsWith(t, coveragePolicy, `name: secretmanager/filter-ops
rpc_under_test: ListSecretVersions
cost: free
steps:
  - id: list
    rpc: `+service+`ListSecretVersions
    request: {parent: 'projects/${PROJECT}/secrets/${RUN}-filter-ops-a', filter: 'state:ENABLED'}
cleanup: []
`)
	if got := value(t, list, "list|filter|filter-variants|1", "filter"); got != `zz_unknown_field = "x"` {
		t.Fatalf("filter = %v", got)
	}
	update := draftsWith(t, coveragePolicy, `name: secretmanager/output-ops
rpc_under_test: UpdateSecret
cost: free
steps:
  - id: update
    rpc: `+service+`UpdateSecret
    request: {secret: {name: 'projects/${PROJECT}/secrets/${RUN}-output-ops-a'}, update_mask: labels}
cleanup: []
`)
	if got := value(t, update, "update|secret.create_time|output-only-set|1", "secret").(map[string]any)["create_time"]; got != "2001-01-01T00:00:00Z" {
		t.Fatalf("output-only = %v", got)
	}
}

func TestOtherServiceOperators(t *testing.T) {
	sub := handSite(t, "google.pubsub.v1.Subscriber/CreateSubscription", map[string]any{
		"name": "projects/${PROJECT}/subscriptions/${RUN}-hand-site-a", "topic": "projects/${PROJECT}/topics/${RUN}-hand-site-t",
	})
	if got := value(t, sub, "enable_message_ordering|bool-flip|0", "enable_message_ordering"); got != true {
		t.Fatalf("bool-flip = %v", got)
	}
	if got := value(t, sub, "name|name-missing|0", "name"); got != "projects/${PROJECT}/subscriptions/${RUN}-hand-site-a-zz404" {
		t.Fatalf("name-missing = %v", got)
	}
	task := handSite(t, "google.cloud.tasks.v2.CloudTasks/CreateTask", map[string]any{
		"parent": "projects/${PROJECT}/locations/l/queues/${RUN}-hand-site-q",
	})
	for variant, want := range []any{0, int64(3), "BASIC", "FULL"} {
		got := value(t, task, "response_view|enum-edge|"+itoa(variant), "response_view")
		if got != want {
			t.Fatalf("enum-edge %d = %#v", variant, got)
		}
	}
	for id := range task {
		if strings.HasPrefix(id, "task") {
			t.Fatalf("unallowed path %s", id)
		}
	}
}
