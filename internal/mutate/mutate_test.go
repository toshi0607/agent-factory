package mutate

import (
	"hash/crc32"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const service = "google.cloud.secretmanager.v1.SecretManagerService/"

var testRuntime = extpolicy.Runtime{Project: recording.ExampleProject, Run: "runtest", TestMember: recording.ExampleTestMember}

const corpusPolicy = "../../cmd/corpus/testdata/mutate/policy.yaml"

func testEngine(t *testing.T, file string) *extpolicy.Engine {
	t.Helper()
	p, err := policy.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := extpolicy.Load(p, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// drafts enumerates the site of a one-file synthetic base.
func drafts(t *testing.T, body string) map[string]draft {
	t.Helper()
	return draftsWith(t, corpusPolicy, body)
}

func draftsWith(t *testing.T, file, body string) map[string]draft {
	t.Helper()
	engine := testEngine(t, file)
	slug := regexp.MustCompile(`name: secretmanager/([a-z0-9-]+)`).FindStringSubmatch(body)[1]
	bases, violations, err := scenario.CheckFS(fstest.MapFS{"secretmanager/" + slug + ".yaml": {Data: []byte(body)}}, engine, testRuntime)
	if err != nil || len(violations) != 0 {
		t.Fatalf("base: %v %+v", err, violations)
	}
	g := &generator{engine: engine, runtimes: []extpolicy.Runtime{testRuntime}, vars: []scenario.Variables{{Project: testRuntime.Project, Run: testRuntime.Run, TestMember: testRuntime.TestMember}}}
	b := &base{scenario: bases[0], service: "secretmanager", slug: slug, runPrefix: "${RUN}-" + slug + "-"}
	out := make(map[string]draft)
	for i, step := range b.scenario.Steps {
		if !strings.HasSuffix(step.RPC, "/"+b.scenario.RPCUnderTest) {
			continue
		}
		md, err := scenario.Method(step.RPC)
		if err != nil {
			t.Fatal(err)
		}
		s := &site{gen: g, base: b, index: i, step: step, method: md, rpc: step.RPC, request: step.Request, create: createShapeOf(md)}
		for _, d := range s.enumerate() {
			out[step.ID+"|"+d.path+"|"+d.op+"|"+strconv.Itoa(d.variant)] = d
		}
	}
	return out
}

func value(t *testing.T, all map[string]draft, id string, fields ...string) any {
	t.Helper()
	d, ok := all[id]
	if !ok {
		t.Fatalf("missing %s", id)
	}
	var current any = d.request
	for _, f := range fields {
		current = current.(map[string]any)[f]
	}
	return current
}

func TestOperatorRegistry(t *testing.T) {
	seen := make(map[string]bool)
	for _, op := range Operators {
		if seen[op.ID] || !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(op.ID) {
			t.Fatalf("operator %q is duplicated or malformed", op.ID)
		}
		seen[op.ID] = true
		if (op.Disabled != "") != (op.ID == "create-id-length") {
			t.Fatalf("operator %q disabled = %q", op.ID, op.Disabled)
		}
	}
	if len(Operators) != 41 {
		t.Fatalf("%d operators, want 41", len(Operators))
	}
}

func TestSlug(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	if got := Slug(hash, "field-clear", "abc"); got != "m-abababababab-field-clear-abc" {
		t.Fatalf("slug = %q", got)
	}
	// The cut at 60 characters lands after a hyphen, which is removed.
	cut := Slug(hash, "map-key-invalid", strings.Repeat("y", 28)+"-zzzz")
	if strings.HasSuffix(cut, "-") || len(cut) != 59 || !regexp.MustCompile(`^[a-z0-9-]{3,60}$`).MatchString(cut) {
		t.Fatalf("slug = %q", cut)
	}
}

func TestTemplateHelpers(t *testing.T) {
	for _, tc := range []struct {
		segment string
		final   bool
		offset  int
		ok      bool
	}{
		{"${RUN}-abc-a", false, 11, true},
		{"${RUN}-abc-", false, 11, false},
		{"${RUN}-other-a", false, 0, false},
		{"1", true, 0, true},
		{"1", false, 0, false},
		{"${PROJECT}", true, 0, false},
	} {
		if offset, ok := freeTail(tc.segment, tc.final, "${RUN}-abc-"); offset != tc.offset || ok != tc.ok {
			t.Errorf("freeTail(%q, %t) = %d, %t", tc.segment, tc.final, offset, ok)
		}
	}
	if !wholePlaceholder("${steps.a.response.etag}") || wholePlaceholder("${steps.a.response.name}/x") || wholePlaceholder("${A}${B}") {
		t.Fatal("wholePlaceholder")
	}
	if snake("BookShelf") != "book_shelf" {
		t.Fatal("snake")
	}
}

func TestCreateAndNameOperators(t *testing.T) {
	all := drafts(t, `name: secretmanager/create-ops
rpc_under_test: CreateSecret
cost: free
steps:
  - id: first
    rpc: `+service+`CreateSecret
    request: {parent: 'projects/${PROJECT}', secretId: '${RUN}-create-ops-a', secret: {replication: {automatic: {}}}}
  - id: second
    rpc: `+service+`CreateSecret
    request: {parent: 'projects/${PROJECT}', secret_id: '${RUN}-create-ops-b', secret: {ttl: 90000s}}
cleanup:
  - id: delete-a
    rpc: `+service+`DeleteSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-create-ops-a'}
  - id: delete-b
    rpc: `+service+`DeleteSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-create-ops-b'}
`)
	// The JSON spelling of the first site's key is kept.
	if got := value(t, all, "first|secret_id|create-id-charset|0", "secretId"); got != "${RUN}-create-ops-a_" {
		t.Fatalf("charset = %v", got)
	}
	if got := value(t, all, "first|secret_id|create-id-charset|3", "secretId"); got != "${RUN}-create-ops-" {
		t.Fatalf("charset tail = %v", got)
	}
	if got := value(t, all, "second|secret_id|create-id-collide|0", "secret_id"); got != "${RUN}-create-ops-a" {
		t.Fatalf("collide = %v", got)
	}
	if all["first|secret_id|field-clear|0"].tier != 1 || all["first|parent|field-clear|0"].tier != 1 {
		t.Fatal("REQUIRED fields clear at tier 1")
	}
	// ttl and expire_time form a oneof; the switch writes the Timestamp variant 0.
	switched := value(t, all, "second|secret.ttl|oneof-switch|0", "secret").(map[string]any)
	if switched["expire_time"] != "1970-01-01T00:00:00Z" || switched["ttl"] != nil {
		t.Fatalf("oneof switch = %v", switched)
	}
	if _, ok := all["second|secret.ttl|duration-edge|3"]; !ok {
		t.Fatal("duration-edge missing")
	}
	for id := range all {
		if strings.Contains(id, "create-id-length") || strings.Contains(id, "|name-") {
			t.Fatalf("unexpected %s", id)
		}
	}
}

func TestUpdateOperators(t *testing.T) {
	all := drafts(t, `name: secretmanager/update-ops
rpc_under_test: UpdateSecret
cost: free
steps:
  - id: create
    rpc: `+service+`CreateSecret
    request: {parent: 'projects/${PROJECT}', secret_id: '${RUN}-update-ops-a', secret: {replication: {automatic: {}}}}
  - id: update
    rpc: `+service+`UpdateSecret
    request: {secret: {name: 'projects/${PROJECT}/secrets/${RUN}-update-ops-a', labels: {env: prod}}, update_mask: labels}
cleanup:
  - id: delete
    rpc: `+service+`DeleteSecret
    request: {name: 'projects/${PROJECT}/secrets/${RUN}-update-ops-a'}
`)
	for id, want := range map[string]string{
		"update|update_mask|mask-path-unknown|0":     "labels,zzUnknownField",
		"update|update_mask|mask-path-duplicate|0":   "labels,labels",
		"update|update_mask|mask-path-drop|0":        "",
		"update|update_mask|mask-path-output-only|0": "labels,name",
		"update|update_mask|mask-path-immutable|0":   "labels,replication",
		// etag is the lowest-numbered allowed OPTIONAL field that is unset.
		"update|update_mask|mask-path-unset-field|0": "labels,etag",
	} {
		if got := value(t, all, id, "update_mask"); got != want {
			t.Errorf("%s = %v, want %q", id, got, want)
		}
	}
	if got := value(t, all, "update|secret.etag|etag-current|0", "secret", "etag"); got != "${steps.create.response.etag}" {
		t.Fatalf("etag-current = %v", got)
	}
	if got := value(t, all, "update|secret.name|name-missing|0", "secret", "name"); got != "projects/${PROJECT}/secrets/${RUN}-update-ops-a-zz404" {
		t.Fatalf("name-missing = %v", got)
	}
	if got := value(t, all, "update|secret.name|name-id-case|0", "secret", "name"); got != "projects/${PROJECT}/secrets/${RUN}-update-ops-A" {
		t.Fatalf("name-id-case = %v", got)
	}
	keys := value(t, all, "update|secret.labels|map-many-entries|0", "secret", "labels").(map[string]any)
	if len(keys) != 65 || keys["zz-k64"] != "v" || keys["env"] != nil {
		t.Fatalf("many entries = %d", len(keys))
	}
}

func TestListAndVersionOperators(t *testing.T) {
	list := drafts(t, `name: secretmanager/list-ops
rpc_under_test: ListSecrets
cost: free
steps:
  - id: list
    rpc: `+service+`ListSecrets
    request: {parent: 'projects/${PROJECT}', filter: 'name:${RUN}-', page_size: 10}
cleanup: []
`)
	// The policy bounds page_size at 100.
	if got := value(t, list, "list|page_size|page-size-edge|2", "page_size"); got != int64(100) {
		t.Fatalf("page size limit = %v", got)
	}
	if _, ok := list["list|filter|filter-variants|0"]; ok {
		t.Fatal("a filter with a placeholder takes no replacing operator")
	}
	version := drafts(t, `name: secretmanager/add-ops
rpc_under_test: AddSecretVersion
cost: free
steps:
  - id: add
    rpc: `+service+`AddSecretVersion
    request: {parent: 'projects/${PROJECT}/secrets/${RUN}-add-ops-a', payload: {data: aGVsbG8=}}
cleanup: []
`)
	sum := int64(crc32.Checksum([]byte("hello"), crc32.MakeTable(crc32.Castagnoli)))
	for variant, want := range []int64{sum, (sum + 1) % (1 << 32), 0, 1 << 32} {
		id := "add|payload.data_crc32c|checksum-variants|" + strconv.Itoa(variant)
		if got := value(t, version, id, "payload", "data_crc32c"); got != strconv.FormatInt(want, 10) {
			t.Fatalf("%s = %v", id, got)
		}
	}
	if got := value(t, version, "add|payload.data|bytes-edge|1", "payload", "data"); got != "AA==" {
		t.Fatalf("bytes-edge = %v", got)
	}
}

func TestNoServiceNamesInCode(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_test.go") || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		data, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(data)), "secret") {
			t.Fatalf("%s names a service", e.Name())
		}
	}
	if !slices.ContainsFunc(Operators, func(op Operator) bool { return op.ID == "etag-current" }) {
		t.Fatal("registry")
	}
}

func TestGeneratePassesDeliveryStepsThrough(t *testing.T) {
	const queue = "projects/${PROJECT}/locations/example-region/queues/${RUN}-http-case-q"
	const body = `name: cloudtasks/http-case
rpc_under_test: CreateQueue
cost: free
steps:
  - id: queue
    rpc: google.cloud.tasks.v2.CloudTasks/CreateQueue
    request:
      parent: projects/${PROJECT}/locations/example-region
      queue: {name: '` + queue + `', retry_config: {max_attempts: 3, min_backoff: 1s, max_backoff: 1s}}
  - id: task
    rpc: google.cloud.tasks.v2.CloudTasks/CreateTask
    request:
      parent: ` + queue + `
      task: {schedule_time: '${NOW+1s}', http_request: {url: '${RECEIVER}/500.200/first', body: aGVsbG8=}}
  - id: deliveries
    rpc: harness/AwaitDeliveries
    request: {count: 2, max_wait: 20s}
cleanup:
  - id: delete
    rpc: google.cloud.tasks.v2.CloudTasks/DeleteQueue
    request: {name: '` + queue + `'}
`
	engine := testEngine(t, "../../policy/google-cloud-emulator.yaml")
	bases, violations, err := scenario.CheckFS(fstest.MapFS{"cloudtasks/http-case.yaml": {Data: []byte(body)}}, engine, testRuntime)
	if err != nil || len(violations) != 0 {
		t.Fatalf("base: %v %+v", err, violations)
	}
	result, err := Generate(Config{Bases: bases, Engine: engine, Runtimes: []extpolicy.Runtime{testRuntime}, Max: 20, JobRead: 1000, JobWrite: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) == 0 {
		t.Fatalf("no scenario was generated: %+v", result.Report)
	}
	for _, f := range result.Files {
		for _, want := range []string{"rpc: harness/AwaitDeliveries", "max_wait: 20s", "${RECEIVER}/500.200/first"} {
			if !strings.Contains(string(f.Data), want) {
				t.Errorf("%s lost %q", f.Path, want)
			}
		}
	}
}
