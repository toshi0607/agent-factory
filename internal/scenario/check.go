package scenario

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recordservice"
)

// Report is the aggregate result of a corpus check.
type Report struct {
	Scenarios  int            `json:"scenarios"`
	Violations []Violation    `json:"violations"`
	PerRPC     map[string]int `json:"per_rpc"`
}

// The split must leave at least this many scenarios per RPC in each set.
const (
	MinTrainingPerRPC = 5
	MinHoldoutPerRPC  = 2
)

func countByRPC(scenarios []Scenario) map[string]int {
	counts := make(map[string]int)
	for _, s := range scenarios {
		counts[s.rpcUnderTest()]++
	}
	return counts
}

// Check validates the corpus and evaluates sample requests through the gateway policy.
func Check(dir string, engine *extpolicy.Engine, runtime extpolicy.Runtime, minimum int) (Report, error) {
	scenarios, violations, err := load(os.DirFS(dir), ".", policyCheck(engine, runtime))
	return report(scenarios, violations, minimum), err
}

// CheckFS validates the scenarios in root as Check does, without the per-RPC
// minimum, and returns them with their compiled request templates.
func CheckFS(root fs.FS, engine *extpolicy.Engine, runtime extpolicy.Runtime) ([]Scenario, []Violation, error) {
	return load(root, ".", policyCheck(engine, runtime))
}

// ExampleVariables returns substitutions for building example requests of a
// policy runtime. The clock variables start at the zero time.
func ExampleVariables(runtime extpolicy.Runtime) Variables {
	return Variables{
		Project: runtime.Project, Run: runtime.Run, TestMember: runtime.TestMember,
		Receiver: harness.ReceiverAddress(harness.ExampleReceiverBase, runtime.Run, harness.KeyHash("")),
	}
}

func policyCheck(engine *extpolicy.Engine, runtime extpolicy.Runtime) func(Step, func(string, string, string)) {
	vars := ExampleVariables(runtime)
	vars.Now = time.Now()
	runtime.Receiver, runtime.Now = harness.ExampleReceiverBase, vars.Now
	return func(step Step, report func(string, string, string)) {
		if step.method == nil {
			return
		}
		rpc := "/" + step.RPC
		request, reqErr := step.request(vars, nil, true)
		if reqErr != nil && step.Request != nil {
			report(step.ID, "request", reqErr.Error())
		}
		if reqErr != nil || step.invalidTemplate {
			if decision := engine.Decide(runtime, rpc, nil); decision.RuleID == "method" {
				report(step.ID, "policy", decision.RuleID+": "+decision.Reason)
			}
			return
		}
		wire, err := proto.Marshal(request)
		if err != nil {
			report(step.ID, "request", err.Error())
			return
		}
		if decision := engine.Decide(runtime, rpc, wire); !decision.Allowed {
			detail := decision.RuleID + ": " + decision.Reason
			if len(step.refs) > 0 && strings.HasPrefix(decision.RuleID, "condition:") {
				detail += " (evaluated using response placeholders)"
			}
			report(step.ID, "policy", detail)
		}
	}
}

func report(scenarios []Scenario, violations []Violation, minimum int) Report {
	var counted []Scenario
	methods := make(map[string]string)
	shortNames := make(map[string]int)
	for _, s := range scenarios {
		if sd := serviceDescriptor(s.Service().Proto); sd != nil && sd.Methods().ByName(protoreflect.Name(s.RPCUnderTest)) != nil {
			rpc := s.rpcUnderTest()
			if _, ok := methods[rpc]; !ok {
				methods[rpc] = s.RPCUnderTest
				shortNames[s.RPCUnderTest]++
			}
			counted = append(counted, s)
		}
	}
	training, holdout := Split(counted)
	trainingCounts, holdoutCounts := countByRPC(training), countByRPC(holdout)
	counts := make(map[string]int, len(methods))
	for _, rpc := range slices.Sorted(maps.Keys(methods)) {
		name := methods[rpc]
		if shortNames[name] > 1 {
			name = rpc
		}
		count := trainingCounts[rpc] + holdoutCounts[rpc]
		counts[name] = count
		if count < minimum {
			violations = append(violations, Violation{Rule: "min-per-rpc", Detail: fmt.Sprintf("%s has %d scenarios, need %d", name, count, minimum)})
		}
		if minimum > 0 && (trainingCounts[rpc] < MinTrainingPerRPC || holdoutCounts[rpc] < MinHoldoutPerRPC) {
			violations = append(violations, Violation{Rule: "split", Detail: fmt.Sprintf(
				"%s splits into %d training and %d holdout scenarios, need %d and %d",
				name, trainingCounts[rpc], holdoutCounts[rpc], MinTrainingPerRPC, MinHoldoutPerRPC)})
		}
	}
	return Report{len(scenarios), violations, counts}
}

// resourceFields extracts resource names in the templates, before variables are resolved.
func resourceFields(s recordservice.Service, request map[string]any) map[string]any {
	fields := make(map[string]any)
	for _, field := range []string{"name", "resource", "parent"} {
		if raw, ok := request[field]; ok {
			fields[field] = raw
		}
	}
	bodies := []string{s.Body}
	if s.Regional {
		bodies = append(bodies, "task")
	}
	for _, body := range bodies {
		if nested, ok := request[body].(map[string]any); ok {
			if raw, ok := nested["name"]; ok {
				fields[body+".name"] = raw
			}
		}
	}
	return fields
}

func checkResources(s recordservice.Service, step Step, slug string, report func(string, string, string)) {
	const project = "${PROJECT}"
	fields := resourceFields(s, step.Request)
	method := string(step.method.Name())
	check := func(field string, raw any) {
		name, ok := raw.(string)
		parent := s.Parent(name, project)
		prefix := parent + "/" + s.Collection + "/${RUN}-" + slug + "-"
		if ok && parent != "" && strings.HasPrefix(name, prefix) {
			return
		}
		if parent == "" {
			root := "projects/${PROJECT}"
			if s.Regional {
				root += "/locations/<location>"
			}
			prefix = root + "/" + s.Collection + "/${RUN}-" + slug + "-"
		}
		report(step.ID, "resource", fmt.Sprintf("%s must start with %q", field, prefix))
	}
	for _, field := range []string{"name", "resource", s.Body + ".name", "task.name"} {
		if raw, ok := fields[field]; ok {
			check(field, raw)
		}
	}
	switch {
	case method == s.Create && s.CreateID != "":
		check("parent + "+s.CreateID, createdName(s, step))
	case method == s.List || method == s.Create:
		parent, _ := fields["parent"].(string)
		if parent == "" || parent != s.Parent(parent, project) {
			want := "projects/${PROJECT}"
			if s.Regional {
				want += "/locations/<location>"
			}
			report(step.ID, "resource", method+" parent must equal "+want)
		}
	default:
		if raw, ok := fields["parent"]; ok {
			check("parent", raw)
		}
	}
	if s.Regional && s.Creates(step.RPC) {
		if _, present := fields[s.Body+".name"]; !present {
			check(s.Body+".name", nil)
		}
	}
}

func createdName(s recordservice.Service, step Step) string {
	if s.CreateID == "" {
		name, _ := resourceFields(s, step.Request)[s.Body+".name"].(string)
		return name
	}
	parent, _ := step.Request["parent"].(string)
	id, ok := step.Request[s.CreateID]
	if !ok {
		id = step.Request[s.Body+"Id"]
	}
	resourceID, _ := id.(string)
	return parent + "/" + s.Collection + "/" + resourceID
}

func checkCleanup(s recordservice.Service, scenario Scenario, report func(string, string, string)) {
	deletes := make(map[string]bool)
	for _, step := range scenario.Cleanup {
		if step.RPC == s.RPC(s.Delete) {
			if name, ok := step.Request["name"].(string); ok && name != "" {
				deletes[name] = true
			}
		}
	}
	for _, step := range scenario.Steps {
		if s.Creates(step.RPC) && !deletes[createdName(s, step)] {
			_, method, _ := strings.Cut(step.RPC, "/")
			report(step.ID, "cleanup", method+" requires a matching "+s.Delete+" in cleanup")
		}
	}
	if s.Regional {
		for _, step := range scenario.Cleanup {
			if s.Creates(step.RPC) {
				report(step.ID, "cleanup", "cleanup cannot create resources")
			}
		}
	}
}
