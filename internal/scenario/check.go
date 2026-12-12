package scenario

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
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
		counts[s.RPCUnderTest]++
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

func policyCheck(engine *extpolicy.Engine, runtime extpolicy.Runtime) func(Step, func(string, string, string)) {
	vars := Variables{Project: runtime.Project, Run: runtime.Run, TestMember: runtime.TestMember}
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
	counts := make(map[string]int)
	var counted []Scenario
	for _, s := range scenarios {
		service, _, _ := strings.Cut(s.Path, "/")
		if sd := serviceDescriptor(services[service]); sd != nil && sd.Methods().ByName(protoreflect.Name(s.RPCUnderTest)) != nil {
			counts[s.RPCUnderTest]++
			counted = append(counted, s)
		}
	}
	training, holdout := Split(counted)
	trainingCounts, holdoutCounts := countByRPC(training), countByRPC(holdout)
	for _, rpc := range slices.Sorted(maps.Keys(counts)) {
		if count := counts[rpc]; count < minimum {
			violations = append(violations, Violation{Rule: "min-per-rpc", Detail: fmt.Sprintf("%s has %d scenarios, need %d", rpc, count, minimum)})
		}
		if minimum > 0 && (trainingCounts[rpc] < MinTrainingPerRPC || holdoutCounts[rpc] < MinHoldoutPerRPC) {
			violations = append(violations, Violation{Rule: "split", Detail: fmt.Sprintf(
				"%s splits into %d training and %d holdout scenarios, need %d and %d",
				rpc, trainingCounts[rpc], holdoutCounts[rpc], MinTrainingPerRPC, MinHoldoutPerRPC)})
		}
	}
	return Report{len(scenarios), violations, counts}
}

func (s Step) checkResources(slug string, report func(string, string, string)) {
	prefix := "projects/${PROJECT}/secrets/${RUN}-" + slug + "-"
	check := func(field string, raw any, exists bool) {
		if exists {
			if name, ok := raw.(string); !ok || !strings.HasPrefix(name, prefix) {
				report(s.ID, "resource", fmt.Sprintf("%s must start with %q", field, prefix))
			}
		}
	}
	for _, field := range []string{"name", "resource"} {
		raw, exists := s.Request[field]
		check(field, raw, exists)
	}
	if secret, ok := s.Request["secret"].(map[string]any); ok {
		raw, exists := secret["name"]
		check("secret.name", raw, exists)
	}
	switch s.method.Name() {
	case "CreateSecret":
		check("parent + secret_id", s.createdName(), true)
	case "ListSecrets":
		if parent, _ := s.Request["parent"].(string); parent != "projects/${PROJECT}" {
			report(s.ID, "resource", "ListSecrets parent must equal projects/${PROJECT}")
		}
	default:
		raw, exists := s.Request["parent"]
		check("parent", raw, exists)
	}
}

func (s Step) createdName() string {
	parent, _ := s.Request["parent"].(string)
	id, ok := s.Request["secret_id"]
	if !ok {
		id = s.Request["secretId"]
	}
	secretID, _ := id.(string)
	return parent + "/secrets/" + secretID
}

func (s Scenario) checkCleanup(service string, report func(string, string, string)) {
	deletes := make(map[string]bool)
	for _, step := range s.Cleanup {
		if step.RPC == service+"/DeleteSecret" {
			if name, ok := step.Request["name"].(string); ok {
				deletes[name] = true
			}
		}
	}
	for _, step := range s.Steps {
		if step.RPC == service+"/CreateSecret" && !deletes[step.createdName()] {
			report(step.ID, "cleanup", "CreateSecret requires a matching DeleteSecret in cleanup")
		}
	}
}
