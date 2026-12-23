package policy

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type External struct {
	StopAfterDenials DenialLimit                `yaml:"stop_after_denials"`
	ResourcePatterns map[string]string          `yaml:"resource_patterns"`
	Lists            map[string][]string        `yaml:"lists"`
	Budgets          ExternalBudgets            `yaml:"budgets"`
	Services         map[string]ExternalService `yaml:"services"`
}

type DenialLimit int

func (limit *DenialLimit) UnmarshalYAML(node *yaml.Node) error {
	var count int
	if node.ShortTag() != "!!int" || node.Decode(&count) != nil || count < 1 {
		return fmt.Errorf("line %d: external.stop_after_denials must be a positive integer", node.Line)
	}
	*limit = DenialLimit(count)
	return nil
}

type ExternalBudgets struct {
	MonthlyCalls   CallLimits `yaml:"monthly_calls"`
	JobCalls       CallLimits `yaml:"job_calls"`
	RecordJobCalls CallLimits `yaml:"record_job_calls"`
}

type CallLimits map[string]int

// UnmarshalYAML requires integer scalars. Decoding directly into int also accepts floats.
func (limits *CallLimits) UnmarshalYAML(node *yaml.Node) error {
	var values map[string]yaml.Node
	if err := node.Decode(&values); err != nil {
		return err
	}
	result := make(CallLimits, len(values))
	for category, value := range values {
		var count int
		if value.ShortTag() != "!!int" || value.Decode(&count) != nil || count <= 0 {
			return fmt.Errorf("line %d: external budget for %q must be a positive integer", value.Line, category)
		}
		result[category] = count
	}
	*limits = result
	return nil
}

type ExternalService struct {
	Upstream string                    `yaml:"upstream"`
	Methods  map[string]ExternalMethod `yaml:"methods"`
}

type ExternalMethod struct {
	Category   string              `yaml:"category"`
	Fields     []string            `yaml:"fields"`
	Resources  []ExternalResource  `yaml:"resources"`
	Conditions []ExternalCondition `yaml:"conditions"`
}

type ExternalResource struct {
	ID      string `yaml:"id"`
	Expr    string `yaml:"expr"`
	Pattern string `yaml:"pattern"`
}

type ExternalCondition struct {
	ID   string `yaml:"id"`
	Expr string `yaml:"expr"`
}

// reservedVariables are the CEL variables that the policy engine defines.
var reservedVariables = []string{"request", "project", "run", "receiver", "now"}

var (
	identifier      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	fieldPath       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*(\.\*)?$`)
	resourceSegment = regexp.MustCompile(`^(?:[A-Za-z0-9_.~-]|\{project\}|\{run\}|\*)+$`)
)

// Validate checks the external policy syntax without loading protobuf descriptors.
func (p *External) Validate() error {
	if p == nil {
		return nil
	}
	if p.StopAfterDenials < 1 {
		return fmt.Errorf("external.stop_after_denials must be a positive integer")
	}
	for name, pattern := range p.ResourcePatterns {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("external resource pattern requires a name")
		}
		for segment := range strings.SplitSeq(pattern, "/") {
			if segment == "." || segment == ".." || !resourceSegment.MatchString(segment) || strings.Count(segment, "*") > 1 {
				return fmt.Errorf("external resource pattern %q has an invalid shape", name)
			}
		}
	}
	for name := range p.Lists {
		if !identifier.MatchString(name) || slices.Contains(reservedVariables, name) {
			return fmt.Errorf("external list %q has an invalid or reserved CEL variable name", name)
		}
	}

	categories := make(map[string]bool)
	for name, service := range p.Services {
		host, _, err := net.SplitHostPort(service.Upstream)
		if err != nil || !validHost(host) || !strings.HasSuffix(host, ".googleapis.com") || service.Upstream != host+":443" {
			return fmt.Errorf("external service %q upstream must be a .googleapis.com hostname on port 443", name)
		}
		for method, rules := range service.Methods {
			if p.Budgets.MonthlyCalls[rules.Category] <= 0 || p.Budgets.JobCalls[rules.Category] <= 0 {
				return fmt.Errorf("external service %q method %q category %q requires positive monthly_calls and job_calls", name, method, rules.Category)
			}
			categories[rules.Category] = true
			if err := p.validateMethod(rules); err != nil {
				return fmt.Errorf("external service %q method %q: %w", name, method, err)
			}
		}
	}
	for category, monthly := range p.Budgets.MonthlyCalls {
		job := p.Budgets.JobCalls[category]
		if strings.TrimSpace(category) == "" || !categories[category] || monthly <= 0 || job <= 0 || job > monthly {
			return fmt.Errorf("external budget %q must be used by a method and have positive job_calls <= monthly_calls", category)
		}
	}
	for category := range p.Budgets.JobCalls {
		if !categories[category] {
			return fmt.Errorf("external job_calls budget %q must be used by a method", category)
		}
	}
	for category, count := range p.Budgets.RecordJobCalls {
		if count <= 0 || count > p.Budgets.MonthlyCalls[category] {
			return fmt.Errorf("external budget %q must have positive record_job_calls <= monthly_calls", category)
		}
	}
	return nil
}

func (p *External) validateMethod(method ExternalMethod) error {
	if len(method.Resources) == 0 {
		return fmt.Errorf("at least one resource rule is required")
	}
	ids := make(map[string]bool)
	checkRule := func(id, expr string) error {
		if strings.TrimSpace(id) == "" || ids[id] || strings.TrimSpace(expr) == "" {
			return fmt.Errorf("rule %q requires a unique id and a non-empty expr", id)
		}
		ids[id] = true
		return nil
	}
	for _, rule := range method.Resources {
		if err := checkRule(rule.ID, rule.Expr); err != nil {
			return err
		}
		if _, ok := p.ResourcePatterns[rule.Pattern]; !ok {
			return fmt.Errorf("resource rule %q references unknown pattern %q", rule.ID, rule.Pattern)
		}
	}
	for _, rule := range method.Conditions {
		if err := checkRule(rule.ID, rule.Expr); err != nil {
			return err
		}
	}
	fields := make(map[string]bool)
	for _, path := range method.Fields {
		if !fieldPath.MatchString(path) || fields[path] {
			return fmt.Errorf("field %q must be a unique protobuf field path", path)
		}
		fields[path] = true
	}
	return nil
}
