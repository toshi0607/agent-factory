// Package extpolicy decides which external gRPC requests may be forwarded.
package extpolicy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	_ "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb" // Register service descriptors.
	_ "cloud.google.com/go/pubsub/v2/apiv1/pubsubpb"
	_ "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/policy"
)

// Resolver looks up protobuf descriptors by their fully qualified names.
type Resolver interface {
	FindDescriptorByName(protoreflect.FullName) (protoreflect.Descriptor, error)
}

// Engine is an immutable, compiled policy and can be used concurrently.
type Engine struct {
	methods map[string]method
	lists   map[string][]string
}

type method struct {
	service, name, category, upstream string
	input                             protoreflect.MessageType
	fields                            fieldSet
	conditionFields                   map[string]bool
	resources                         []resourceRule
	conditions                        []expression
	routing                           []routingParam
}

type expression struct {
	id      string
	program cel.Program
}

type resourceRule struct {
	expression
	pattern string
}

const evaluationCostLimit = 10_000

// Load validates the external section and compiles the rules against protobuf input types.
func Load(p policy.Policy, files Resolver) (*Engine, error) {
	if err := p.External.Validate(); err != nil {
		return nil, err
	}
	e := &Engine{methods: make(map[string]method)}
	if p.External == nil {
		return e, nil
	}

	e.lists = make(map[string][]string, len(p.External.Lists))
	conditionVars := []cel.EnvOption{
		cel.Variable("project", cel.StringType), cel.Variable("run", cel.StringType),
		cel.Variable("receiver", cel.StringType), cel.Variable("now", cel.TimestampType),
	}
	for _, name := range slices.Sorted(maps.Keys(p.External.Lists)) {
		e.lists[name] = slices.Clone(p.External.Lists[name])
		conditionVars = append(conditionVars, cel.Variable(name, cel.ListType(cel.StringType)))
	}
	for _, service := range slices.Sorted(maps.Keys(p.External.Services)) {
		spec := p.External.Services[service]
		if files == nil {
			return nil, fmt.Errorf("external service %q requires a descriptor resolver", service)
		}
		descriptor, err := files.FindDescriptorByName(protoreflect.FullName(service))
		sd, ok := descriptor.(protoreflect.ServiceDescriptor)
		if err != nil || !ok || sd.FullName() != protoreflect.FullName(service) {
			return nil, fmt.Errorf("external service %q is unknown", service)
		}
		for _, name := range slices.Sorted(maps.Keys(spec.Methods)) {
			md := sd.Methods().ByName(protoreflect.Name(name))
			if md == nil {
				return nil, fmt.Errorf("external service %q method %q is unknown", service, name)
			}
			if md.IsStreamingClient() || md.IsStreamingServer() {
				return nil, fmt.Errorf("external service %q method %q uses streaming", service, name)
			}
			m, err := loadMethod(md.Input(), spec.Methods[name], p.External.ResourcePatterns, conditionVars)
			if err != nil {
				return nil, fmt.Errorf("external service %q method %q: %w", service, name, err)
			}
			if m.routing, err = routingParams(md); err != nil {
				return nil, fmt.Errorf("external service %q method %q: %w", service, name, err)
			}
			m.service, m.name, m.upstream = service, name, spec.Upstream
			e.methods["/"+service+"/"+name] = m
		}
	}
	return e, nil
}

func loadMethod(input protoreflect.MessageDescriptor, spec policy.ExternalMethod, patterns map[string]string, conditionVars []cel.EnvOption) (method, error) {
	m := method{input: dynamicpb.NewMessageType(input), category: spec.Category, fields: make(fieldSet, len(spec.Fields))}
	descriptors := make([]protoreflect.FieldDescriptor, len(spec.Fields))
	for i, entry := range spec.Fields {
		path, wildcard := strings.CutSuffix(entry, ".*")
		field := resolveFieldPath(input, path)
		if field == nil {
			return method{}, fmt.Errorf("field %q does not resolve to a protobuf field", entry)
		}
		if wildcard && nestedMessage(field) == nil {
			return method{}, fmt.Errorf("field %q requires a message for its wildcard", entry)
		}
		descriptors[i] = field
		m.fields[entry] = true
	}
	resourcesEnv, err := cel.NewEnv(
		cel.Types(m.input.New().Interface()),
		cel.Variable("request", cel.ObjectType(string(input.FullName()))),
		cel.EnableMacroCallTracking(),
	)
	if err != nil {
		return method{}, fmt.Errorf("resource environment: %w", err)
	}
	conditionsEnv, err := resourcesEnv.Extend(conditionVars...)
	if err != nil {
		return method{}, fmt.Errorf("condition environment: %w", err)
	}

	covered := make(map[string]bool)
	requestScope := map[string]string{"request": "request"}
	for _, rule := range spec.Resources {
		program, tree, err := compile(resourcesEnv, rule.Expr, cel.StringType, cel.ListType(cel.StringType))
		if err != nil {
			return method{}, fmt.Errorf("resource rule %q: %w", rule.ID, err)
		}
		referenced := make(map[string]bool)
		markRequestFields(tree.NativeRep(), tree.NativeRep().Expr(), requestScope, referenced)
		for _, path := range slices.Sorted(maps.Keys(referenced)) {
			if resolveFieldPath(input, path) == nil {
				return method{}, fmt.Errorf("resource rule %q references unknown field %q", rule.ID, path)
			}
			if !m.fields.allows(path) {
				return method{}, fmt.Errorf("resource rule %q references field %q outside fields", rule.ID, path)
			}
		}
		maps.Copy(covered, referenced)
		m.resources = append(m.resources, resourceRule{expression{rule.ID, program}, patterns[rule.Pattern]})
	}
	m.conditionFields = make(map[string]bool)
	for _, rule := range spec.Conditions {
		program, tree, err := compile(conditionsEnv, rule.Expr, cel.BoolType)
		if err != nil {
			return method{}, fmt.Errorf("condition rule %q: %w", rule.ID, err)
		}
		m.conditions = append(m.conditions, expression{rule.ID, program})
		markRequestFields(tree.NativeRep(), tree.NativeRep().Expr(), requestScope, m.conditionFields)
	}
	maps.Copy(covered, m.conditionFields)
	maxCoveredLen := 0
	for path := range covered {
		maxCoveredLen = max(maxCoveredLen, len(path))
	}
	for i, entry := range spec.Fields {
		path, wildcard := strings.CutSuffix(entry, ".*")
		field := descriptors[i]
		if err := verifyReferenceCoverage(field, path, covered); err != nil {
			return method{}, err
		}
		if wildcard {
			if err := verifyWildcardCoverage(nestedMessage(field), path+".", covered, maxCoveredLen, make(map[protoreflect.FullName]bool)); err != nil {
				return method{}, err
			}
		}
	}
	return m, nil
}

func compile(env *cel.Env, source string, resultTypes ...*cel.Type) (cel.Program, *cel.Ast, error) {
	tree, issues := env.Compile(source)
	if err := issues.Err(); err != nil {
		return nil, nil, err
	}
	if !slices.ContainsFunc(resultTypes, tree.OutputType().IsExactType) {
		return nil, nil, fmt.Errorf("expected result type %v, got %s", resultTypes, tree.OutputType())
	}
	program, err := env.Program(tree, cel.CostLimit(evaluationCostLimit))
	return program, tree, err
}

// Category returns the budget category of an allowed method.
func (e *Engine) Category(fullMethod string) (string, bool) {
	m, ok := e.methods[fullMethod]
	return m.category, ok
}

// Categories returns the sorted budget categories of a service's allowed methods.
func (e *Engine) Categories(service string) []string {
	seen := make(map[string]bool)
	for _, m := range e.methods {
		if m.service == service {
			seen[m.category] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// FieldAllowed reports whether the method's field list allows a request field path.
func (e *Engine) FieldAllowed(fullMethod, path string) bool {
	m, ok := e.methods[fullMethod]
	return ok && m.fields.allows(path)
}

// ConditionField reports whether a condition reads the request field path,
// one of its ancestors, or one of its descendants.
func (e *Engine) ConditionField(fullMethod, path string) bool {
	m, ok := e.methods[fullMethod]
	if !ok {
		return true
	}
	for referenced := range m.conditionFields {
		if referenced == path || strings.HasPrefix(referenced, path+".") || strings.HasPrefix(path, referenced+".") ||
			strings.HasSuffix(referenced, ".*") {
			return true
		}
	}
	return false
}
