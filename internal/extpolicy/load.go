// Package extpolicy decides which external gRPC requests may be forwarded.
package extpolicy

import (
	"fmt"
	"maps"
	"slices"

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
	forbidden                         []forbiddenField
	resources                         []resourceRule
	conditions                        []expression
}

type expression struct {
	id      string
	program cel.Program
}

type resourceRule struct {
	expression
	pattern string
}

type forbiddenField struct {
	path   string
	fields []protoreflect.FieldDescriptor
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
	conditionVars := []cel.EnvOption{cel.Variable("project", cel.StringType), cel.Variable("run", cel.StringType)}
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
			m.service, m.name, m.upstream = service, name, spec.Upstream
			e.methods["/"+service+"/"+name] = m
		}
	}
	return e, nil
}

func loadMethod(input protoreflect.MessageDescriptor, spec policy.ExternalMethod, patterns map[string]string, conditionVars []cel.EnvOption) (method, error) {
	m := method{input: dynamicpb.NewMessageType(input), category: spec.Category}
	resourcesEnv, err := cel.NewEnv(cel.Types(m.input.New().Interface()), cel.Variable("request", cel.ObjectType(string(input.FullName()))))
	if err != nil {
		return method{}, fmt.Errorf("resource environment: %w", err)
	}
	conditionsEnv, err := resourcesEnv.Extend(conditionVars...)
	if err != nil {
		return method{}, fmt.Errorf("condition environment: %w", err)
	}

	covered := make(map[string]bool)
	for _, path := range spec.ForbiddenFields {
		fields, err := resolveFieldPath(input, path)
		if err != nil {
			return method{}, err
		}
		m.forbidden = append(m.forbidden, forbiddenField{path: path, fields: fields})
		covered[path] = true
	}
	for _, rule := range spec.Resources {
		program, tree, err := compile(resourcesEnv, rule.Expr, cel.StringType, cel.ListType(cel.StringType))
		if err != nil {
			return method{}, fmt.Errorf("resource rule %q: %w", rule.ID, err)
		}
		m.resources = append(m.resources, resourceRule{expression{rule.ID, program}, patterns[rule.Pattern]})
		markRequestFields(tree.NativeRep(), tree.NativeRep().Expr(), map[string]string{"request": "request"}, covered)
	}
	if err := verifyReferenceCoverage(input, covered); err != nil {
		return method{}, err
	}
	for _, rule := range spec.Conditions {
		program, _, err := compile(conditionsEnv, rule.Expr, cel.BoolType)
		if err != nil {
			return method{}, fmt.Errorf("condition rule %q: %w", rule.ID, err)
		}
		m.conditions = append(m.conditions, expression{rule.ID, program})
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
