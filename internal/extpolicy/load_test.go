package extpolicy_test

import (
	"slices"
	"strings"
	"testing"

	"cloud.google.com/go/iam/apiv1/iampb"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
)

func TestLoadRejectsInvalidMethods(t *testing.T) {
	for _, tt := range []struct {
		name, service, method, resourceExpr, conditionExpr, want string
		forbidden                                                []string
	}{
		{name: "unknown service", service: "example.cloud.Unknown", method: "GetSecret", want: "unknown"},
		{name: "message used as service", service: "google.cloud.secretmanager.v1.GetSecretRequest", method: "GetSecret", want: "unknown"},
		{name: "unknown method", service: sm, method: "Unknown", want: "unknown"},
		{name: "streaming client", service: "example.gateway.TestService", method: "Upload", want: "streaming"},
		{name: "streaming server", service: "example.gateway.TestService", method: "Download", want: "streaming"},
		{name: "invalid CEL", service: sm, method: "GetSecret", resourceExpr: "request.", want: "resource rule \"target\""},
		{name: "incorrect request type", service: sm, method: "GetSecret", resourceExpr: "request.parent", want: "resource rule \"target\""},
		{name: "resource cannot use runtime variables", service: sm, method: "GetSecret", resourceExpr: "request.name + run", want: "resource rule \"target\""},
		{name: "wrong resource type", service: sm, method: "GetSecret", resourceExpr: "request.name.size()", want: "expected result type"},
		{name: "wrong list element type", service: sm, method: "GetSecret", resourceExpr: "[request.name.size()]", want: "expected result type"},
		{name: "wrong condition type", service: sm, method: "GetSecret", conditionExpr: "request.name", want: "condition rule \"check\""},
		{name: "dynamic condition type", service: sm, method: "GetSecret", conditionExpr: "dyn(request.name)", want: "expected result type [bool], got dyn"},
		{name: "unknown condition variable", service: sm, method: "GetSecret", conditionExpr: "request.name in missing", want: "condition rule \"check\""},
		{name: "missing reference", service: sm, method: "GetSecret", resourceExpr: "\"request.name\"", want: "reference field \"name\""},
		{name: "condition cannot cover reference", service: sm, method: "GetSecret", resourceExpr: "\"constant\"", conditionExpr: "has(request.name)", want: "reference field \"name\""},
		{name: "shadowed request cannot cover reference", service: sm, method: "GetSecret", resourceExpr: "[google.cloud.secretmanager.v1.GetSecretRequest{name: \"fake\"}].map(request, request.name)", want: "reference field \"name\""},
		{name: "forbidden field typo", service: sm, method: "GetSecret", forbidden: []string{"naem"}, want: "forbidden field \"naem\""},
		{name: "forbidden path through scalar", service: sm, method: "GetSecret", forbidden: []string{"name.inner"}, want: "forbidden field \"name.inner\""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := example(t)
			spec := policy.ExternalMethod{Category: "test", ForbiddenFields: tt.forbidden}
			source := tt.resourceExpr
			if source == "" {
				source = "request.name"
			}
			spec.Resources = []policy.ExternalResource{{ID: "target", Expr: source, Pattern: "secret"}}
			if tt.conditionExpr != "" {
				spec.Conditions = []policy.ExternalCondition{{ID: "check", Expr: tt.conditionExpr}}
			}
			setOnlyMethod(p, tt.service, tt.method, spec)
			var files extpolicy.Resolver = protoregistry.GlobalFiles
			if tt.service == "example.gateway.TestService" {
				files, _ = testDescriptors(t)
			}
			_, err := extpolicy.Load(p, files)
			if err == nil || !strings.Contains(err.Error(), tt.service) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load = %v, want error for %s containing %q", err, tt.service, tt.want)
			}
			if tt.name != "unknown service" && tt.name != "message used as service" && !strings.Contains(err.Error(), tt.method) {
				t.Fatalf("Load = %v, want method %q", err, tt.method)
			}
		})
	}
}

func TestCELRuntime(t *testing.T) {
	for _, tt := range []struct {
		name, resourceExpr, conditionExpr, rule string
		audit                                   []string
	}{
		{"runtime variables", "request.parent", `request.parent == "projects/" + project && run == "runabc"`, "", []string{project}},
		{"resource evaluation error", "request.parent + string(1 / request.page_size)", "false", "resource:parent", nil},
		{"condition evaluation error", "request.parent", "1 / request.page_size == 1", "condition:check", []string{project}},
		{"resources list accepted", "[request.parent, request.parent]", "true", "", []string{project, project}},
		{"resources list empty element", `[request.parent, ""]`, "true", "resource:parent", []string{project, ""}},
		{"resources list mismatched element", `[request.parent, "projects/other-project"]`, "true", "resource:parent", []string{project, "projects/other-project"}},
		{"resources list stops at mismatch", `[request.parent, "projects/other-project", request.parent]`, "true", "resource:parent", []string{project, "projects/other-project"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := example(t)
			setOnlyMethod(p, sm, "ListSecrets", policy.ExternalMethod{
				Category:   "test",
				Resources:  []policy.ExternalResource{{ID: "parent", Expr: tt.resourceExpr, Pattern: "project"}},
				Conditions: []policy.ExternalCondition{{ID: "check", Expr: tt.conditionExpr}},
			})
			engine := load(t, p)
			d := engine.Decide(runtime, "/"+sm+"/ListSecrets", wire(t, &secretmanagerpb.ListSecretsRequest{Parent: project}))
			assertRule(t, d, tt.rule)
			if !slices.Equal(d.Resources, tt.audit) {
				t.Fatalf("Resources = %q, want %q", d.Resources, tt.audit)
			}
		})
	}
}

func TestCELEvaluationCost(t *testing.T) {
	engine := load(t, example(t))
	binding := &iampb.Binding{Role: iamRole, Members: []string{"serviceAccount:" + member}}
	for _, tt := range []struct {
		name, rule string
		count      int
	}{
		{"within limit", "", 5},
		{"over limit", "condition:iam-roles", 10_000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bindings := make([]*iampb.Binding, tt.count)
			for i := range bindings {
				bindings[i] = binding
			}
			req := &iampb.SetIamPolicyRequest{Resource: secret, Policy: &iampb.Policy{Bindings: bindings}}
			assertRule(t, engine.Decide(runtime, "/"+sm+"/SetIamPolicy", wire(t, req)), tt.rule)
		})
	}
}

func TestAnnotatedMapReferenceAndUnknownFields(t *testing.T) {
	files, input := testDescriptors(t)
	const (
		service = "example.gateway.TestService"
		method  = "/" + service + "/Write"
	)
	fields := input.Fields()
	entryField := fields.ByName("entries")
	known := dynamicpb.NewMessage(entryField.MapValue().Message())
	known.Set(known.Descriptor().Fields().ByName("ref"), protoreflect.ValueOfString(secret))
	bad := proto.CloneOf(known)
	bad.Set(bad.Descriptor().Fields().ByName("ref"), protoreflect.ValueOfString(project+"/secrets/outside"))
	unknown := proto.CloneOf(known)
	unknown.SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 999, protowire.VarintType), 1))

	for _, tt := range []struct {
		name, source, wantError, wantRule string
		forbidden                         []string
		entry                             *dynamicpb.Message
	}{
		{name: "missing annotation coverage", wantError: "entries.ref"},
		{name: "all targets accepted", source: "request.entries.map(k, request.entries[k].ref)", entry: known},
		{name: "other target refused", source: "request.entries.map(k, request.entries[k].ref)", entry: bad, wantRule: "resource:targets"},
		{name: "forbidden target", forbidden: []string{"entries.ref"}, entry: known, wantRule: "forbidden-field:entries.ref"},
		{name: "absent target", forbidden: []string{"entries.ref"}},
		{name: "unknown before forbidden in map value", forbidden: []string{"entries.ref"}, entry: unknown, wantRule: "unknown-field"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := example(t)
			spec := policy.ExternalMethod{Category: "test", ForbiddenFields: tt.forbidden}
			if tt.source != "" {
				spec.Resources = []policy.ExternalResource{{ID: "targets", Expr: tt.source, Pattern: "secret"}}
			}
			setOnlyMethod(p, service, "Write", spec)
			engine, err := extpolicy.Load(p, files)
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("Load = %v, want %q", err, tt.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			req := dynamicpb.NewMessage(input)
			if tt.entry != nil {
				entries := req.Mutable(entryField).Map()
				entries.Set(protoreflect.ValueOfString("first").MapKey(), protoreflect.ValueOfMessage(known))
				entries.Set(protoreflect.ValueOfString("second").MapKey(), protoreflect.ValueOfMessage(tt.entry))
			}
			assertRule(t, engine.Decide(runtime, method, wire(t, req)), tt.wantRule)
		})
	}
}

func setOnlyMethod(p policy.Policy, service, method string, spec policy.ExternalMethod) {
	p.External.Services = map[string]policy.ExternalService{
		service: {Upstream: "example.googleapis.com:443", Methods: map[string]policy.ExternalMethod{method: spec}},
	}
	p.External.Budgets = policy.ExternalBudgets{MonthlyCalls: policy.CallLimits{"test": 1}, JobCalls: policy.CallLimits{"test": 1}}
}

func testDescriptors(t *testing.T) (*protoregistry.Files, protoreflect.MessageDescriptor) {
	t.Helper()
	field := func(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: new(name), Number: new(number), Type: new(kind)}
	}
	ref := field("ref", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING)
	ref.Options = &descriptorpb.FieldOptions{}
	proto.SetExtension(ref.Options, annotations.E_ResourceReference, &annotations.ResourceReference{Type: "example.googleapis.com/Target"})
	value := field("value", 2, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE)
	value.TypeName = new(".example.gateway.Target")
	entries := field("entries", 1, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE)
	entries.Label = new(descriptorpb.FieldDescriptorProto_LABEL_REPEATED)
	entries.TypeName = new(".example.gateway.Request.EntriesEntry")
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:       new("example/gateway/test.proto"),
		Package:    new("example.gateway"),
		Syntax:     new("proto3"),
		Dependency: []string{annotations.File_google_api_resource_proto.Path()},
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: new("Target"), Field: []*descriptorpb.FieldDescriptorProto{ref}},
			{
				Name:  new("Request"),
				Field: []*descriptorpb.FieldDescriptorProto{entries},
				NestedType: []*descriptorpb.DescriptorProto{{
					Name:    new("EntriesEntry"),
					Options: &descriptorpb.MessageOptions{MapEntry: new(true)},
					Field:   []*descriptorpb.FieldDescriptorProto{field("key", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING), value},
				}},
			},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: new("TestService"),
			Method: []*descriptorpb.MethodDescriptorProto{
				{Name: new("Write"), InputType: new(".example.gateway.Request"), OutputType: new(".example.gateway.Target")},
				{Name: new("Upload"), InputType: new(".example.gateway.Request"), OutputType: new(".example.gateway.Target"), ClientStreaming: new(true)},
				{Name: new("Download"), InputType: new(".example.gateway.Request"), OutputType: new(".example.gateway.Target"), ServerStreaming: new(true)},
			},
		}},
	}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	files := new(protoregistry.Files)
	if err := files.RegisterFile(fd); err != nil {
		t.Fatal(err)
	}
	return files, fd.Messages().ByName("Request")
}
