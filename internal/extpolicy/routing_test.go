package extpolicy

import (
	"maps"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/policy"
)

// The expected keys match the generated Go clients of both services.
func TestPolicyRoutingParams(t *testing.T) {
	want := map[string]string{}
	for service, methods := range map[string]map[string]string{
		"google.cloud.tasks.v2.CloudTasks": {
			"parent":     "ListQueues CreateQueue ListTasks CreateTask",
			"queue.name": "UpdateQueue",
			"name":       "GetQueue DeleteQueue PurgeQueue PauseQueue ResumeQueue GetTask RunTask DeleteTask",
			"resource":   "GetIamPolicy SetIamPolicy TestIamPermissions",
		},
		"google.cloud.secretmanager.v1.SecretManagerService": {
			"parent":      "ListSecrets CreateSecret AddSecretVersion ListSecretVersions",
			"secret.name": "UpdateSecret",
			"name": "GetSecret DeleteSecret GetSecretVersion AccessSecretVersion DisableSecretVersion " +
				"EnableSecretVersion DestroySecretVersion",
			"resource": "GetIamPolicy SetIamPolicy TestIamPermissions",
		},
	} {
		for key, names := range methods {
			for _, name := range strings.Fields(names) {
				want["/"+service+"/"+name] = key
			}
		}
	}
	p, err := policy.Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Load(p, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for name, m := range engine.methods {
		var keys []string
		for _, param := range m.routing {
			keys = append(keys, param.key)
		}
		got[name] = strings.Join(keys, "&")
	}
	if !maps.Equal(got, want) {
		t.Fatalf("routing keys = %v, want %v", got, want)
	}
}

func TestRoutingParams(t *testing.T) {
	get := func(path string, more ...*annotations.HttpRule) *annotations.HttpRule {
		return &annotations.HttpRule{Pattern: &annotations.HttpRule_Get{Get: path}, AdditionalBindings: more}
	}
	for _, tc := range []struct {
		name          string
		rule          *annotations.HttpRule
		explicit      bool
		want, wantErr string
	}{
		{name: "no rule"},
		{name: "several variables", rule: get("/v1/{name=a/*}/b/{other}", get("/v2/{name}")), want: "name=a%2Fb+c%26d&other=x"},
		{name: "unknown field", rule: get("/v1/{missing}"), wantErr: `"missing"`},
		{name: "not a string", rule: get("/v1/{count}"), wantErr: `"count"`},
		{name: "repeated", rule: get("/v1/{names}"), wantErr: `"names"`},
		{name: "path through a string", rule: get("/v1/{name.id}"), wantErr: `"name.id"`},
		{name: "explicit routing", rule: get("/v1/{name}"), explicit: true, wantErr: "google.api.routing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := new(descriptorpb.MethodOptions)
			if tc.rule != nil {
				proto.SetExtension(options, annotations.E_Http, tc.rule)
			}
			if tc.explicit {
				proto.SetExtension(options, annotations.E_Routing, new(annotations.RoutingRule))
			}
			md := routingMethod(t, options)
			params, err := routingParams(md)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %s", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			msg := dynamicpb.NewMessage(md.Input())
			fields := md.Input().Fields()
			msg.Set(fields.ByName("name"), protoreflect.ValueOfString("a/b c&d"))
			msg.Set(fields.ByName("other"), protoreflect.ValueOfString("x"))
			if got := encodeRouting(params, msg); got != tc.want {
				t.Fatalf("header = %q, want %q", got, tc.want)
			}
		})
	}
}

func routingMethod(t *testing.T, options *descriptorpb.MethodOptions) protoreflect.MethodDescriptor {
	t.Helper()
	field := func(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type, label descriptorpb.FieldDescriptorProto_Label) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: new(name), Number: new(number), Type: new(kind), Label: new(label)}
	}
	const (
		text     = descriptorpb.FieldDescriptorProto_TYPE_STRING
		optional = descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL
	)
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: new("example/routing/test.proto"), Package: new("example.routing"), Syntax: new("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: new("Request"), Field: []*descriptorpb.FieldDescriptorProto{
			field("name", 1, text, optional), field("other", 2, text, optional),
			field("count", 3, descriptorpb.FieldDescriptorProto_TYPE_INT32, optional),
			field("names", 4, text, descriptorpb.FieldDescriptorProto_LABEL_REPEATED),
		}}},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: new("Service"), Method: []*descriptorpb.MethodDescriptorProto{{
			Name: new("Get"), InputType: new(".example.routing.Request"), OutputType: new(".example.routing.Request"), Options: options,
		}}}},
	}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return fd.Services().Get(0).Methods().Get(0)
}
