// Package harness defines the pseudo-RPCs and the delivery receiver address
// that corpus scenarios use to observe outbound HTTP deliveries.
package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	// Service is the name of the pseudo-service, which no gateway policy allows.
	Service = "harness"
	// Sleep and AwaitDeliveries are the pseudo-RPCs that scenario steps may use.
	Sleep           = Service + "/Sleep"
	AwaitDeliveries = Service + "/AwaitDeliveries"

	// ReceiverVariable is the scenario form of a run's receiver address.
	ReceiverVariable = "${RECEIVER}"
	// ExampleReceiverBase replaces the receiver in checks and replay. The
	// .invalid domain never resolves.
	ExampleReceiverBase = "https://receiver.invalid"

	MaxSleep      = 10 * time.Second
	MaxAwait      = 30 * time.Second
	MaxNowOffset  = 10 * time.Second
	MaxDeliveries = 20
)

// ScriptPattern matches the script segment of a receiver URL, 1 to 10 statuses.
// It follows receiver/src/rules.ts, and the gateway policy repeats it.
const ScriptPattern = `(?:200|404|429|500|503)(?:\.(?:200|404|429|500|503)){0,9}`

// MessagePackage holds the messages of the pseudo-RPCs.
const MessagePackage = "factory.harness.v1"

// The gateway answers these calls itself. ReadLog fetches and DeleteLog deletes
// the receiver's log for the gateway's run and the key in the request. A scenario
// cannot name them, and they spend no budget.
const (
	ReceiverLogService = MessagePackage + ".ReceiverLog"
	ReadLog            = "/" + ReceiverLogService + "/Read"
	DeleteLog          = "/" + ReceiverLogService + "/Delete"
)

func init() {
	str, i32, raw, msg := descriptorpb.FieldDescriptorProto_TYPE_STRING, descriptorpb.FieldDescriptorProto_TYPE_INT32,
		descriptorpb.FieldDescriptorProto_TYPE_BYTES, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
	one, many := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL, descriptorpb.FieldDescriptorProto_LABEL_REPEATED
	type field struct {
		name     string
		kind     descriptorpb.FieldDescriptorProto_Type
		label    descriptorpb.FieldDescriptorProto_Label
		typeName string
	}
	const duration = ".google.protobuf.Duration"
	message := func(name string, fields ...field) *descriptorpb.DescriptorProto {
		out := &descriptorpb.DescriptorProto{Name: proto.String(name)}
		for i, f := range fields {
			d := &descriptorpb.FieldDescriptorProto{
				Name: proto.String(f.name), Number: proto.Int32(int32(i + 1)), Type: f.kind.Enum(), Label: f.label.Enum(),
			}
			if f.typeName != "" {
				d.TypeName = proto.String(f.typeName)
			}
			out.Field = append(out.Field, d)
		}
		return out
	}
	const local = "." + MessagePackage + "."
	register(&descriptorpb.FileDescriptorProto{
		Name: proto.String("factory/harness/v1/messages.proto"), Package: proto.String(MessagePackage), Syntax: proto.String("proto3"),
		Dependency: []string{durationpb.File_google_protobuf_duration_proto.Path()},
		MessageType: []*descriptorpb.DescriptorProto{
			message("SleepRequest", field{"duration", msg, one, duration}),
			message("SleepResponse"),
			message("AwaitDeliveriesRequest", field{"count", i32, one, ""}, field{"max_wait", msg, one, duration}),
			message("AwaitDeliveriesResponse", field{"deliveries", msg, many, local + "Delivery"}),
			message("Delivery", field{"label", str, one, ""}, field{"attempt", i32, one, ""}, field{"method", str, one, ""},
				field{"body", raw, one, ""}, field{"headers", msg, one, local + "DeliveryHeaders"}),
			// Names holds every logged header name. The other fields hold the
			// compared values; generated_task_name is set instead of task_name
			// when the service chose the task ID.
			message("DeliveryHeaders", field{"names", str, many, ""}, field{"content_type", str, one, ""}, field{"user_agent", str, one, ""},
				field{"queue_name", str, one, ""}, field{"task_name", str, one, ""}, field{"generated_task_name", str, one, ""},
				field{"task_retry_count", str, one, ""}, field{"task_execution_count", str, one, ""}),
			// Address is the expansion of ${RECEIVER} for the key.
			message("ReadLogResponse", field{"address", str, one, ""}, field{"log", raw, one, ""}),
		},
	})
	method := func(name string) *descriptorpb.MethodDescriptorProto {
		return &descriptorpb.MethodDescriptorProto{
			Name: proto.String(name), InputType: proto.String(local + name + "Request"), OutputType: proto.String(local + name + "Response"),
		}
	}
	// Without a package, the scenario form of a method is harness/<Method>.
	register(&descriptorpb.FileDescriptorProto{
		Name: proto.String("factory/harness/service.proto"), Syntax: proto.String("proto3"),
		Dependency: []string{"factory/harness/v1/messages.proto"},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String(Service), Method: []*descriptorpb.MethodDescriptorProto{method("Sleep"), method("AwaitDeliveries")},
		}},
	})
}

func register(file *descriptorpb.FileDescriptorProto) {
	descriptor, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err == nil {
		err = protoregistry.GlobalFiles.RegisterFile(descriptor)
	}
	if err != nil {
		panic("register harness descriptors: " + err.Error())
	}
}

// IsStep reports whether rpc is handled by the harness and not by a service.
func IsStep(rpc string) bool { return strings.HasPrefix(rpc, Service+"/") }

// Duration reads a google.protobuf.Duration field of a harness request.
func Duration(request proto.Message, name protoreflect.Name) (time.Duration, bool) {
	m := request.ProtoReflect()
	field := m.Descriptor().Fields().ByName(name)
	if field == nil || !m.Has(field) {
		return 0, false
	}
	value := m.Get(field).Message()
	fields := value.Descriptor().Fields()
	d := &durationpb.Duration{
		Seconds: value.Get(fields.ByName("seconds")).Int(), Nanos: int32(value.Get(fields.ByName("nanos")).Int()),
	}
	return d.AsDuration(), d.IsValid()
}

// Count reads the count of an AwaitDeliveries request.
func Count(request proto.Message) int {
	m := request.ProtoReflect()
	field := m.Descriptor().Fields().ByName("count")
	if field == nil {
		return 0
	}
	return int(m.Get(field).Int())
}

// CheckRequest validates the limits of a harness request.
func CheckRequest(rpc string, request proto.Message) error {
	switch rpc {
	case Sleep:
		if d, ok := Duration(request, "duration"); !ok || d <= 0 || d > MaxSleep {
			return errors.New("duration must be above 0s and at most 10s")
		}
	case AwaitDeliveries:
		if n := Count(request); n < 1 || n > MaxDeliveries {
			return errors.New("count must be from 1 to 20")
		}
		if d, ok := Duration(request, "max_wait"); !ok || d <= 0 || d > MaxAwait {
			return errors.New("max_wait must be above 0s and at most 30s")
		}
	default:
		return errors.New("unknown harness RPC")
	}
	return nil
}

// NowOffset parses the NOW+<duration> template variable.
func NowOffset(variable string) (time.Duration, bool) {
	raw, ok := strings.CutPrefix(variable, "NOW+")
	if !ok {
		return 0, false
	}
	d, err := time.ParseDuration(raw)
	return d, err == nil && d >= 0 && d <= MaxNowOffset
}

var receiverHost = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseReceiverBase returns the canonical https://<host> form of a receiver
// address. The error does not include the address.
func ParseReceiverBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		strings.ContainsAny(raw, "?#") || len(u.Host) > 253 || !receiverHost.MatchString(strings.ToLower(u.Host)) {
		return "", errors.New("the receiver URL must be https://<host> without a port, path, query or user information")
	}
	return "https://" + strings.ToLower(u.Host), nil
}

// KeyHash returns the address segment that a read key belongs to.
func KeyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// ReceiverAddress returns the expansion of ${RECEIVER}.
func ReceiverAddress(base, run, hash string) string {
	return base + "/r/" + run + "/" + hash
}

// LogPath returns the read-back path of a run's log.
func LogPath(run, hash string) string { return "/log/" + run + "/" + hash }

var readKey = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidKey reports whether key has the form of a read key.
func ValidKey(key string) bool { return readKey.MatchString(key) }

// NewMessage returns an empty dynamic message of this package.
func NewMessage(name protoreflect.Name) *dynamicpb.Message {
	descriptor, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(MessagePackage).Append(name))
	if err != nil {
		panic("harness message " + string(name) + " is not registered")
	}
	return dynamicpb.NewMessage(descriptor.(protoreflect.MessageDescriptor))
}

// Set assigns a field of a harness message.
func Set(message protoreflect.Message, field protoreflect.Name, value any) {
	message.Set(message.Descriptor().Fields().ByName(field), protoreflect.ValueOf(value))
}
