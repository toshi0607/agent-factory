package mutate

import (
	"slices"
	"strings"
	"unicode"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/recordservice"
)

const (
	durationType  = "google.protobuf.Duration"
	timestampType = "google.protobuf.Timestamp"
	fieldMaskType = "google.protobuf.FieldMask"
)

func behaviors(field protoreflect.FieldDescriptor) []annotations.FieldBehavior {
	value, _ := proto.GetExtension(field.Options(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
	return value
}

func hasBehavior(field protoreflect.FieldDescriptor, want annotations.FieldBehavior) bool {
	return slices.Contains(behaviors(field), want)
}

func resourceOf(message protoreflect.MessageDescriptor) *annotations.ResourceDescriptor {
	if message == nil {
		return nil
	}
	value, _ := proto.GetExtension(message.Options(), annotations.E_Resource).(*annotations.ResourceDescriptor)
	return value
}

func messageName(field protoreflect.FieldDescriptor) protoreflect.FullName {
	if field.Message() == nil {
		return ""
	}
	return field.Message().FullName()
}

// wellKnownString reports whether protojson writes the message as a JSON string.
func wellKnownString(field protoreflect.FieldDescriptor) bool {
	switch messageName(field) {
	case durationType, timestampType, fieldMaskType:
		return true
	}
	return false
}

func singular(field protoreflect.FieldDescriptor) bool { return !field.IsList() && !field.IsMap() }

func isMessage(field protoreflect.FieldDescriptor) bool {
	return field.Kind() == protoreflect.MessageKind || field.Kind() == protoreflect.GroupKind
}

// resourceName reports whether a field holds a resource name (AIP-122).
func resourceName(field protoreflect.FieldDescriptor) bool {
	if field.Kind() != protoreflect.StringKind || !singular(field) {
		return false
	}
	if proto.HasExtension(field.Options(), annotations.E_ResourceReference) {
		return true
	}
	switch field.Name() {
	case "name", "parent", "resource":
		return true
	}
	return false
}

func integerKind(kind protoreflect.Kind) bool {
	switch kind {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return true
	}
	return false
}

func unsignedKind(kind protoreflect.Kind) bool {
	switch kind {
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return true
	}
	return false
}

func wideKind(kind protoreflect.Kind) bool {
	switch kind {
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return true
	}
	return false
}

// snake converts an AIP resource type name such as BookShelf to book_shelf.
func snake(name string) string {
	var b strings.Builder
	for i, r := range name {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// createShape describes an AIP-133 Create<X> method or a registered upsert.
type createShape struct {
	// id is the chain to the new resource ID: <x>_id, or the body's name.
	id []protoreflect.FieldDescriptor
	// parent is the parent field when the ID is a separate field.
	parent     protoreflect.FieldDescriptor
	collection string // Collection segment for <x>_id; empty when unknown.
	deleteRPC  string // Full RPC of Delete<X>; empty when the service has none.
}

func createShapeOf(method protoreflect.MethodDescriptor) *createShape {
	resource, ok := strings.CutPrefix(string(method.Name()), "Create")
	if !ok || resource == "" {
		service := recordservice.ByProto(string(method.Parent().FullName()))
		if service.Upsert == string(method.Name()) {
			body := method.Input().Fields().ByName(protoreflect.Name(service.Body))
			name := body.Message().Fields().ByName("name")
			return &createShape{id: []protoreflect.FieldDescriptor{body, name}, deleteRPC: service.RPC(service.Delete)}
		}
		return nil
	}
	shape := &createShape{}
	if del := method.Parent().(protoreflect.ServiceDescriptor).Methods().ByName(protoreflect.Name("Delete" + resource)); del != nil {
		shape.deleteRPC = string(method.Parent().FullName()) + "/" + string(del.Name())
	}
	x := snake(resource)
	fields := method.Input().Fields()
	if id := fields.ByName(protoreflect.Name(x + "_id")); id != nil && id.Kind() == protoreflect.StringKind && singular(id) {
		shape.id = []protoreflect.FieldDescriptor{id}
		shape.parent = fields.ByName("parent")
		var resourceType *annotations.ResourceDescriptor
		if body := fields.ByName(protoreflect.Name(x)); body != nil && body.Message() != nil {
			resourceType = resourceOf(body.Message())
		}
		if resourceType == nil {
			resourceType = resourceOf(method.Output())
		}
		if resourceType != nil && len(resourceType.GetPattern()) > 0 {
			segments := strings.Split(resourceType.GetPattern()[0], "/")
			if len(segments) >= 2 && strings.HasPrefix(segments[len(segments)-1], "{") {
				shape.collection = segments[len(segments)-2]
			}
		}
		return shape
	}
	if body := fields.ByName(protoreflect.Name(x)); body != nil && singular(body) && body.Message() != nil {
		if name := body.Message().Fields().ByName("name"); name != nil && name.Kind() == protoreflect.StringKind && singular(name) {
			shape.id = []protoreflect.FieldDescriptor{body, name}
			return shape
		}
	}
	return nil
}

// composed returns the name of the resource a create request makes.
func (c *createShape) composed(request map[string]any) (string, bool) {
	value, _ := get(request, c.id)
	id, ok := value.(string)
	if !ok && value != nil {
		return "", false
	}
	if c.parent == nil {
		return id, ok
	}
	parent, ok := get(request, []protoreflect.FieldDescriptor{c.parent})
	text, isText := parent.(string)
	if !ok || !isText || c.collection == "" {
		return "", false
	}
	return text + "/" + c.collection + "/" + id, true
}

// deleteShaped reports whether a method is an AIP-135 Delete<X>.
func deleteShaped(method protoreflect.MethodDescriptor) bool {
	resource, ok := strings.CutPrefix(string(method.Name()), "Delete")
	return ok && resource != "" && method.Input().Fields().ByName("name") != nil
}
