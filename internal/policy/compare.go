package policy

import (
	"fmt"

	_ "cloud.google.com/go/iam/apiv1/iampb"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	_ "github.com/toshi0607/agent-factory/internal/recordservice"
)

// Compare configures the opaque fields used in corpus comparisons.
type Compare struct {
	Opaque []OpaqueField `yaml:"opaque"`
}

// OpaqueField identifies a protobuf field and how its values may vary.
type OpaqueField struct {
	Message protoreflect.FullName `yaml:"message"`
	Field   protoreflect.Name     `yaml:"field"`
	Kind    string                `yaml:"kind"`
}

func (c *Compare) validate() error {
	if c == nil {
		return nil
	}
	seen := make(map[protoreflect.FullName]bool)
	for _, rule := range c.Opaque {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(rule.Message)
		msg, ok := d.(protoreflect.MessageDescriptor)
		if err != nil || !ok {
			return fmt.Errorf("compare.opaque: unknown message %q", rule.Message)
		}
		field := msg.Fields().ByName(rule.Field)
		if field == nil {
			return fmt.Errorf("compare.opaque: unknown field %s.%s", rule.Message, rule.Field)
		}
		name := field.FullName()
		if seen[name] {
			return fmt.Errorf("compare.opaque: duplicate field %s", name)
		}
		seen[name] = true
		switch rule.Kind {
		case "time":
			if field.IsList() || field.Message() == nil || field.Message().FullName() != "google.protobuf.Timestamp" {
				return fmt.Errorf("compare.opaque: %s must be a Timestamp for kind time", name)
			}
		case "value":
			if field.IsList() || (field.Kind() != protoreflect.StringKind && field.Kind() != protoreflect.BytesKind) {
				return fmt.Errorf("compare.opaque: %s must be a scalar string or bytes for kind value", name)
			}
		default:
			return fmt.Errorf("compare.opaque: %s has unknown kind %q", name, rule.Kind)
		}
	}
	return nil
}
