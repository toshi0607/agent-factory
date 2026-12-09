package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/toshi0607/agent-factory/internal/policy"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

func loadComparePolicy(path, mode string) (*policy.Compare, error) {
	full, err := policy.Load(path)
	if err == nil || mode != "training" {
		return full.Compare, err
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		return nil, err
	}
	var reduced struct {
		Compare *policy.Compare `yaml:"compare"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if dec.Decode(&reduced) != nil {
		return nil, err
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, err
	}
	var keys map[string]yaml.Node
	if yaml.Unmarshal(data, &keys) != nil || len(keys) != 1 {
		return nil, err
	}
	if _, ok := keys["compare"]; !ok {
		return nil, err
	}
	if err := validateCompareRules(reduced.Compare); err != nil {
		return nil, err
	}
	return reduced.Compare, nil
}

// The full policy loader validates these rules as part of its schema.
func validateCompareRules(compare *policy.Compare) error {
	if compare == nil {
		return nil
	}
	seen := make(map[protoreflect.FullName]bool)
	for _, rule := range compare.Opaque {
		d, _ := protoregistry.GlobalFiles.FindDescriptorByName(rule.Message)
		msg, ok := d.(protoreflect.MessageDescriptor)
		if !ok {
			return fmt.Errorf("compare.opaque: unknown message %q", rule.Message)
		}
		field := msg.Fields().ByName(rule.Field)
		if field == nil || field.IsList() || seen[field.FullName()] {
			return fmt.Errorf("compare.opaque: invalid or duplicate field %s.%s", rule.Message, rule.Field)
		}
		var valid bool
		switch rule.Kind {
		case "time":
			valid = field.Message() != nil && field.Message().FullName() == "google.protobuf.Timestamp"
		case "value":
			valid = field.Kind() == protoreflect.StringKind || field.Kind() == protoreflect.BytesKind
		}
		if !valid {
			return fmt.Errorf("compare.opaque: invalid kind %q for %s", rule.Kind, field.FullName())
		}
		seen[field.FullName()] = true
	}
	return nil
}
