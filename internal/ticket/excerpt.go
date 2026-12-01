package ticket

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/compare"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

const excerptLimit = 2048

type pathPart struct {
	field    protoreflect.Name
	selector string
}

type fieldPath []pathPart

// Selectors are either decimal indices or Go-quoted map keys.
var pathPattern = regexp.MustCompile(`(?:^|\.)([a-zA-Z_][a-zA-Z_0-9]*)(?:\[([0-9]+|"(?:[^"\\]|\\.)*")\])?`)

func parsePath(path string) fieldPath {
	var parts fieldPath
	for _, match := range pathPattern.FindAllStringSubmatch(path, -1) {
		parts = append(parts, pathPart{protoreflect.Name(match[1]), match[2]})
	}
	return parts
}

func (p fieldPath) normalized() string {
	parts := make([]string, len(p))
	for i, part := range p {
		parts[i] = string(part.field)
		if part.selector != "" {
			parts[i] += "[]"
		}
	}
	return strings.Join(parts, ".")
}

func excerpts(baseline, candidate recording.Step, diff compare.Diff, path fieldPath,
	opaque map[protoreflect.FullName]bool,
) (string, string, error) {
	switch diff.Kind {
	case "opaque":
		return "Opaque values must preserve their correspondence and timestamp ordering.",
			"The opaque field violated its equivalence rule.", nil
	case "outcome", "error-message", "error-details":
		a, err := outcomeExcerpt(baseline)
		if err != nil {
			return "", "", err
		}
		b, err := outcomeExcerpt(candidate)
		return a, b, err
	default:
		if len(path) == 0 {
			return "", "", fmt.Errorf("invalid field diff path %q", diff.Path)
		}
		method, err := scenario.Method(baseline.RPC)
		if err != nil {
			return "", "", err
		}
		a, err := path.excerpt(method.Output(), baseline.Response, nil)
		if err != nil {
			return "", "", err
		}
		b, err := path.excerpt(method.Output(), candidate.Response, opaque)
		return a, b, err
	}
}

func outcomeExcerpt(step recording.Step) (string, error) {
	if step.Error == nil {
		return outcome(step), nil
	}
	data, err := json.Marshal(step.Error)
	return truncate(data), err
}

func (p fieldPath) excerpt(descriptor protoreflect.MessageDescriptor, data json.RawMessage,
	opaque map[protoreflect.FullName]bool,
) (string, error) {
	root := dynamicpb.NewMessage(descriptor)
	if err := protojson.Unmarshal(data, root); err != nil {
		return "", err
	}
	message := root.ProtoReflect()
	var field protoreflect.FieldDescriptor
	var value protoreflect.Value
	for i, part := range p {
		field = message.Descriptor().Fields().ByName(part.field)
		if field == nil || !message.Has(field) {
			return "(absent)", nil
		}
		if opaque[field.FullName()] {
			return "(opaque value omitted)", nil
		}
		value = message.Get(field)
		if part.selector != "" {
			field, value = selectEntry(field, value, part.selector)
			if !value.IsValid() {
				return "(absent)", nil
			}
		}
		if i < len(p)-1 {
			message = value.Message()
		}
	}
	if len(opaque) != 0 {
		clearOpaque(root.ProtoReflect(), opaque)
	}
	jsonValue, err := scenario.JSONValue(field, value, p[len(p)-1].selector != "")
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(jsonValue)
	return truncate(encoded), err
}

func selectEntry(field protoreflect.FieldDescriptor, value protoreflect.Value, selector string) (protoreflect.FieldDescriptor, protoreflect.Value) {
	if field.IsMap() {
		key, _ := strconv.Unquote(selector)
		var selected protoreflect.Value
		value.Map().Range(func(k protoreflect.MapKey, v protoreflect.Value) bool {
			if fmt.Sprint(k.Interface()) != key {
				return true
			}
			selected = v
			return false
		})
		return field.MapValue(), selected
	}
	index, err := strconv.Atoi(selector)
	if err != nil || index >= value.List().Len() {
		return field, protoreflect.Value{}
	}
	return field, value.List().Get(index)
}

func clearOpaque(message protoreflect.Message, opaque map[protoreflect.FullName]bool) {
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case opaque[field.FullName()]:
			message.Clear(field)
		case field.IsMap() && field.MapValue().Message() != nil:
			value.Map().Range(func(_ protoreflect.MapKey, entry protoreflect.Value) bool {
				clearOpaque(entry.Message(), opaque)
				return true
			})
		case field.IsList() && field.Message() != nil:
			list := value.List()
			for i := range list.Len() {
				clearOpaque(list.Get(i).Message(), opaque)
			}
		case !field.IsMap() && !field.IsList() && field.Message() != nil:
			clearOpaque(value.Message(), opaque)
		}
		return true
	})
}

func truncate(data []byte) string {
	if len(data) <= excerptLimit {
		return string(data)
	}
	end := excerptLimit
	for !utf8.RuneStart(data[end]) {
		end--
	}
	return string(data[:end])
}
