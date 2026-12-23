package scenario

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/harness"
)

// Variables supplies the fixed substitutions for a run.
type Variables struct {
	Project, Run, TestMember string
	Receiver                 string    // Expansion of ${RECEIVER}.
	Now                      time.Time // Base of ${NOW+<duration>}.
}

// ResolutionError identifies a variable that could not be resolved.
type ResolutionError struct {
	Variable string
}

func (e *ResolutionError) Error() string { return "unresolved: " + e.Variable }

type reference struct {
	step string
	path []access
}

type access struct {
	field protoreflect.FieldDescriptor
	index int // -1 when no index is specified.
}

var pathSegment = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z_0-9]*)(?:\[([0-9]+)\])?$`)

// compileReferences checks the template variables. The receiver and clock
// variables exist only for services with deliveries.
func (s *Step) compileReferences(earlier map[string]protoreflect.MethodDescriptor, deliveries bool, report func(string, string, string)) {
	invalid := func(rule, detail string) {
		s.invalidTemplate = true
		report(s.ID, rule, detail)
	}
	seen := make(map[string]bool)
	visit := func(variable string) (any, error) {
		if seen[variable] {
			return "", nil
		}
		seen[variable] = true
		switch variable {
		case "PROJECT", "RUN", "TEST_MEMBER":
			return "", nil
		}
		if deliveries {
			if _, ok := harness.NowOffset(variable); ok || variable == "RECEIVER" {
				return "", nil
			}
		}
		step, path, ok := referenceParts(variable)
		if !ok {
			invalid("variable", fmt.Sprintf("unknown variable %q", variable))
			return "", nil
		}
		if md := earlier[step]; md != nil {
			if fields := fieldPath(md.Output(), path); len(fields) != 0 {
				if s.refs == nil {
					s.refs = make(map[string]reference)
				}
				s.refs[variable] = reference{step, fields}
			} else {
				invalid("reference", fmt.Sprintf("%q is not a response field path of %q", path, step))
			}
		} else {
			invalid("reference", fmt.Sprintf("%q must refer to an earlier step with a valid RPC", variable))
		}
		return "", nil
	}
	_, _ = substitute(s.Request, visit, func(err error) {
		invalid("variable", err.Error())
	})
}

func referenceParts(variable string) (string, string, bool) {
	rest, ok := strings.CutPrefix(variable, "steps.")
	if !ok {
		return "", "", false
	}
	step, path, ok := strings.Cut(rest, ".response.")
	return step, path, ok && idPattern.MatchString(step)
}

func fieldPath(message protoreflect.MessageDescriptor, path string) []access {
	var fields []access
	for part := range strings.SplitSeq(path, ".") {
		match := pathSegment.FindStringSubmatch(part)
		if message == nil || match == nil {
			return nil
		}
		field := message.Fields().ByName(protoreflect.Name(match[1]))
		if field == nil {
			return nil
		}
		index := -1
		if match[2] != "" {
			i, err := strconv.Atoi(match[2])
			if !field.IsList() || err != nil {
				return nil
			}
			index = i
		}
		fields = append(fields, access{field, index})
		message = nil
		if !field.IsMap() && (!field.IsList() || index >= 0) {
			message = field.Message()
		}
	}
	return fields
}

// Example builds the request as Check evaluates it: fixed variables and an
// example value for each response placeholder.
func (s Step) Example(vars Variables) (proto.Message, error) {
	return s.request(vars, nil, true)
}

// Resolve builds a dynamic request using successful earlier responses keyed by step ID.
func (s Step) Resolve(vars Variables, responses map[string]proto.Message) (proto.Message, error) {
	return s.request(vars, responses, false)
}

func (s Step) request(vars Variables, responses map[string]proto.Message, example bool) (proto.Message, error) {
	if s.Request == nil {
		return nil, fmt.Errorf("request must be a mapping")
	}
	method := s.method
	if method == nil {
		var err error
		method, err = Method(s.RPC)
		if err != nil {
			return nil, err
		}
	}
	var syntaxError func(error)
	if example {
		syntaxError = func(error) {}
	}
	body, err := substitute(s.Request, func(variable string) (any, error) {
		switch variable {
		case "PROJECT":
			return vars.Project, nil
		case "RUN":
			return vars.Run, nil
		case "TEST_MEMBER":
			return vars.TestMember, nil
		case "RECEIVER":
			return vars.Receiver, nil
		}
		if offset, ok := harness.NowOffset(variable); ok {
			return vars.Now.UTC().Add(offset).Truncate(time.Microsecond).Format(time.RFC3339Nano), nil
		}
		ref, ok := s.refs[variable]
		if !ok && s.method == nil {
			if id, path, valid := referenceParts(variable); valid && responses[id] != nil {
				fields := fieldPath(responses[id].ProtoReflect().Descriptor(), path)
				ref, ok = reference{id, fields}, len(fields) != 0
			}
		}
		if ok {
			if example {
				last := ref.path[len(ref.path)-1]
				return exampleValue(last.field, last.index >= 0)
			}
			if response := responses[ref.step]; response != nil {
				if value, found := ref.value(response.ProtoReflect()); found {
					last := ref.path[len(ref.path)-1]
					return JSONValue(last.field, value, last.index >= 0)
				}
			}
		}
		if example {
			return nil, nil
		}
		return nil, &ResolutionError{Variable: variable}
	}, syntaxError)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	message := dynamicpb.NewMessage(method.Input())
	if err := protojson.Unmarshal(data, message); err != nil {
		return nil, err
	}
	return message, nil
}

func (r reference) value(message protoreflect.Message) (protoreflect.Value, bool) {
	var value protoreflect.Value
	for i, part := range r.path {
		field := part.field
		if !message.IsValid() || message.Descriptor().FullName() != field.ContainingMessage().FullName() {
			return protoreflect.Value{}, false
		}
		field = message.Descriptor().Fields().ByNumber(field.Number())
		if field == nil || !message.Has(field) {
			return protoreflect.Value{}, false
		}
		value = message.Get(field)
		if part.index >= 0 {
			list := value.List()
			if part.index >= list.Len() {
				return protoreflect.Value{}, false
			}
			value = list.Get(part.index)
		}
		if i < len(r.path)-1 {
			message = value.Message()
		}
	}
	return value, true
}

func substitute(value any, resolve func(string) (any, error), syntaxError func(error)) (any, error) {
	switch value := value.(type) {
	case string:
		var result strings.Builder
		rest := value
		for {
			prefix, tail, found := strings.Cut(rest, "${")
			if !found {
				result.WriteString(rest)
				return result.String(), nil
			}
			variable, suffix, closed := strings.Cut(tail, "}")
			if !closed {
				err := fmt.Errorf("unterminated variable in %q", value)
				if syntaxError != nil {
					syntaxError(err)
					return nil, nil
				}
				return nil, err
			}
			resolved, err := resolve(variable)
			if err != nil {
				return nil, err
			}
			if prefix == "" && suffix == "" && rest == value {
				return resolved, nil
			}
			result.WriteString(prefix)
			if text, ok := resolved.(string); ok {
				result.WriteString(text)
			} else {
				data, err := json.Marshal(resolved)
				if err != nil {
					return nil, err
				}
				result.Write(data)
			}
			rest = suffix
		}
	case map[string]any:
		result := make(map[string]any, len(value))
		for _, key := range slices.Sorted(maps.Keys(value)) {
			entry, err := substitute(value[key], resolve, syntaxError)
			if err != nil {
				return nil, err
			}
			result[key] = entry
		}
		return result, nil
	case []any:
		result := make([]any, len(value))
		for i, entry := range value {
			resolved, err := substitute(entry, resolve, syntaxError)
			if err != nil {
				return nil, err
			}
			result[i] = resolved
		}
		return result, nil
	default:
		return value, nil
	}
}

func exampleValue(field protoreflect.FieldDescriptor, indexed bool) (any, error) {
	if field.IsMap() {
		value, err := exampleValue(field.MapValue(), true)
		return map[string]any{fmt.Sprint(field.MapKey().Default().Interface()): value}, err
	}
	if field.IsList() && !indexed {
		value, err := exampleValue(field, true)
		return []any{value}, err
	}
	switch field.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return JSONValue(field, protoreflect.ValueOfMessage(dynamicpb.NewMessage(field.Message())), true)
	case protoreflect.StringKind:
		return "placeholder", nil
	case protoreflect.BytesKind:
		return "AA==", nil
	case protoreflect.BoolKind:
		return true, nil
	case protoreflect.EnumKind:
		return string(field.Enum().Values().Get(0).Name()), nil
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return "1", nil
	default:
		return 1, nil
	}
}

// JSONValue converts a protobuf field value to a value that marshals as protojson.
// Set indexed when the value is a single element of a repeated field.
func JSONValue(field protoreflect.FieldDescriptor, value protoreflect.Value, indexed bool) (any, error) {
	if field.IsMap() {
		result := make(map[string]any)
		var err error
		value.Map().Range(func(key protoreflect.MapKey, value protoreflect.Value) bool {
			result[fmt.Sprint(key.Interface())], err = JSONValue(field.MapValue(), value, true)
			return err == nil
		})
		return result, err
	}
	if field.IsList() && !indexed {
		list := value.List()
		result := make([]any, list.Len())
		for i := range result {
			item, err := JSONValue(field, list.Get(i), true)
			if err != nil {
				return nil, err
			}
			result[i] = item
		}
		return result, nil
	}
	switch field.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		data, err := protojson.Marshal(value.Message().Interface())
		return json.RawMessage(data), err
	case protoreflect.BytesKind:
		return base64.StdEncoding.EncodeToString(value.Bytes()), nil
	case protoreflect.EnumKind:
		if enum := field.Enum().Values().ByNumber(value.Enum()); enum != nil {
			return string(enum.Name()), nil
		}
		return value.Enum(), nil
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return strconv.FormatInt(value.Int(), 10), nil
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return strconv.FormatUint(value.Uint(), 10), nil
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		switch number := value.Float(); {
		case math.IsInf(number, 1):
			return "Infinity", nil
		case math.IsInf(number, -1):
			return "-Infinity", nil
		case math.IsNaN(number):
			return "NaN", nil
		}
	}
	return value.Interface(), nil
}
