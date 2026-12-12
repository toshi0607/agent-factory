package mutate

import (
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// deepCopy copies a YAML request template.
func deepCopy(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, entry := range v {
			out[key] = deepCopy(entry)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, entry := range v {
			out[i] = deepCopy(entry)
		}
		return out
	default:
		return v
	}
}

func copyRequest(request map[string]any) map[string]any {
	out, _ := deepCopy(request).(map[string]any)
	return out
}

// key returns the template key of a field. Templates may use the proto name
// or the JSON name, as protojson accepts both.
func key(m map[string]any, field protoreflect.FieldDescriptor) (string, bool) {
	for _, name := range []string{string(field.Name()), field.JSONName()} {
		if _, ok := m[name]; ok {
			return name, true
		}
	}
	return string(field.Name()), false
}

func lookup(m map[string]any, field protoreflect.FieldDescriptor) (any, bool) {
	k, ok := key(m, field)
	if !ok || m[k] == nil {
		return nil, false
	}
	return m[k], true
}

// container walks to the template mapping that holds the last field of chain.
// Repeated messages are entered through their first element. With create set,
// missing singular messages are added.
func container(request map[string]any, chain []protoreflect.FieldDescriptor, create bool) (map[string]any, bool) {
	m := request
	for _, field := range chain[:len(chain)-1] {
		k, found := key(m, field)
		value := m[k]
		if field.IsList() {
			list, ok := value.([]any)
			if !ok || len(list) == 0 {
				return nil, false
			}
			next, ok := list[0].(map[string]any)
			if !ok {
				return nil, false
			}
			m = next
			continue
		}
		next, ok := value.(map[string]any)
		if !ok {
			if !create || (found && value != nil) {
				return nil, false
			}
			next = make(map[string]any)
			m[k] = next
		}
		m = next
	}
	return m, true
}

// get returns the template value at chain.
func get(request map[string]any, chain []protoreflect.FieldDescriptor) (any, bool) {
	m, ok := container(request, chain, false)
	if !ok {
		return nil, false
	}
	return lookup(m, chain[len(chain)-1])
}

// edit copies request and applies change to the value at chain. The change
// returns the new value and false to remove the field. Edit fails when the
// path cannot be reached.
func edit(request map[string]any, chain []protoreflect.FieldDescriptor, change func(old any, set bool) (any, bool)) (map[string]any, bool) {
	out := copyRequest(request)
	m, ok := container(out, chain, true)
	if !ok {
		return nil, false
	}
	k, _ := key(m, chain[len(chain)-1])
	old, set := m[k]
	set = set && old != nil
	value, keep := change(old, set)
	if keep {
		m[k] = value
	} else {
		delete(m, k)
	}
	return out, true
}

func setValue(request map[string]any, chain []protoreflect.FieldDescriptor, value any) (map[string]any, bool) {
	return edit(request, chain, func(any, bool) (any, bool) { return value, true })
}

func hasPlaceholder(s string) bool { return strings.Contains(s, "${") }

// wholePlaceholder reports whether s is exactly one ${...} reference.
func wholePlaceholder(s string) bool {
	rest, ok := strings.CutPrefix(s, "${")
	return ok && strings.Index(rest, "}") == len(rest)-1 && !strings.Contains(rest, "${")
}

// responsePlaceholder reports whether the template refers to a response.
func responsePlaceholder(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.Contains(v, "${steps.")
	case map[string]any:
		for _, entry := range v {
			if responsePlaceholder(entry) {
				return true
			}
		}
	case []any:
		for _, entry := range v {
			if responsePlaceholder(entry) {
				return true
			}
		}
	}
	return false
}

// rewriteStrings applies replace to every string in a template.
func rewriteStrings(value any, replace func(string) string) any {
	switch v := value.(type) {
	case string:
		return replace(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for _, k := range slices.Sorted(maps.Keys(v)) {
			out[k] = rewriteStrings(v[k], replace)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, entry := range v {
			out[i] = rewriteStrings(entry, replace)
		}
		return out
	default:
		return v
	}
}

// freeTail returns the offset of the free tail in one name segment: the part
// after the run prefix of the scenario, or the whole final segment when it is
// literal. Placeholders are never part of a free tail.
func freeTail(segment string, final bool, runPrefix string) (int, bool) {
	if tail, ok := strings.CutPrefix(segment, runPrefix); ok {
		return len(runPrefix), tail != "" && !hasPlaceholder(tail)
	}
	return 0, final && segment != "" && !hasPlaceholder(segment)
}
