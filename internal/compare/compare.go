// Package compare compares protobuf outcomes across corpus recordings.
package compare

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/toshi0607/agent-factory/internal/policy"
	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

// Diff describes one outcome or field difference.
type Diff struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Baseline  string `json:"baseline"`
	Candidate string `json:"candidate"`
}

// Session holds the opaque value mappings for one scenario.
type Session struct {
	rules  map[protoreflect.FullName]string
	values bijection[string]
	times  bijection[time.Time]
}

type bijection[T comparable] struct {
	forward map[T]T
	reverse map[T]T
}

func (b *bijection[T]) match(a, c T, compatible func(T, T) bool) bool {
	if previous, ok := b.forward[a]; ok {
		return previous == c
	}
	if _, used := b.reverse[c]; used || (compatible != nil && !compatible(a, c)) {
		return false
	}
	if b.forward == nil {
		b.forward, b.reverse = make(map[T]T), make(map[T]T)
	}
	b.forward[a], b.reverse[c] = c, a
	return true
}

// NewSession creates a scenario comparison with the policy's opaque rules.
func NewSession(rules *policy.Compare) *Session {
	s := &Session{rules: make(map[protoreflect.FullName]string)}
	if rules != nil {
		for _, rule := range rules.Opaque {
			s.rules[rule.Message.Append(rule.Field)] = rule.Kind
		}
	}
	return s
}

// Step compares two outcomes and returns diffs sorted by path and kind.
func (s *Session) Step(baseline, candidate recording.Step) []Diff {
	var diffs []Diff
	switch {
	case baseline.Skipped != "" && candidate.Skipped != "":
		return nil
	case baseline.Skipped != "" || candidate.Skipped != "" || (baseline.Error == nil) != (candidate.Error == nil):
		return []Diff{{"", "outcome", outcome(baseline), outcome(candidate)}}
	case baseline.Error != nil:
		diffs = compareErrors(baseline.Error, candidate.Error)
	default:
		if baseline.RPC != candidate.RPC {
			return []Diff{{"", "outcome", baseline.RPC, candidate.RPC}}
		}
		method, err := scenario.Method(baseline.RPC)
		if err != nil {
			return []Diff{{"", "outcome", err.Error(), err.Error()}}
		}
		a, b := dynamicpb.NewMessage(method.Output()), dynamicpb.NewMessage(method.Output())
		aErr, bErr := protojson.Unmarshal(baseline.Response, a), protojson.Unmarshal(candidate.Response, b)
		if aErr != nil || bErr != nil {
			return []Diff{{"", "outcome", parseOutcome(aErr), parseOutcome(bErr)}}
		}
		s.message("", a, b, &diffs)
	}
	slices.SortStableFunc(diffs, func(a, b Diff) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Kind, b.Kind))
	})
	return diffs
}

func outcome(step recording.Step) string {
	switch {
	case step.Error != nil:
		return step.Error.Code
	case step.Skipped != "":
		return step.Skipped
	default:
		return "response"
	}
}

func parseOutcome(err error) string {
	if err != nil {
		return err.Error()
	}
	return "response"
}

func compareErrors(a, b *recording.RPCError) []Diff {
	if a.Code != b.Code {
		return []Diff{{"", "outcome", a.Code, b.Code}}
	}
	var diffs []Diff
	if a.Message != b.Message {
		diffs = append(diffs, Diff{"", "error-message", a.Message, b.Message})
	}
	if !slices.EqualFunc(a.Details, b.Details, equalDetails) {
		diffs = append(diffs, Diff{"", "error-details", showDetails(a.Details), showDetails(b.Details)})
	}
	return diffs
}

func equalDetails(a, b json.RawMessage) bool {
	var x, y anypb.Any
	if protojson.Unmarshal(a, &x) != nil || protojson.Unmarshal(b, &y) != nil || x.TypeUrl != y.TypeUrl {
		return false
	}
	if proto.Equal(&x, &y) {
		return true
	}
	xm, xErr := x.UnmarshalNew()
	ym, yErr := y.UnmarshalNew()
	return xErr == nil && yErr == nil && proto.Equal(xm, ym)
}

func showDetails(details []json.RawMessage) string {
	var values []string
	for _, detail := range details {
		var msg anypb.Any
		if err := protojson.Unmarshal(detail, &msg); err == nil {
			values = append(values, show(protoreflect.ValueOfMessage(msg.ProtoReflect())))
		} else {
			values = append(values, string(detail))
		}
	}
	return "[" + strings.Join(values, ",") + "]"
}

func (s *Session) message(path string, a, b protoreflect.Message, diffs *[]Diff) {
	fields := a.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		name := string(field.Name())
		if path != "" {
			name = path + "." + name
		}
		av, bv := a.Get(field), b.Get(field)
		switch {
		case field.IsMap():
			s.compareMap(name, av.Map(), bv.Map(), diffs)
		case field.IsList():
			s.compareList(name, av.List(), bv.List(), diffs)
		case !a.Has(field) && !b.Has(field):
		case !a.Has(field):
			*diffs = append(*diffs, Diff{name, "field-extra", "", show(bv)})
		case !b.Has(field):
			*diffs = append(*diffs, Diff{name, "field-missing", show(av), ""})
		case s.rules[field.FullName()] != "":
			if !s.opaque(s.rules[field.FullName()], av, bv) {
				*diffs = append(*diffs, Diff{name, "opaque", show(av), show(bv)})
			}
		default:
			s.value(name, av, bv, diffs)
		}
	}
}

func (s *Session) value(path string, a, b protoreflect.Value, diffs *[]Diff) {
	if am, ok := a.Interface().(protoreflect.Message); ok {
		s.message(path, am, b.Message(), diffs)
	} else if !a.Equal(b) {
		*diffs = append(*diffs, Diff{path, "field-mismatch", show(a), show(b)})
	}
}

func (s *Session) compareMap(path string, a, b protoreflect.Map, diffs *[]Diff) {
	keys := make(map[string]protoreflect.MapKey)
	for _, m := range []protoreflect.Map{a, b} {
		m.Range(func(key protoreflect.MapKey, _ protoreflect.Value) bool {
			keys[strconv.Quote(fmt.Sprint(key.Interface()))] = key
			return true
		})
	}
	for _, repr := range slices.Sorted(maps.Keys(keys)) {
		key := keys[repr]
		s.entry(path+"["+repr+"]", a.Get(key), b.Get(key), diffs)
	}
}

func (s *Session) compareList(path string, a, b protoreflect.List, diffs *[]Diff) {
	if reorder := permutation(a, b); reorder != nil {
		*diffs = append(*diffs, Diff{path, "order", showList(a), showList(b)})
		for i, j := range reorder {
			s.value(fmt.Sprintf("%s[%d]", path, i), a.Get(i), b.Get(j), diffs)
		}
		return
	}
	for i := range max(a.Len(), b.Len()) {
		var av, bv protoreflect.Value
		if i < a.Len() {
			av = a.Get(i)
		}
		if i < b.Len() {
			bv = b.Get(i)
		}
		s.entry(fmt.Sprintf("%s[%d]", path, i), av, bv, diffs)
	}
}

func (s *Session) entry(path string, a, b protoreflect.Value, diffs *[]Diff) {
	switch {
	case !a.IsValid():
		*diffs = append(*diffs, Diff{path, "field-extra", "", show(b)})
	case !b.IsValid():
		*diffs = append(*diffs, Diff{path, "field-missing", show(a), ""})
	default:
		s.value(path, a, b, diffs)
	}
}

// permutation finds an exact multiset match when the lists differ in order.
func permutation(a, b protoreflect.List) []int {
	if a.Len() != b.Len() {
		return nil
	}
	first := 0
	for first < a.Len() && a.Get(first).Equal(b.Get(first)) {
		first++
	}
	if first == a.Len() {
		return nil
	}
	indices := make([]int, a.Len())
	used := make([]bool, b.Len())
	for i := range first {
		used[i], indices[i] = true, i
	}
	for i := first; i < a.Len(); i++ {
		j := first
		for j < b.Len() && (used[j] || !a.Get(i).Equal(b.Get(j))) {
			j++
		}
		if j == b.Len() {
			return nil
		}
		used[j], indices[i] = true, j
	}
	return indices
}

func (s *Session) opaque(kind string, a, b protoreflect.Value) bool {
	if kind == "time" {
		return s.times.match(asTime(a), asTime(b), func(a, b time.Time) bool {
			for prevA, prevB := range s.times.forward {
				if a.Compare(prevA) != b.Compare(prevB) {
					return false
				}
			}
			return true
		})
	}
	if raw, ok := a.Interface().([]byte); ok {
		return s.values.match(string(raw), string(b.Bytes()), nil)
	}
	return s.values.match(a.String(), b.String(), nil)
}

func asTime(value protoreflect.Value) time.Time {
	m := value.Message()
	fields := m.Descriptor().Fields()
	return time.Unix(m.Get(fields.ByName("seconds")).Int(), m.Get(fields.ByName("nanos")).Int()).UTC()
}

func showList(list protoreflect.List) string {
	values := make([]string, list.Len())
	for i := range values {
		v := list.Get(i)
		values[i] = show(v)
		if _, isMessage := v.Interface().(protoreflect.Message); !isMessage {
			values[i] = strconv.Quote(values[i])
		}
	}
	return "[" + strings.Join(values, ",") + "]"
}

func show(value protoreflect.Value) string {
	switch v := value.Interface().(type) {
	case protoreflect.Message:
		if data, err := recording.MarshalProto(v.Interface()); err == nil {
			return string(data)
		}
		return string(v.Descriptor().FullName())
	case []byte:
		return base64.StdEncoding.EncodeToString(v)
	default:
		return fmt.Sprint(v)
	}
}
