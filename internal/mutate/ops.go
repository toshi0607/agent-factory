package mutate

import (
	"encoding/base64"
	"hash/crc32"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/scenario"
)

// draft is one mutated site request before the scenario rewrites.
type draft struct {
	op      string
	variant int
	tier    int
	path    string
	request map[string]any
}

// site is one step whose RPC is the scenario's rpc_under_test.
type site struct {
	gen     *generator
	base    *base
	index   int
	step    scenario.Step
	method  protoreflect.MethodDescriptor
	rpc     string
	request map[string]any
	create  *createShape
	drafts  []draft
}

const maxDepth = 8

func (s *site) enumerate() []draft {
	s.walk(s.method.Input(), nil, "", 0)
	return s.drafts
}

func (s *site) allowed(path string) bool { return s.gen.engine.FieldAllowed("/"+s.rpc, path) }

func (s *site) walk(message protoreflect.MessageDescriptor, chain []protoreflect.FieldDescriptor, prefix string, depth int) {
	if depth > maxDepth {
		return
	}
	fields := message.Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		path := prefix + string(field.Name())
		if !s.allowed(path) {
			continue
		}
		next := append(slices.Clone(chain), field)
		s.fieldOps(next, path)
		if isMessage(field) && !field.IsMap() && !strings.HasPrefix(string(field.Message().FullName()), "google.protobuf.") {
			s.walk(field.Message(), next, path+".", depth+1)
		}
	}
}

func (s *site) add(op string, variant int, path string, request map[string]any, ok bool) {
	if !ok || request == nil || !enabled(op) {
		return
	}
	s.drafts = append(s.drafts, draft{op: op, variant: variant, tier: tierOf(op), path: path, request: request})
}

func integer(field protoreflect.FieldDescriptor, v int64) any {
	if wideKind(field.Kind()) {
		return strconv.FormatInt(v, 10)
	}
	return v
}

// fieldOps enumerates every operator variant on one allowed path.
func (s *site) fieldOps(chain []protoreflect.FieldDescriptor, path string) {
	field := chain[len(chain)-1]
	value, set := get(s.request, chain)
	text, isText := value.(string)
	// Only operators that append may change a value that contains a placeholder.
	replaceable := !set || !isText || !hasPlaceholder(text)
	put := func(op string, variant int, v any) {
		request, ok := setValue(s.request, chain, v)
		s.add(op, variant, path, request, ok)
	}
	change := func(op string, variant int, f func(old any) (any, bool)) {
		var applied bool
		request, ok := edit(s.request, chain, func(old any, _ bool) (any, bool) {
			v, keep := f(old)
			applied = keep
			return v, keep
		})
		s.add(op, variant, path, request, ok && applied)
	}

	if set {
		request, ok := edit(s.request, chain, func(any, bool) (any, bool) { return nil, false })
		if ok && enabled("field-clear") {
			tier := 3
			if hasBehavior(field, annotations.FieldBehavior_REQUIRED) {
				tier = 1
			}
			s.drafts = append(s.drafts, draft{op: "field-clear", tier: tier, path: path, request: request})
		}
	}
	if singular(field) && isMessage(field) && !wellKnownString(field) {
		put("message-empty", 0, map[string]any{})
	}
	if !set && singular(field) && hasBehavior(field, annotations.FieldBehavior_OUTPUT_ONLY) && resourceOf(field.ContainingMessage()) != nil {
		switch {
		case field.Kind() == protoreflect.StringKind:
			put("output-only-set", 0, "zz-output-only")
		case messageName(field) == timestampType:
			put("output-only-set", 1, "2001-01-01T00:00:00Z")
		case integerKind(field.Kind()):
			put("output-only-set", 2, integer(field, 1))
		}
	}
	if set && isText && resourceName(field) {
		s.nameOps(chain, path, text)
	}
	if set && isText && s.create != nil && sameChain(chain, s.create.id) {
		s.createOps(chain, path, text)
	}
	if singular(field) && integerKind(field.Kind()) && field.Name() == "page_size" && replaceable {
		put("page-size-edge", 0, integer(field, -1))
		put("page-size-edge", 1, integer(field, 1))
		if limit, ok := s.gen.pageSizeLimit(s, chain); ok {
			put("page-size-edge", 2, integer(field, limit))
		}
	}
	if singular(field) && field.Kind() == protoreflect.StringKind && replaceable {
		switch field.Name() {
		case "page_token":
			put("page-token-bogus", 0, "zz-not-a-token")
			put("page-token-bogus", 1, "AAAA")
		case "filter":
			put("filter-variants", 0, "(")
			put("filter-variants", 1, `zz_unknown_field = "x"`)
			put("filter-variants", 2, `create_time > "2000-01-01T00:00:00Z"`)
		}
	}
	if singular(field) && field.Name() == "etag" && (field.Kind() == protoreflect.StringKind || field.Kind() == protoreflect.BytesKind) {
		if replaceable && field.Kind() == protoreflect.StringKind {
			put("etag-stale", 0, "zz-not-an-etag")
			put("etag-stale", 1, `"0000000000000000"`)
		} else if replaceable {
			put("etag-stale", 2, "AAAAAAAAAAA=")
		}
		if !set {
			if ref, ok := s.currentEtag(chain); ok {
				put("etag-current", 0, ref)
			}
		}
	}
	if singular(field) && messageName(field) == fieldMaskType && set && isText && !hasPlaceholder(text) {
		s.maskOps(chain, path, text)
	}
	if singular(field) && integerKind(field.Kind()) && strings.HasSuffix(string(field.Name()), "_crc32c") && replaceable {
		s.checksumOps(chain, path)
	}
	container := field.ContainingMessage().FullName()
	if singular(field) && integerKind(field.Kind()) && replaceable &&
		((container == "google.iam.v1.Policy" && field.Name() == "version") ||
			(container == "google.iam.v1.GetPolicyOptions" && field.Name() == "requested_policy_version")) {
		for v := range int64(5) {
			put("iam-version", int(v), integer(field, v))
		}
	}
	if field.IsList() && container == "google.iam.v1.TestIamPermissionsRequest" && field.Name() == "permissions" {
		for i, permission := range []string{"zz.unknown.permission", "notdotted", "*"} {
			change("iam-permission-variants", i, func(old any) (any, bool) {
				list, ok := old.([]any)
				if old != nil && !ok {
					return nil, false
				}
				return append(slices.Clone(list), permission), true
			})
		}
	}
	if set && singular(field) {
		s.oneofSwitch(chain, path, field)
	}
	if singular(field) && messageName(field) == durationType && replaceable {
		for i, v := range []string{"0s", "-1s", "86400.5s", "315576000000s"} {
			put("duration-edge", i, v)
		}
	}
	if singular(field) && messageName(field) == timestampType && replaceable {
		for i, v := range []string{"1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2100-01-01T00:00:00.123456789Z"} {
			put("timestamp-edge", i, v)
		}
	}
	if field.IsMap() {
		s.mapOps(chain, path, value, set)
	}
	if field.IsList() {
		s.listOps(chain, path, value, set)
	}
	if singular(field) && field.Kind() == protoreflect.StringKind && set && isText {
		put("string-trailing-space", 0, text+" ")
		put("string-non-ascii", 0, text+"é")
		for i, size := range []int{256, 16385} {
			if n := utf8.RuneCountInString(text); !hasPlaceholder(text) && n < size {
				put("string-long", i, text+strings.Repeat("z", size-n))
			}
		}
	}
	if singular(field) && integerKind(field.Kind()) && replaceable {
		s.intEdge(chain, path, field)
	}
	if singular(field) && field.Kind() == protoreflect.BytesKind && replaceable {
		for i, v := range []string{"", "AA==", "/w==", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32768)))} {
			put("bytes-edge", i, v)
		}
	}
	if singular(field) && field.Kind() == protoreflect.BoolKind {
		flag, isBool := value.(bool)
		if !set || isBool {
			put("bool-flip", 0, !flag)
		}
	}
	if singular(field) && field.Kind() == protoreflect.EnumKind && replaceable {
		s.enumEdge(chain, path, field, value, set)
	}
}

func sameChain(a, b []protoreflect.FieldDescriptor) bool {
	return slices.EqualFunc(a, b, func(x, y protoreflect.FieldDescriptor) bool { return x.FullName() == y.FullName() })
}

func (s *site) nameOps(chain []protoreflect.FieldDescriptor, path, text string) {
	put := func(op string, variant int, v string) {
		request, ok := setValue(s.request, chain, v)
		s.add(op, variant, path, request, ok)
	}
	segments := strings.Split(text, "/")
	last := len(segments) - 1
	whole := wholePlaceholder(text)
	if _, ok := freeTail(segments[last], true, s.base.runPrefix); ok || whole {
		put("name-missing", 0, text+"-zz404")
	}
	if len(segments) >= 6 && !whole {
		if _, ok := freeTail(segments[last-2], false, s.base.runPrefix); ok {
			parent := slices.Clone(segments)
			parent[last-2] += "-zz404"
			put("name-missing", 1, strings.Join(parent, "/"))
		}
	}
	if offset, ok := freeTail(segments[last], true, s.base.runPrefix); ok && !whole {
		tail := segments[last][offset:]
		if strings.ContainsFunc(tail, func(r rune) bool { return r >= 'a' && r <= 'z' }) {
			upper := slices.Clone(segments)
			upper[last] = segments[last][:offset] + strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' {
					return r - 'a' + 'A'
				}
				return r
			}, tail)
			put("name-id-case", 0, strings.Join(upper, "/"))
		}
	}
	prefix, ok := "", false
	switch {
	case whole:
		prefix, ok = s.rebuild(text)
	case len(segments) >= 6 && !hasPlaceholder(segments[last]):
		prefix, ok = strings.Join(segments[:last], "/"), true
	}
	if ok {
		for i, id := range []string{"0", "-1", "9999", "zz"} {
			put("child-id-literal", i, prefix+"/"+id)
		}
	}
}

// rebuild returns the collection prefix of a child name that a placeholder
// refers to, when the child's parent was created earlier in the scenario.
func (s *site) rebuild(text string) (string, bool) {
	ref := strings.TrimSuffix(strings.TrimPrefix(text, "${steps."), "}")
	id, field, ok := strings.Cut(ref, ".response.")
	if !ok || field != "name" {
		return "", false
	}
	steps := s.base.scenario.Steps[:s.index]
	j := slices.IndexFunc(steps, func(step scenario.Step) bool { return step.ID == id })
	if j < 0 {
		return "", false
	}
	method, err := scenario.Method(steps[j].RPC)
	if err != nil {
		return "", false
	}
	resource := resourceOf(method.Output())
	if resource == nil || len(resource.GetPattern()) == 0 {
		return "", false
	}
	pattern := strings.Split(resource.GetPattern()[0], "/")
	if len(pattern) < 6 {
		return "", false
	}
	parent, _ := steps[j].Request["parent"].(string)
	if parent == "" || responsePlaceholder(parent) {
		return "", false
	}
	for _, earlier := range steps[:j] {
		md, err := scenario.Method(earlier.RPC)
		if err != nil {
			continue
		}
		if shape := createShapeOf(md); shape != nil {
			if name, ok := shape.composed(earlier.Request); ok && name == parent {
				return parent + "/" + pattern[len(pattern)-2], true
			}
		}
	}
	return "", false
}

func (s *site) createOps(chain []protoreflect.FieldDescriptor, path, text string) {
	put := func(op string, variant int, v string) {
		request, ok := setValue(s.request, chain, v)
		s.add(op, variant, path, request, ok)
	}
	for j := s.index - 1; j >= 0; j-- {
		earlier := s.base.scenario.Steps[j]
		if earlier.RPC != s.rpc {
			continue
		}
		if id, ok := get(earlier.Request, s.create.id); ok {
			if other, ok := id.(string); ok {
				put("create-id-collide", 0, other)
			}
		}
		break
	}
	for i, suffix := range []string{"_", ".", "~"} {
		put("create-id-charset", i, text+suffix)
	}
	segments := strings.Split(text, "/")
	last := segments[len(segments)-1]
	if offset, ok := freeTail(last, false, s.base.runPrefix); ok && strings.HasSuffix(last[:offset], "-") {
		segments[len(segments)-1] = last[:offset]
		put("create-id-charset", 3, strings.Join(segments, "/"))
	}
}

// pageSizeLimit returns the largest page size the policy allows for the base
// request, or 1000 when the policy does not bound it.
func (g *generator) pageSizeLimit(s *site, chain []protoreflect.FieldDescriptor) (int64, bool) {
	field := chain[0]
	if len(chain) != 1 {
		return 0, false
	}
	request, err := s.step.Example(g.vars[0])
	if err != nil {
		return 0, false
	}
	message := request.ProtoReflect()
	var largest int64
	switch field.Kind() {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		largest = math.MaxInt32
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		largest = math.MaxInt64
	default:
		return 0, false
	}
	allowed := func(v int64) bool {
		if largest == math.MaxInt32 {
			message.Set(field, protoreflect.ValueOfInt32(int32(v)))
		} else {
			message.Set(field, protoreflect.ValueOfInt64(v))
		}
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
		if err != nil {
			return false
		}
		for _, rt := range g.runtimes {
			if !g.engine.Decide(rt, "/"+s.rpc, wire).Allowed {
				return false
			}
		}
		return true
	}
	if allowed(largest) {
		return 1000, true
	}
	if !allowed(1) {
		return 0, false
	}
	lo, hi := int64(1), largest
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		if allowed(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, true
}

// target returns the resource a step addresses: the created name, the
// request's name or resource, or the name of a resource in the body.
func target(step scenario.Step, method protoreflect.MethodDescriptor) (string, bool) {
	if shape := createShapeOf(method); shape != nil {
		return shape.composed(step.Request)
	}
	for _, name := range []protoreflect.Name{"name", "resource"} {
		if field := method.Input().Fields().ByName(name); field != nil {
			if value, ok := get(step.Request, []protoreflect.FieldDescriptor{field}); ok {
				text, isText := value.(string)
				return text, isText
			}
		}
	}
	fields := method.Input().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if singular(field) && field.Message() != nil && resourceOf(field.Message()) != nil {
			if name := field.Message().Fields().ByName("name"); name != nil {
				if value, ok := get(step.Request, []protoreflect.FieldDescriptor{field, name}); ok {
					text, isText := value.(string)
					return text, isText
				}
			}
		}
	}
	return "", false
}

// currentEtag refers to the etag of the latest earlier response for the
// resource the site addresses.
func (s *site) currentEtag(chain []protoreflect.FieldDescriptor) (string, bool) {
	field := chain[len(chain)-1]
	var resource string
	if len(chain) > 1 {
		name := field.ContainingMessage().Fields().ByName("name")
		if name == nil {
			return "", false
		}
		value, _ := get(s.request, append(slices.Clone(chain[:len(chain)-1]), name))
		resource, _ = value.(string)
	} else {
		resource, _ = target(s.step, s.method)
	}
	if resource == "" {
		return "", false
	}
	for j := s.index - 1; j >= 0; j-- {
		earlier := s.base.scenario.Steps[j]
		method, err := scenario.Method(earlier.RPC)
		if err != nil {
			continue
		}
		etag := method.Output().Fields().ByName("etag")
		if etag == nil || !singular(etag) || etag.Kind() != field.Kind() {
			continue
		}
		if name, ok := target(earlier, method); ok && name == resource {
			return "${steps." + earlier.ID + ".response.etag}", true
		}
	}
	return "", false
}

func (s *site) maskOps(chain []protoreflect.FieldDescriptor, path, text string) {
	var paths []string
	if text != "" {
		paths = strings.Split(text, ",")
	}
	put := func(op string, variant int, p []string) {
		request, ok := setValue(s.request, chain, strings.Join(p, ","))
		s.add(op, variant, path, request, ok)
	}
	put("mask-path-unknown", 0, append(slices.Clone(paths), "zzUnknownField"))
	if len(paths) > 0 {
		put("mask-path-duplicate", 0, append(slices.Clone(paths), paths[0]))
	}
	if len(chain) != 1 {
		return
	}
	var body protoreflect.FieldDescriptor
	inputs := s.method.Input().Fields()
	for i := range inputs.Len() {
		field := inputs.Get(i)
		if singular(field) && field.Message() != nil && resourceOf(field.Message()) != nil &&
			(body == nil || field.Number() < body.Number()) {
			body = field
		}
	}
	if body == nil {
		return
	}
	fields := body.Message().Fields()
	ordered := make([]protoreflect.FieldDescriptor, fields.Len())
	for i := range ordered {
		ordered[i] = fields.Get(i)
	}
	slices.SortFunc(ordered, func(a, b protoreflect.FieldDescriptor) int { return int(a.Number() - b.Number()) })
	isSet := func(field protoreflect.FieldDescriptor) bool {
		_, ok := get(s.request, []protoreflect.FieldDescriptor{body, field})
		return ok
	}
	for _, rule := range []struct {
		op   string
		pick func(protoreflect.FieldDescriptor) bool
	}{
		{"mask-path-output-only", func(f protoreflect.FieldDescriptor) bool {
			return hasBehavior(f, annotations.FieldBehavior_OUTPUT_ONLY)
		}},
		{"mask-path-immutable", func(f protoreflect.FieldDescriptor) bool {
			return hasBehavior(f, annotations.FieldBehavior_IMMUTABLE)
		}},
		{"mask-path-unset-field", func(f protoreflect.FieldDescriptor) bool {
			return hasBehavior(f, annotations.FieldBehavior_OPTIONAL) && !isSet(f) &&
				s.allowed(string(body.Name())+"."+string(f.Name()))
		}},
	} {
		if i := slices.IndexFunc(ordered, rule.pick); i >= 0 {
			put(rule.op, 0, append(slices.Clone(paths), ordered[i].JSONName()))
		}
	}
	for i, p := range paths {
		first, _, _ := strings.Cut(p, ".")
		j := slices.IndexFunc(ordered, func(f protoreflect.FieldDescriptor) bool { return f.JSONName() == first })
		if j >= 0 && isSet(ordered[j]) {
			put("mask-path-drop", 0, slices.Delete(slices.Clone(paths), i, i+1))
			break
		}
	}
}

func (s *site) checksumOps(chain []protoreflect.FieldDescriptor, path string) {
	field := chain[len(chain)-1]
	sibling := field.ContainingMessage().Fields().ByName(protoreflect.Name(strings.TrimSuffix(string(field.Name()), "_crc32c")))
	if sibling == nil || sibling.Kind() != protoreflect.BytesKind || !singular(sibling) {
		return
	}
	put := func(variant int, v int64) {
		request, ok := setValue(s.request, chain, integer(field, v))
		s.add("checksum-variants", variant, path, request, ok)
	}
	data, set := get(s.request, append(slices.Clone(chain[:len(chain)-1]), sibling))
	encoded, isText := data.(string)
	var payload []byte
	known := !set
	if set && isText && !hasPlaceholder(encoded) {
		var err error
		if payload, err = base64.StdEncoding.DecodeString(encoded); err != nil {
			payload, err = base64.URLEncoding.DecodeString(encoded)
		}
		known = err == nil
	}
	if known {
		sum := int64(crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli)))
		put(0, sum)
		put(1, (sum+1)%(1<<32))
	}
	put(2, 0)
	if wideKind(field.Kind()) {
		put(3, 1<<32)
	}
}

func tier2Variant0(field protoreflect.FieldDescriptor) (any, bool) {
	switch {
	case !singular(field):
		return nil, false
	case messageName(field) == durationType:
		return "0s", true
	case messageName(field) == timestampType:
		return "1970-01-01T00:00:00Z", true
	case isMessage(field) && !wellKnownString(field):
		return map[string]any{}, true
	}
	return nil, false
}

func (s *site) oneofSwitch(chain []protoreflect.FieldDescriptor, path string, field protoreflect.FieldDescriptor) {
	oneof := field.ContainingOneof()
	if oneof == nil || oneof.IsSynthetic() {
		return
	}
	prefix := strings.TrimSuffix(path, string(field.Name()))
	members := oneof.Fields()
	for i := range members.Len() {
		other := members.Get(i)
		if other.Number() == field.Number() || !s.allowed(prefix+string(other.Name())) {
			continue
		}
		value, ok := tier2Variant0(other)
		if !ok {
			return
		}
		request, ok := edit(s.request, chain, func(any, bool) (any, bool) { return nil, false })
		if ok {
			request, ok = setValue(request, append(slices.Clone(chain[:len(chain)-1]), other), value)
		}
		s.add("oneof-switch", 0, path, request, ok)
		return
	}
}

func (s *site) mapOps(chain []protoreflect.FieldDescriptor, path string, value any, set bool) {
	field := chain[len(chain)-1]
	existing, isMap := value.(map[string]any)
	if (set && !isMap) || field.MapKey().Kind() != protoreflect.StringKind {
		return
	}
	valueField := field.MapValue()
	stringValues := valueField.Kind() == protoreflect.StringKind
	if !stringValues && !integerKind(valueField.Kind()) {
		return
	}
	put := func(op string, variant int, entries map[string]any, replace bool) {
		next := make(map[string]any)
		if !replace {
			for k, v := range existing {
				next[k] = deepCopy(v)
			}
		}
		for k, v := range entries {
			next[k] = v
		}
		request, ok := setValue(s.request, chain, next)
		s.add(op, variant, path, request, ok)
	}
	sample, sampleIndex := any("zz-value"), 0
	if !stringValues {
		sample, sampleIndex = integer(valueField, 1), 1
	}
	put("map-entry-add", sampleIndex, map[string]any{"zz-key": sample}, false)
	for i, k := range []string{"", "Zz", "zz.key", "ä", "k" + strings.Repeat("z", 63)} {
		put("map-key-invalid", i, map[string]any{k: sample}, false)
	}
	if stringValues {
		for i, v := range []string{"", strings.Repeat("z", 64), strings.Repeat("z", 16385)} {
			put("map-value-edge", i, map[string]any{"zz-key": v}, false)
		}
		many := make(map[string]any, 65)
		for i := range 65 {
			many["zz-k"+strconv.Itoa(i/10)+strconv.Itoa(i%10)] = "v"
		}
		put("map-many-entries", 0, many, true)
	} else {
		for i, v := range []int64{0, -1, 9999} {
			put("map-value-edge", 3+i, map[string]any{"zz-key": integer(valueField, v)}, false)
		}
	}
}

func (s *site) listOps(chain []protoreflect.FieldDescriptor, path string, value any, set bool) {
	field := chain[len(chain)-1]
	list, isList := value.([]any)
	if set && !isList {
		return
	}
	put := func(op string, items []any) {
		request, ok := setValue(s.request, chain, items)
		s.add(op, 0, path, request, ok)
	}
	if set {
		put("repeated-empty", []any{})
		if len(list) > 0 {
			put("repeated-duplicate", append(deepCopy(list).([]any), deepCopy(list[0])))
		}
		if len(list) >= 2 {
			reversed := deepCopy(list).([]any)
			slices.Reverse(reversed)
			put("repeated-reverse", reversed)
		}
	}
	if isMessage(field) && !wellKnownString(field) {
		items, _ := deepCopy(list).([]any)
		put("repeated-element-empty", append(items, map[string]any{}))
	}
}

func (s *site) intEdge(chain []protoreflect.FieldDescriptor, path string, field protoreflect.FieldDescriptor) {
	put := func(variant int, v any) {
		request, ok := setValue(s.request, chain, v)
		s.add("int-edge", variant, path, request, ok)
	}
	put(0, integer(field, 0))
	if !unsignedKind(field.Kind()) {
		put(1, integer(field, -1))
	}
	put(2, integer(field, 1))
	switch field.Kind() {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		put(3, math.MaxInt32)
		put(4, math.MinInt32)
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		put(3, math.MaxUint32)
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		put(3, strconv.FormatUint(math.MaxUint64, 10))
	default:
		put(3, strconv.FormatInt(math.MaxInt64, 10))
		put(4, strconv.FormatInt(math.MinInt64, 10))
	}
}

func (s *site) enumEdge(chain []protoreflect.FieldDescriptor, path string, field protoreflect.FieldDescriptor, value any, set bool) {
	put := func(variant int, v any) {
		request, ok := setValue(s.request, chain, v)
		s.add("enum-edge", variant, path, request, ok)
	}
	values := field.Enum().Values()
	current := protoreflect.EnumNumber(0)
	if set {
		switch v := value.(type) {
		case string:
			if ev := values.ByName(protoreflect.Name(v)); ev != nil {
				current = ev.Number()
			}
		case int:
			current = protoreflect.EnumNumber(v)
		}
	}
	put(0, 0)
	highest := protoreflect.EnumNumber(0)
	var declared []protoreflect.EnumValueDescriptor
	for i := range values.Len() {
		ev := values.Get(i)
		highest = max(highest, ev.Number())
		if ev.Number() != 0 && ev.Number() != current {
			declared = append(declared, ev)
		}
	}
	put(1, int64(highest)+1)
	slices.SortStableFunc(declared, func(a, b protoreflect.EnumValueDescriptor) int { return int(a.Number() - b.Number()) })
	for i, ev := range declared[:min(3, len(declared))] {
		put(2+i, string(ev.Name()))
	}
}
