package extpolicy

import (
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// Runtime supplies the project, run prefix, and test member for one decision.
type Runtime struct {
	Project, Run, TestMember string
}

// Decision records the result and any routing and resource metadata.
type Decision struct {
	Allowed                             bool
	RuleID                              string // Empty when allowed.
	Reason                              string
	Service, Method, Category, Upstream string
	Resources                           []string // Resource names checked, in evaluation order.
	Forward                             []byte   // Deterministic protobuf encoding, set only when allowed.
}

const (
	maxRequestBytes       = 1 << 20
	maxResourceAuditBytes = 200
)

var (
	projectID    = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	runID        = regexp.MustCompile(`^[a-z][a-z0-9]{5,20}$`)
	memberDomain = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	nameSegment  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Validate checks the policy runtime values without including them in errors.
func (rt Runtime) Validate() error {
	if !projectID.MatchString(rt.Project) {
		return errors.New("invalid -project")
	}
	if !runID.MatchString(rt.Run) {
		return errors.New("invalid -run")
	}
	invalidMember := errors.New("invalid -test-member")
	if len(rt.TestMember) > 254 {
		return invalidMember
	}
	local, domain, _ := strings.Cut(rt.TestMember, "@")
	addr, err := mail.ParseAddress(rt.TestMember)
	if err != nil || addr.Address != rt.TestMember || len(local) > 64 || !memberDomain.MatchString(domain) {
		return invalidMember
	}
	return nil
}

// Decide evaluates the decoded request and, on success, returns its canonical encoding.
func (e *Engine) Decide(rt Runtime, fullMethod string, wire []byte) (d Decision) {
	if e == nil {
		return d.deny("method", "method is not allowed")
	}
	m, ok := e.methods[fullMethod]
	if !ok {
		return d.deny("method", "method is not allowed")
	}
	d = Decision{Service: m.service, Method: m.name, Category: m.category, Upstream: m.upstream, RuleID: "decode"}
	defer func() {
		if recover() != nil {
			d = d.deny(d.RuleID, "request evaluation failed")
		}
	}()

	if len(wire) > maxRequestBytes {
		return d.deny("decode", "request exceeds 1 MiB")
	}
	msg := m.input.New()
	// Extensions are outside the declared input fields and must stay unknown.
	if err := (proto.UnmarshalOptions{Resolver: &protoregistry.Types{}, RecursionLimit: 100}).Unmarshal(wire, msg.Interface()); err != nil {
		return d.deny("decode", "invalid protobuf request")
	}
	d.RuleID = "unknown-field"
	if hasUnknown(msg) {
		return d.deny("unknown-field", "request contains unknown protobuf fields")
	}
	for _, field := range m.forbidden {
		d.RuleID = "forbidden-field:" + field.path
		if isSet(msg, field.fields) {
			return d.deny(d.RuleID, "forbidden field is set")
		}
	}
	d.RuleID = "decode"
	if rt.Validate() != nil {
		return d.deny("decode", "invalid policy runtime")
	}

	activation := map[string]any{"request": msg.Interface()}
	patternVars := strings.NewReplacer("{project}", rt.Project, "{run}", rt.Run)
	for _, resource := range m.resources {
		d.RuleID = "resource:" + resource.id
		value, _, err := resource.program.Eval(activation)
		if err != nil {
			return d.deny(d.RuleID, "resource expression failed")
		}
		if reason := d.checkResources(value, patternVars.Replace(resource.pattern)); reason != "" {
			return d.deny(d.RuleID, reason)
		}
	}

	if len(m.conditions) > 0 {
		activation["project"], activation["run"] = rt.Project, rt.Run
		for name, values := range e.lists {
			resolved := make([]string, len(values))
			for i, value := range values {
				resolved[i] = strings.ReplaceAll(value, "{test_member}", rt.TestMember)
			}
			activation[name] = resolved
		}
	}
	for _, condition := range m.conditions {
		d.RuleID = "condition:" + condition.id
		value, _, err := condition.program.Eval(activation)
		passed, isBool := value.(types.Bool)
		if err != nil || !isBool || !bool(passed) {
			return d.deny(d.RuleID, "condition did not evaluate to true")
		}
	}
	d.RuleID = "decode"
	forward, err := (proto.MarshalOptions{Deterministic: true}).Marshal(msg.Interface())
	if err != nil {
		return d.deny("decode", "request could not be encoded")
	}
	d.Allowed, d.RuleID, d.Forward = true, "", forward
	return d
}

func (d Decision) deny(ruleID, reason string) Decision {
	d.Allowed, d.Forward = false, nil
	d.RuleID, d.Reason = ruleID, reason
	if strings.HasPrefix(ruleID, "resource:") {
		for i, name := range d.Resources {
			end := min(len(name), maxResourceAuditBytes)
			for end > 0 && end < len(name) && !utf8.RuneStart(name[end]) {
				end--
			}
			d.Resources[i] = name[:end]
		}
	}
	return d
}

func (d *Decision) checkResources(value ref.Val, pattern string) string {
	check := func(value ref.Val) string {
		resource, ok := value.(types.String)
		if !ok {
			return "resource expression did not yield a string"
		}
		name := string(resource)
		d.Resources = append(d.Resources, name)
		if !matchResource(pattern, name) {
			return fmt.Sprintf("resource name %q does not match pattern", name[:min(len(name), maxResourceAuditBytes)])
		}
		return ""
	}
	list, ok := value.(traits.Lister)
	if !ok {
		return check(value)
	}
	iter := list.Iterator()
	for {
		more, ok := iter.HasNext().(types.Bool)
		if !ok {
			return "resource list iteration failed"
		}
		if !more {
			return ""
		}
		if reason := check(iter.Next()); reason != "" {
			return reason
		}
	}
}

func matchResource(pattern, name string) bool {
	for segment := range strings.SplitSeq(name, "/") {
		expected, rest, _ := strings.Cut(pattern, "/")
		pattern = rest
		if segment == "" || segment == "." || segment == ".." || strings.Contains(segment, "%") {
			return false
		}
		prefix, suffix, wildcard := strings.Cut(expected, "*")
		if !wildcard {
			if segment != expected {
				return false
			}
			continue
		}
		afterPrefix, ok := strings.CutPrefix(segment, prefix)
		if !ok {
			return false
		}
		capture, ok := strings.CutSuffix(afterPrefix, suffix)
		if !ok || !nameSegment.MatchString(capture) {
			return false
		}
	}
	return pattern == ""
}

func hasUnknown(msg protoreflect.Message) bool {
	if len(msg.GetUnknown()) != 0 {
		return true
	}
	found := false
	msg.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if nestedMessage(field) != nil {
			found = anyMessage(field, value, hasUnknown)
		}
		return !found
	})
	return found
}

func isSet(msg protoreflect.Message, path []protoreflect.FieldDescriptor) bool {
	field := path[0]
	if !msg.Has(field) {
		return false
	}
	return len(path) == 1 || anyMessage(field, msg.Get(field), func(nested protoreflect.Message) bool {
		return isSet(nested, path[1:])
	})
}

func anyMessage(field protoreflect.FieldDescriptor, value protoreflect.Value, match func(protoreflect.Message) bool) bool {
	switch {
	case field.IsMap():
		found := false
		value.Map().Range(func(_ protoreflect.MapKey, entry protoreflect.Value) bool {
			found = match(entry.Message())
			return !found
		})
		return found
	case field.IsList():
		list := value.List()
		for i := range list.Len() {
			if match(list.Get(i).Message()) {
				return true
			}
		}
		return false
	default:
		return match(value.Message())
	}
}
