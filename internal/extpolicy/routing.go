package extpolicy

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// routingParam is a request field that Google's clients send in the implicit
// routing header.
type routingParam struct {
	key  string
	path []protoreflect.FieldDescriptor
}

var pathVariable = regexp.MustCompile(`\{([A-Za-z0-9_.]+)(?:=[^{}]*)?\}`)

// routingParams returns the path template variables of a method's HTTP rule,
// including its additional bindings, in order and without duplicates. A method
// without an HTTP rule has none.
func routingParams(md protoreflect.MethodDescriptor) ([]routingParam, error) {
	// An explicit routing rule replaces the implicit header. No supported
	// service uses one, so refuse it rather than send the wrong header.
	if proto.HasExtension(md.Options(), annotations.E_Routing) {
		return nil, errors.New("google.api.routing is not supported")
	}
	rule, _ := proto.GetExtension(md.Options(), annotations.E_Http).(*annotations.HttpRule)
	var params []routingParam
	for _, binding := range append([]*annotations.HttpRule{rule}, rule.GetAdditionalBindings()...) {
		for _, match := range pathVariable.FindAllStringSubmatch(httpPath(binding), -1) {
			key := match[1]
			if slices.ContainsFunc(params, func(p routingParam) bool { return p.key == key }) {
				continue
			}
			path := stringFieldPath(md.Input(), key)
			if path == nil {
				return nil, fmt.Errorf("HTTP path variable %q does not resolve to a string field", key)
			}
			params = append(params, routingParam{key, path})
		}
	}
	return params, nil
}

func httpPath(rule *annotations.HttpRule) string {
	switch pattern := rule.GetPattern().(type) {
	case *annotations.HttpRule_Get:
		return pattern.Get
	case *annotations.HttpRule_Put:
		return pattern.Put
	case *annotations.HttpRule_Post:
		return pattern.Post
	case *annotations.HttpRule_Delete:
		return pattern.Delete
	case *annotations.HttpRule_Patch:
		return pattern.Patch
	case *annotations.HttpRule_Custom:
		return pattern.Custom.GetPath()
	default:
		return ""
	}
}

// stringFieldPath resolves a dotted path of singular fields that ends in a string.
func stringFieldPath(input protoreflect.MessageDescriptor, key string) []protoreflect.FieldDescriptor {
	var path []protoreflect.FieldDescriptor
	for part := range strings.SplitSeq(key, ".") {
		if input == nil {
			return nil
		}
		field := input.Fields().ByName(protoreflect.Name(part))
		if field == nil || field.Cardinality() == protoreflect.Repeated {
			return nil
		}
		path = append(path, field)
		input = field.Message()
	}
	if path[len(path)-1].Kind() != protoreflect.StringKind {
		return nil
	}
	return path
}

// encodeRouting escapes the values as Google's generated clients do.
func encodeRouting(params []routingParam, msg protoreflect.Message) string {
	pairs := make([]string, len(params))
	for i, param := range params {
		last := len(param.path) - 1
		parent := msg
		for _, field := range param.path[:last] {
			parent = parent.Get(field).Message()
		}
		pairs[i] = param.key + "=" + url.QueryEscape(parent.Get(param.path[last]).String())
	}
	return strings.Join(pairs, "&")
}
