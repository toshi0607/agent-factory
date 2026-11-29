package extpolicy

import (
	"fmt"
	"maps"
	"strings"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const maxDescriptorDepth = 32

func verifyReferenceCoverage(input protoreflect.MessageDescriptor, covered map[string]bool) error {
	return walkReferenceFields(input, "", make(map[protoreflect.FullName]bool), covered)
}

func walkReferenceFields(input protoreflect.MessageDescriptor, prefix string, ancestors map[protoreflect.FullName]bool, covered map[string]bool) error {
	name := input.FullName()
	if len(ancestors) >= maxDescriptorDepth || ancestors[name] || input.IsPlaceholder() {
		return fmt.Errorf("cannot verify all reference fields under %q", strings.TrimSuffix(prefix, "."))
	}
	ancestors[name] = true
	defer delete(ancestors, name)

	fields := input.Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		path := prefix + string(field.Name())
		if isReferenceField(field, prefix == "") && !covered[path] {
			return fmt.Errorf("reference field %q must appear in a resource expression or forbidden_fields", path)
		}
		if nested := nestedMessage(field); nested != nil {
			if err := walkReferenceFields(nested, path+".", ancestors, covered); err != nil {
				return err
			}
		}
	}
	return nil
}

func isReferenceField(field protoreflect.FieldDescriptor, topLevel bool) bool {
	if proto.HasExtension(field.Options(), annotations.E_ResourceReference) {
		return true
	}
	if topLevel && field.Kind() == protoreflect.StringKind {
		switch field.Name() {
		case "name", "parent", "resource":
			return true
		}
	}
	// The Secret Manager descriptor documents this resource by name but
	// omits the annotation on the field shared by all three CMEK forms.
	return field.FullName() == "google.cloud.secretmanager.v1.CustomerManagedEncryption.kms_key_name"
}

func nestedMessage(field protoreflect.FieldDescriptor) protoreflect.MessageDescriptor {
	if field.IsMap() {
		return field.MapValue().Message()
	}
	return field.Message()
}

func resolveFieldPath(input protoreflect.MessageDescriptor, path string) ([]protoreflect.FieldDescriptor, error) {
	var fields []protoreflect.FieldDescriptor
	for part := range strings.SplitSeq(path, ".") {
		if input == nil {
			return nil, fmt.Errorf("forbidden field %q does not resolve to a protobuf field", path)
		}
		field := input.Fields().ByName(protoreflect.Name(part))
		if field == nil {
			return nil, fmt.Errorf("forbidden field %q does not resolve to a protobuf field", path)
		}
		fields = append(fields, field)
		input = nestedMessage(field)
	}
	return fields, nil
}

// markRequestFields tracks field selection from request, including iteration
// over a repeated field. Literal text and shadowed variables cannot cover a path.
func markRequestFields(tree *ast.AST, node ast.Expr, scope map[string]string, covered map[string]bool) {
	if path, ok := strings.CutPrefix(requestPath(node, scope), "request."); ok {
		covered[path] = true
	}
	if node.Kind() != ast.ComprehensionKind {
		for _, child := range ast.NavigateExpr(tree, node).Children() {
			markRequestFields(tree, child, scope, covered)
		}
		return
	}
	comp := node.AsComprehension()
	iterRange := comp.IterRange()
	markRequestFields(tree, iterRange, scope, covered)
	markRequestFields(tree, comp.AccuInit(), scope, covered)

	inner := maps.Clone(scope)
	delete(inner, comp.AccuVar())
	markRequestFields(tree, comp.Result(), inner, covered)
	delete(inner, comp.IterVar())
	if tree.GetType(iterRange.ID()).Kind() == types.ListKind {
		inner[comp.IterVar()] = requestPath(iterRange, scope)
	}
	markRequestFields(tree, comp.LoopCondition(), inner, covered)
	markRequestFields(tree, comp.LoopStep(), inner, covered)
}

func requestPath(node ast.Expr, scope map[string]string) string {
	switch node.Kind() {
	case ast.IdentKind:
		return scope[node.AsIdent()]
	case ast.SelectKind:
		sel := node.AsSelect()
		if parent := requestPath(sel.Operand(), scope); parent != "" {
			return parent + "." + sel.FieldName()
		}
	case ast.CallKind:
		call := node.AsCall()
		if call.FunctionName() == operators.Index && len(call.Args()) == 2 {
			return requestPath(call.Args()[0], scope)
		}
	}
	return ""
}
