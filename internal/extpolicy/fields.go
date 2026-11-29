package extpolicy

import (
	"fmt"
	"maps"
	"strings"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type fieldSet map[string]bool

func (fields fieldSet) allows(path string) bool {
	if fields[path] {
		return true
	}
	for {
		if fields[path+".*"] {
			return true
		}
		i := strings.LastIndexByte(path, '.')
		if i < 0 {
			return false
		}
		path = path[:i]
	}
}

func verifyReferenceCoverage(field protoreflect.FieldDescriptor, path string, covered map[string]bool) error {
	if isReferenceField(field) && !covered[path] {
		return fmt.Errorf("reference field %q must appear in a resource or condition expression", path)
	}
	return nil
}

func verifyWildcardCoverage(input protoreflect.MessageDescriptor, prefix string, covered map[string]bool, maxCoveredLen int, seen map[protoreflect.FullName]bool) error {
	if input.IsPlaceholder() {
		return fmt.Errorf("cannot verify reference fields under %q", strings.TrimSuffix(prefix, "."))
	}
	// Once no covered path can extend this prefix, visit each descriptor
	// only once. Recursive messages with no reference fields are safe here.
	if len(prefix) > maxCoveredLen {
		name := input.FullName()
		if seen[name] {
			return nil
		}
		seen[name] = true
	}

	fields := input.Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		path := prefix + string(field.Name())
		if err := verifyReferenceCoverage(field, path, covered); err != nil {
			return err
		}
		if nested := nestedMessage(field); nested != nil {
			if err := verifyWildcardCoverage(nested, path+".", covered, maxCoveredLen, seen); err != nil {
				return err
			}
		}
	}
	return nil
}

func isReferenceField(field protoreflect.FieldDescriptor) bool {
	if proto.HasExtension(field.Options(), annotations.E_ResourceReference) {
		return true
	}
	name := string(field.Name())
	if field.IsMap() {
		return strings.HasSuffix(name, "tags")
	}
	if message := field.Message(); message != nil && message.FullName() == "google.type.Expr" {
		return true
	}
	if field.Kind() != protoreflect.StringKind {
		return false
	}
	switch name {
	case "name", "parent", "resource", "members", "member", "role", "principal", "filter":
		return true
	}
	for _, suffix := range []string{"_name", "_id", "topic", "url", "uri", "endpoint", "email", "key"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func nestedMessage(field protoreflect.FieldDescriptor) protoreflect.MessageDescriptor {
	if field.IsMap() {
		return field.MapValue().Message()
	}
	return field.Message()
}

func resolveFieldPath(input protoreflect.MessageDescriptor, path string) protoreflect.FieldDescriptor {
	var field protoreflect.FieldDescriptor
	for part := range strings.SplitSeq(path, ".") {
		if input == nil {
			return nil
		}
		field = input.Fields().ByName(protoreflect.Name(part))
		if field == nil {
			return nil
		}
		input = nestedMessage(field)
	}
	return field
}

// markRequestFields tracks field selection from request, including iteration
// over a repeated field. Literal text and shadowed variables cannot cover a path.
func markRequestFields(tree *ast.AST, node ast.Expr, scope map[string]string, covered map[string]bool) {
	if path, ok := strings.CutPrefix(requestPath(tree, node, scope), "request."); ok {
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
		inner[comp.IterVar()] = requestPath(tree, iterRange, scope)
	}
	markRequestFields(tree, comp.LoopCondition(), inner, covered)
	markRequestFields(tree, comp.LoopStep(), inner, covered)
}

func requestPath(tree *ast.AST, node ast.Expr, scope map[string]string) string {
	switch node.Kind() {
	case ast.IdentKind:
		return scope[node.AsIdent()]
	case ast.SelectKind:
		sel := node.AsSelect()
		if parent := requestPath(tree, sel.Operand(), scope); parent != "" {
			if receiverKind(tree, sel.Operand()) == types.MapKind {
				return parent
			}
			return parent + "." + sel.FieldName()
		}
	case ast.CallKind:
		call := node.AsCall()
		switch call.FunctionName() {
		case overloads.TypeConvertDyn:
			return requestPath(tree, call.Args()[0], scope)
		case operators.Index:
			receiver, index := call.Args()[0], call.Args()[1]
			parent := requestPath(tree, receiver, scope)
			if parent == "" {
				return ""
			}
			switch receiverKind(tree, receiver) {
			case types.MapKind, types.ListKind:
				return parent
			default:
				if index.Kind() == ast.LiteralKind {
					if name, ok := index.AsLiteral().(types.String); ok {
						return parent + "." + string(name)
					}
				}
				return parent + ".*" // A computed protobuf field name cannot be validated.
			}
		}
	case ast.ComprehensionKind:
		if macro, ok := tree.SourceInfo().GetMacroCall(node.ID()); ok && macro.AsCall().FunctionName() == operators.Filter {
			iterRange := node.AsComprehension().IterRange()
			if tree.GetType(iterRange.ID()).Kind() == types.ListKind {
				return requestPath(tree, iterRange, scope)
			}
		}
	}
	return ""
}

func receiverKind(tree *ast.AST, node ast.Expr) types.Kind {
	for node.Kind() == ast.CallKind && node.AsCall().FunctionName() == overloads.TypeConvertDyn {
		node = node.AsCall().Args()[0]
	}
	return tree.GetType(node.ID()).Kind()
}
