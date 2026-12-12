package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"strconv"
	"strings"
)

const (
	grpcStatus = "google.golang.org/grpc/status"
	grpcCodes  = "google.golang.org/grpc/codes"
)

func importNames(tree *ast.File) map[string]string {
	imports := make(map[string]string)
	for _, spec := range tree.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(importPath)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name != "_" && name != "." {
			imports[name] = importPath
		}
	}
	return imports
}

func (p *sourcePackage) packageObject(pkg, name string) *ast.Object {
	for _, source := range p.parsed {
		if source.tree.Name.Name == pkg {
			if obj := source.tree.Scope.Lookup(name); obj != nil {
				return obj
			}
		}
	}
	return nil
}

func (s parsedSource) imported(p *sourcePackage, expr ast.Expr) string {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok || id.Obj != nil || s.imports[id.Name] == "" || p.packageObject(s.tree.Name.Name, id.Name) != nil ||
		s.receiverTypeParameter(id) {
		return ""
	}
	return s.imports[id.Name]
}

func (s parsedSource) receiverTypeParameter(id *ast.Ident) bool {
	// The parser leaves references to receiver type parameters unresolved.
	for _, decl := range s.tree.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv.NumFields() == 0 || id.Pos() < fn.Pos() || id.Pos() >= fn.End() {
			continue
		}
		recv := fn.Recv.List[0].Type
		if ptr, ok := recv.(*ast.StarExpr); ok {
			recv = ptr.X
		}
		var params []ast.Expr
		switch recv := recv.(type) {
		case *ast.IndexExpr:
			params = []ast.Expr{recv.Index}
		case *ast.IndexListExpr:
			params = recv.Indices
		}
		for _, param := range params {
			if name, ok := param.(*ast.Ident); ok && name.Name == id.Name {
				return true
			}
		}
		break
	}
	return false
}

func (s parsedSource) unimplemented(p *sourcePackage, rules reuseRules, expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fn := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		pkg := s.tree.Name.Name
		return fn.Name == "Unimplemented" && p.unchangedUnimplemented[pkg] &&
			(fn.Obj == nil || fn.Obj == p.packageObject(pkg, fn.Name)) && !s.receiverTypeParameter(fn) &&
			rules.arguments(call.Args)
	case *ast.SelectorExpr:
		switch fn.Sel.Name {
		case "Unimplemented":
			// Packages under services/ are what a patch may edit.
			importPath, services := s.imported(p, fn.X), p.module+"/services"
			return importPath != "" && importPath != services && !strings.HasPrefix(importPath, services+"/") &&
				rules.arguments(call.Args)
		case "Error", "Errorf":
			return s.statusCall(p, rules, fn, call.Args)
		case "Err":
			status, ok := ast.Unparen(fn.X).(*ast.CallExpr)
			if !ok || len(call.Args) != 0 {
				return false
			}
			newStatus, ok := ast.Unparen(status.Fun).(*ast.SelectorExpr)
			return ok && newStatus.Sel.Name == "New" && s.statusCall(p, rules, newStatus, status.Args)
		}
	}
	return false
}

func (s parsedSource) statusCall(p *sourcePackage, rules reuseRules, fn *ast.SelectorExpr, args []ast.Expr) bool {
	if s.imported(p, fn.X) != grpcStatus || len(args) == 0 {
		return false
	}
	code, ok := ast.Unparen(args[0]).(*ast.SelectorExpr)
	return ok && code.Sel.Name == "Unimplemented" && s.imported(p, code.X) == grpcCodes && rules.arguments(args[1:])
}

// Read base siblings only if the after package declares an Unimplemented function.
func (p *sourcePackage) findUnchangedUnimplemented(base *os.Root, dir string) error {
	want := make(map[string][]byte)
	for _, source := range p.parsed {
		obj := source.tree.Scope.Lookup("Unimplemented")
		if obj == nil {
			continue
		}
		if fn, ok := obj.Decl.(*ast.FuncDecl); ok && fn.Body != nil {
			want[source.tree.Name.Name] = source.data[source.pos.Offset(fn.Pos()):source.pos.Offset(fn.End())]
		}
	}
	if len(want) == 0 {
		return nil
	}
	names, err := dirNames(base, dir)
	if missingBasePath(err) {
		return nil
	}
	if err != nil {
		return errors.Join(errBase, err)
	}
	p.unchangedUnimplemented = make(map[string]bool)
	for _, name := range names {
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file := path.Join(dir, name)
		data, err := readBaseSource(base, file)
		if err != nil {
			return err
		}
		for _, decl := range want {
			if bytes.Contains(data, decl) {
				fset := token.NewFileSet()
				tree, err := parser.ParseFile(fset, file, data, 0)
				if err != nil {
					return errors.Join(errBase, err)
				}
				obj := tree.Scope.Lookup("Unimplemented")
				if obj != nil {
					if fn, ok := obj.Decl.(*ast.FuncDecl); ok {
						pos := fset.File(fn.Pos())
						if bytes.Equal(want[tree.Name.Name], data[pos.Offset(fn.Pos()):pos.Offset(fn.End())]) {
							p.unchangedUnimplemented[tree.Name.Name] = true
							delete(want, tree.Name.Name)
						}
					}
				}
				break
			}
		}
		if len(want) == 0 {
			break
		}
	}
	return nil
}
