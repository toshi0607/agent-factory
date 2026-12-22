package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"unicode"
)

type sourceFile struct {
	name string
	data []byte
}

type parsedSource struct {
	sourceFile
	tree    *ast.File
	pos     *token.File
	imports map[string]string
}

type sourcePackage struct {
	module                 string
	sources                []sourceFile
	fset                   *token.FileSet
	parsed                 map[string]parsedSource
	rules                  map[string]reuseRules
	unchangedUnimplemented map[string]bool
}

func newSourcePackage() *sourcePackage {
	return &sourcePackage{fset: token.NewFileSet(), rules: make(map[string]reuseRules)}
}

func (p *sourcePackage) parse() error {
	if p.parsed != nil {
		return nil
	}
	p.parsed = make(map[string]parsedSource, len(p.sources))
	for _, file := range p.sources {
		// The parser resolves same-file lexical declarations without loading imports.
		tree, err := parser.ParseFile(p.fset, file.name, file.data, parser.ParseComments)
		if err != nil {
			return err
		}
		p.parsed[file.name] = parsedSource{file, tree, p.fset.File(tree.Pos()), importNames(tree)}
	}
	return nil
}

func (s parsedSource) offset(p position) (int, bool) {
	if p.line > s.pos.LineCount() {
		return 0, false
	}
	start := s.pos.Offset(s.pos.LineStart(p.line))
	end := s.pos.Size()
	if p.line < s.pos.LineCount() {
		end = s.pos.Offset(s.pos.LineStart(p.line+1)) - 1
	}
	if p.column-1 > end-start {
		return 0, false
	}
	return start + p.column - 1, true
}

func (s parsedSource) bounds(b blockRange) (token.Pos, token.Pos, bool) {
	if !b.valid() {
		return token.NoPos, token.NoPos, false
	}
	start, a := s.offset(b.start)
	end, z := s.offset(b.end)
	return s.pos.Pos(start), s.pos.Pos(end), a && z
}

type span struct{ start, end token.Pos }
type spans []span

func (s parsedSource) overlapsCode(ranges spans, start, end token.Pos) bool {
	i, _ := slices.BinarySearchFunc(ranges, start, func(s span, start token.Pos) int {
		if s.end <= start {
			return -1
		}
		return 1
	})
	for _, code := range ranges[i:] {
		lo, hi := max(start, code.start), min(end, code.end)
		if lo >= hi {
			break
		}
		if len(bytes.TrimSpace(s.data[s.pos.Offset(lo):s.pos.Offset(hi)])) != 0 {
			return true
		}
	}
	return false
}

func (s parsedSource) addedCode(lines []lineRange) spans {
	var comments, code spans
	for _, group := range s.tree.Comments {
		for _, comment := range group.List {
			start, end := comment.Pos(), comment.End()
			// The AST drops carriage returns from comment text.
			data := s.data[s.pos.Offset(start):]
			if bytes.HasPrefix(data, []byte("//")) {
				if i := bytes.IndexByte(data, '\n'); i >= 0 {
					end = start + token.Pos(i)
				} else {
					end = s.pos.Pos(len(s.data))
				}
			} else if i := bytes.Index(data[2:], []byte("*/")); i >= 0 {
				end = start + token.Pos(i+4)
			}
			comments = append(comments, span{start, end})
		}
	}
	keep := func(start, end token.Pos) {
		raw := s.data[s.pos.Offset(start):s.pos.Offset(end)]
		left := bytes.TrimLeftFunc(raw, unicode.IsSpace)
		if content := bytes.TrimRightFunc(left, unicode.IsSpace); len(content) > 0 {
			start += token.Pos(len(raw) - len(left))
			code = append(code, span{start, start + token.Pos(len(content))})
		}
	}
	for _, lines := range lines {
		for line := lines.start; line < min(lines.end, s.pos.LineCount()+1); line++ {
			start, end := s.pos.LineStart(line), s.pos.Pos(len(s.data))
			if line < s.pos.LineCount() {
				end = s.pos.LineStart(line + 1)
			}
			for len(comments) != 0 && comments[0].end <= start {
				comments = comments[1:]
			}
			for _, c := range comments {
				if c.start >= end {
					break
				}
				if start < c.start {
					keep(start, c.start)
				}
				start = max(start, c.end)
			}
			if start < end {
				keep(start, end)
			}
		}
	}
	return code
}

func (s parsedSource) allowed(p *sourcePackage, importPath string, profile map[string][]block, added spans, start, end token.Pos) bool {
	var addedExpr bool
	var statements []ast.Stmt
	ast.Inspect(s.tree, func(n ast.Node) bool {
		if n == nil || n.End() <= start || n.Pos() >= end {
			return false
		}
		if expr, ok := n.(ast.Expr); ok {
			addedExpr = addedExpr || s.overlapsCode(added, max(start, expr.Pos()), min(end, expr.End()))
		}
		if stmt, ok := n.(ast.Stmt); ok && stmt.Pos() >= start {
			// The braces and case labels delimit coverage blocks. Their
			// statements are visited independently.
			switch stmt.(type) {
			case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
			default:
				statements = append(statements, stmt)
			}
		}
		return true
	})
	if len(statements) == 0 {
		return !addedExpr
	}
	rules := p.reuse(s.tree.Name.Name, importPath, profile)
	reuse, unimplemented, hasReturn := true, true, false
	for _, stmt := range statements {
		switch stmt := stmt.(type) {
		case *ast.ReturnStmt:
			hasReturn = true
			last := len(stmt.Results) - 1
			for _, value := range stmt.Results[:max(0, last)] {
				if !rules.value(value) {
					return false
				}
			}
			if last < 0 {
				unimplemented = false
				continue
			}
			value := stmt.Results[last]
			reuse = reuse && rules.value(value)
			unimplemented = unimplemented && s.unimplemented(p, rules, value)
		case *ast.ExprStmt:
			if !rules.unlock(stmt.X) {
				return false
			}
		default:
			return false
		}
	}
	return reuse || (unimplemented && hasReturn)
}

// Use local type information to distinguish same-package methods from
// imported methods, interface dispatch, and function-valued fields. Imports
// are deliberately left unresolved: the check never loads dependencies.
type reuseRules struct {
	info         types.Info
	executed     map[token.Pos]bool
	importedType map[token.Pos]bool
}

func (p *sourcePackage) reuse(pkg, importPath string, profile map[string][]block) reuseRules {
	if rules, ok := p.rules[pkg]; ok {
		return rules
	}
	rules := reuseRules{
		info:         types.Info{Uses: make(map[*ast.Ident]types.Object), Selections: make(map[*ast.SelectorExpr]*types.Selection)},
		executed:     make(map[token.Pos]bool),
		importedType: make(map[token.Pos]bool),
	}
	var files []*ast.File
	methods := make(map[string]int)
	for _, file := range p.sources {
		s := p.parsed[file.name]
		if s.tree.Name.Name != pkg {
			continue
		}
		files = append(files, s.tree)
		for _, d := range s.tree.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil {
				methods[fn.Name.Name]++
			}
		}
	}
	cfg := types.Config{Error: func(error) {}}
	_, _ = cfg.Check(importPath, p.fset, files, &rules.info)
	for _, file := range files {
		rules.recordImportedTypes(file)
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || (fn.Recv != nil && methods[fn.Name.Name] != 1) {
				continue
			}
			pos := p.fset.File(fn.Pos())
			if fullyExecuted(pos, fn.Body, profile[pos.Name()]) {
				rules.executed[fn.Name.Pos()] = true
			}
		}
	}
	p.rules[pkg] = rules
	return rules
}

// Record explicit imported types by the position of the variable or field name.
func (r reuseRules) recordImportedTypes(file *ast.File) {
	ast.Inspect(file, func(n ast.Node) bool {
		var names []*ast.Ident
		var expr ast.Expr
		switch n := n.(type) {
		case *ast.ValueSpec:
			names, expr = n.Names, n.Type
		case *ast.Field:
			names, expr = n.Names, n.Type
		default:
			return true
		}
		expr = ast.Unparen(expr)
		if ptr, ok := expr.(*ast.StarExpr); ok {
			expr = ast.Unparen(ptr.X)
		}
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, _ := sel.X.(*ast.Ident)
		if _, ok := r.info.Uses[id].(*types.PkgName); !ok {
			return true
		}
		if len(names) == 0 {
			r.importedType[sel.Sel.Pos()] = true
		}
		for _, name := range names {
			r.importedType[name.Pos()] = true
		}
		return true
	})
}

func fullyExecuted(file *token.File, body *ast.BlockStmt, blocks []block) bool {
	positionOf := func(pos token.Pos) position {
		p := file.PositionFor(pos, false)
		return position{p.Line, p.Column}
	}
	start, end := positionOf(body.Pos()), positionOf(body.End())
	i, _ := slices.BinarySearchFunc(blocks, start, func(b block, pos position) int {
		return comparePosition(b.start, pos)
	})
	seen := false
	for _, b := range blocks[i:] {
		if comparePosition(b.start, end) >= 0 {
			break
		}
		if comparePosition(b.end, end) <= 0 {
			if b.count == 0 {
				return false
			}
			seen = true
		}
	}
	return seen
}

func callable(expr ast.Expr) ast.Expr {
	switch e := ast.Unparen(expr).(type) {
	case *ast.IndexExpr:
		return ast.Unparen(e.X)
	case *ast.IndexListExpr:
		return ast.Unparen(e.X)
	default:
		return e
	}
}

func (r reuseRules) unlock(expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Unlock" && sel.Sel.Name != "RUnlock") || !lockReceiver(sel.X) {
		return false
	}
	if selection := r.info.Selections[sel]; selection != nil {
		fn, ok := selection.Obj().(*types.Func)
		return ok && r.executed[fn.Pos()]
	}
	return r.importedLock(sel.X, sel.Sel.Name)
}

func (r reuseRules) importedLock(expr ast.Expr, method string) bool {
	var receiver *types.Var
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		receiver, _ = r.info.Uses[e].(*types.Var)
	case *ast.SelectorExpr:
		if selection := r.info.Selections[e]; selection != nil {
			receiver, _ = selection.Obj().(*types.Var)
		}
	}
	if receiver == nil {
		return false
	}
	if r.importedType[receiver.Pos()] {
		return true
	}

	typ := types.Unalias(receiver.Type())
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem()
	}
	strct, ok := typ.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	// A local member or an ambiguous local lookup cannot prove promotion.
	if obj, index, _ := types.LookupFieldOrMethod(receiver.Type(), true, nil, method); obj != nil || index != nil {
		return false
	}
	for i := 0; i < strct.NumFields(); i++ {
		field := strct.Field(i)
		if field.Embedded() && r.importedType[field.Pos()] {
			return true
		}
	}
	return false
}

// lockReceiver reports whether expr is built only from identifiers, field
// selectors, and parentheses, so evaluating it has no side effects.
func lockReceiver(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return true
	case *ast.ParenExpr:
		return lockReceiver(e.X)
	case *ast.SelectorExpr:
		return lockReceiver(e.X)
	default:
		return false
	}
}

func (r reuseRules) value(expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return true
	case *ast.SelectorExpr:
		if selection := r.info.Selections[e]; selection != nil && selection.Kind() != types.FieldVal {
			return false
		}
		id, _ := ast.Unparen(e.X).(*ast.Ident)
		_, imported := r.info.Uses[id].(*types.PkgName)
		return !imported && r.value(e.X)
	case *ast.UnaryExpr:
		return e.Op == token.AND && r.value(e.X)
	case *ast.BasicLit:
		return e.Value == "0" || e.Value == `""` || e.Value == "``"
	case *ast.CompositeLit:
		return len(e.Elts) == 0
	case *ast.CallExpr:
		if !r.executedCall(e.Fun) {
			return false
		}
		for _, arg := range e.Args {
			if !r.value(arg) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (r reuseRules) arguments(args []ast.Expr) bool {
	for _, arg := range args {
		if lit, ok := ast.Unparen(arg).(*ast.BasicLit); !(ok && lit.Kind == token.STRING) && !r.value(arg) {
			return false
		}
	}
	return true
}

func (r reuseRules) executedCall(expr ast.Expr) bool {
	var obj types.Object
	switch fun := callable(expr).(type) {
	case *ast.Ident:
		obj = r.info.Uses[fun]
	case *ast.SelectorExpr:
		if selection := r.info.Selections[fun]; selection != nil && r.value(fun.X) {
			obj = selection.Obj()
		}
	}
	fn, ok := obj.(*types.Func)
	return ok && r.executed[fn.Pos()]
}
