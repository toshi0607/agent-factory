package main

import (
	"bytes"
	"cmp"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/toshi0607/agent-factory/internal/recording"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

type sourceLine struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// scanHandlers reports string constants that contain corpus text in handler
// files that are new or changed relative to baseDir.
func scanHandlers(scenariosDir, handlersDir, baseDir string) ([]sourceLine, error) {
	for _, dir := range []string{scenariosDir, handlersDir} {
		info, err := os.Stat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("expected a directory")
		}
	}
	scenarios, violations, err := scenario.Load(scenariosDir)
	if err != nil {
		return nil, err
	}
	if len(violations) != 0 {
		return nil, errors.New("invalid training scenarios")
	}
	texts := []string{recording.ExampleProject, "123456789012"}
	for _, s := range scenarios {
		_, slug, _ := strings.Cut(s.Name, "/")
		if len(slug) >= 8 {
			texts = append(texts, slug)
		}
	}
	contains := func(value string) bool {
		return slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(value, text) })
	}

	hits := []sourceLine{}
	root, base := os.DirFS(handlersDir), os.DirFS(baseDir)
	err = fs.WalkDir(root, ".", func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(file, ".go") ||
			strings.HasSuffix(file, ".gen.go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("expected a regular Go source file")
		}
		data, err := fs.ReadFile(root, file)
		if err != nil {
			return err
		}
		previous, err := fs.ReadFile(base, file)
		switch {
		case err == nil && bytes.Equal(previous, data):
			return nil
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return err
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, file, data, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		lastLine := 0
		var unquoteErr error
		unquote := func(lit *ast.BasicLit) (string, bool) {
			value, err := strconv.Unquote(lit.Value)
			unquoteErr = cmp.Or(unquoteErr, err)
			return value, err == nil
		}
		report := func(pos token.Pos, value string) {
			line := fset.PositionFor(pos, false).Line
			if len(hits) < 50 && line != lastLine && contains(value) {
				hits = append(hits, sourceLine{file, line})
				lastLine = line
			}
		}
		var visit func(ast.Node) bool
		visit = func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.BinaryExpr:
				if node.Op != token.ADD {
					return true
				}
				// Fold each run of adjacent string literals in a + chain.
				var run strings.Builder
				var start token.Pos
				for _, operand := range addOperands(node) {
					lit, ok := operand.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						if start.IsValid() {
							report(start, run.String())
							run.Reset()
							start = token.NoPos
						}
						ast.Inspect(operand, visit)
						continue
					}
					value, ok := unquote(lit)
					if !ok {
						continue
					}
					if !start.IsValid() {
						start = lit.Pos()
					}
					run.WriteString(value)
				}
				if start.IsValid() {
					report(start, run.String())
				}
				return false
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if value, ok := unquote(node); ok {
						report(node.Pos(), value)
					}
				}
			}
			return true
		}
		ast.Inspect(parsed, visit)
		return unquoteErr
	})
	return hits, err
}

// addOperands flattens a chain of + expressions, including parenthesized ones.
func addOperands(expr ast.Expr) []ast.Expr {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		if inner := ast.Unparen(e); isAdd(inner) {
			return addOperands(inner)
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return append(addOperands(e.X), addOperands(e.Y)...)
		}
	}
	return []ast.Expr{ast.Unparen(expr)}
}

func isAdd(expr ast.Expr) bool {
	binary, ok := expr.(*ast.BinaryExpr)
	return ok && binary.Op == token.ADD
}
