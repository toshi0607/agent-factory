package main

import (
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

func scanHandlers(scenariosDir, handlersDir string) ([]sourceLine, error) {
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

	hits := []sourceLine{}
	root := os.DirFS(handlersDir)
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
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, file, data, parser.ParseComments|parser.SkipObjectResolution)
		if parsed != nil && ast.IsGenerated(parsed) {
			return nil
		}
		if err != nil {
			return err
		}
		lastLine := 0
		for node := range ast.Preorder(parsed) {
			if len(hits) == 50 {
				break
			}
			lit, ok := node.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				return err
			}
			line := fset.PositionFor(lit.Pos(), false).Line
			if line != lastLine && slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(value, text) }) {
				hits = append(hits, sourceLine{file, line})
				lastLine = line
			}
		}
		return nil
	})
	return hits, err
}
