package patchcheck

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"
)

const (
	timePackage      = "time"
	contextPackage   = "context"
	timestampPackage = "google.golang.org/protobuf/types/known/timestamppb"
	grpcPackage      = "google.golang.org/grpc"
	emuPackage       = "internal/emu" // Below the product's module path.

	clockCategory   = "real clock use in a service"
	networkCategory = "network import in a service"
	systemCategory  = "system import in a service"
)

var (
	// These read or wait for the real clock, which the emulator's virtual clock
	// does not control.
	clockCalls = map[string][]string{
		timePackage:      {"Now", "Since", "Until", "Sleep", "After", "AfterFunc", "NewTimer", "NewTicker", "Tick"},
		contextPackage:   {"WithTimeout", "WithDeadline", "WithTimeoutCause", "WithDeadlineCause"},
		timestampPackage: {"Now"},
	}
	// These open connections, or reach the clock and the network below the
	// standard library. Each entry covers the packages below it as well.
	bannedImports = map[string]string{
		"net": networkCategory, "crypto/tls": networkCategory, "golang.org/x/net": networkCategory,
		"os/exec": systemCategory, "syscall": systemCategory, "unsafe": systemCategory, "C": systemCategory,
		"golang.org/x/sys": systemCategory,
	}
	// The generated registration needs the root package and handlers return
	// status errors. The rest of the module is client, server and transport code.
	allowedGRPC = []string{grpcPackage, grpcPackage + "/codes", grpcPackage + "/status"}
	grpcDials   = []string{"NewClient", "Dial", "DialContext"}
	// Only the emulator's command may choose the clock and the dispatch route.
	// Services send requests with Deliver, not with Dispatch.
	emuControls = []string{"Advance", "UseVirtualClock", "UseRealClock", "SetDispatchVia", "Dispatch"}
)

// bannedImport returns the rejection category of an import that a clocked
// service may not have, or an empty string.
func bannedImport(imported string) string {
	// net/url only parses and builds addresses; handlers need it to validate targets.
	if imported == "net/url" {
		return ""
	}
	for root, category := range bannedImports {
		if within(imported, root) {
			return category
		}
	}
	if within(imported, grpcPackage) && !slices.Contains(allowedGRPC, imported) {
		return networkCategory
	}
	return ""
}

func within(imported, root string) bool {
	return imported == root || strings.HasPrefix(imported, root+"/")
}

// CheckSources vets every Go file below services/ that differs between two
// commits or trees in dir, tests included. clocked names the service
// directories whose timers and outbound requests must go through the emulator
// packages. The whole file counts, not only the changed lines, because an added
// import or alias can change what the other lines mean. This is a lint for
// mistakes, not a containment boundary: the replay sandbox has no network.
func CheckSources(dir, before, after string, clocked []string) (int, error) {
	changed, err := Git(dir, nil, "diff-tree", "-r", "--name-only", "--no-commit-id", "--no-renames",
		"--diff-filter=d", "-z", before, after, "--", "services")
	if err != nil {
		return 2, err
	}
	for name := range strings.SplitSeq(strings.TrimSuffix(string(changed), "\x00"), "\x00") {
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		source, err := Git(dir, nil, "cat-file", "blob", after+":"+name)
		if err != nil {
			return 2, err
		}
		service, _, _ := strings.Cut(strings.TrimPrefix(name, "services/"), "/")
		if err := checkSource(name, source, slices.Contains(clocked, service)); err != nil {
			return 1, err
		}
	}
	return 0, nil
}

func checkSource(name string, source []byte, clocked bool) error {
	file, err := parser.ParseFile(token.NewFileSet(), name, source, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		// Without an import there is nothing to call, and the build rejects the file.
		if !clocked && !bytes.Contains(source, []byte("import")) {
			return nil
		}
		return reject("invalid Go source", name, "cannot parse %q", name)
	}
	if clocked {
		for _, group := range file.Comments {
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "//go:linkname") {
					return reject("linkname directive in a service", name, "%q uses //go:linkname", name)
				}
			}
		}
	}
	type rule struct {
		category  string
		functions []string
	}
	forbidden := make(map[string][]rule) // By local package name.
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return reject("invalid Go source", name, "cannot parse %q", name)
		}
		var banned rule
		if clocked {
			if category := bannedImport(imported); category != "" {
				return reject(category, name, "%q imports %s", name, imported)
			}
			banned = rule{clockCategory, clockCalls[imported]}
			if imported == grpcPackage {
				banned = rule{"network connection in a service", grpcDials}
			}
		}
		if strings.HasSuffix(imported, "/"+emuPackage) {
			banned = rule{"emulator clock or dispatch control in a service", emuControls}
		}
		if banned.functions == nil {
			continue
		}
		local := path.Base(imported)
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == "." {
			return reject("dot import in a service", name, "%q dot-imports %s", name, imported)
		}
		forbidden[local] = append(forbidden[local], banned)
	}
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok || err != nil {
			return err == nil
		}
		// Parentheses are legal around a package-qualified call, not around the
		// package name, so the operand is always a plain identifier.
		if pkg, ok := selector.X.(*ast.Ident); ok {
			for _, banned := range forbidden[pkg.Name] {
				if slices.Contains(banned.functions, selector.Sel.Name) {
					err = reject(banned.category, name, "%q uses %s.%s", name, pkg.Name, selector.Sel.Name)
					break
				}
			}
		}
		return err == nil
	})
	return err
}
