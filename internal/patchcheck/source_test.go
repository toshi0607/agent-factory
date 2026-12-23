package patchcheck

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckSource(t *testing.T) {
	const timestamp = `"google.golang.org/protobuf/types/known/timestamppb"`
	const emu = `"example.invalid/product/internal/emu"`
	for _, tc := range []struct {
		name, imports, body string
		clocked, anywhere   string // Rejection category for a clocked and for any other service.
	}{
		{"now", `"time"`, "var _ = time.Now()", "real clock use in a service", ""},
		{"function value", `"time"`, "var now = time.Now", "real clock use in a service", ""},
		{"alias", `clock "time"`, "func f() { clock.Sleep(1) }", "real clock use in a service", ""},
		{"after", `"time"`, "func f() { <-time.After(1) }", "real clock use in a service", ""},
		{"after func", `"time"`, "func f() { time.AfterFunc(1, nil) }", "real clock use in a service", ""},
		{"timer", `"time"`, "func f() { time.NewTimer(1) }", "real clock use in a service", ""},
		{"ticker", `"time"`, "func f() { time.NewTicker(1) }", "real clock use in a service", ""},
		{"tick", `"time"`, "func f() { time.Tick(1) }", "real clock use in a service", ""},
		{"since", `"time"`, "func f(t time.Time) { time.Since(t) }", "real clock use in a service", ""},
		{"until", `"time"`, "func f(t time.Time) { time.Until(t) }", "real clock use in a service", ""},
		{"context timeout", `"context"`, "func f(ctx context.Context) { context.WithTimeout(ctx, 1) }", "real clock use in a service", ""},
		{"context deadline", `"context"`, "var f = context.WithDeadline", "real clock use in a service", ""},
		{"context timeout cause", `c "context"`, "var f = c.WithTimeoutCause", "real clock use in a service", ""},
		{"context deadline cause", `"context"`, "var f = context.WithDeadlineCause", "real clock use in a service", ""},
		{"timestamp", timestamp, "var _ = timestamppb.Now()", "real clock use in a service", ""},
		{"dot import", `. "time"`, "var _ = Now()", "dot import in a service", ""},
		{"http", `"net/http"`, "var _ http.Client", "network import in a service", ""},
		{"blank net", `_ "net"`, "", "network import in a service", ""},
		{"net subpackage", `"net/netip"`, "var _ netip.Addr", "network import in a service", ""},
		{"url parsing", `"net/url"`, "var _ url.URL", "", ""},
		{"tls", `"crypto/tls"`, "var _ tls.Config", "network import in a service", ""},
		{"x/net", `"golang.org/x/net/http2"`, "", "network import in a service", ""},
		{"grpc subpackage", `"google.golang.org/grpc/credentials/insecure"`, "", "network import in a service", ""},
		{"grpc client", `"google.golang.org/grpc"`, "var f = grpc.NewClient", "network connection in a service", ""},
		{"exec", `"os/exec"`, "", "system import in a service", ""},
		{"syscall", `"syscall"`, "", "system import in a service", ""},
		{"unsafe", `_ "unsafe"`, "", "system import in a service", ""},
		{"cgo", `"C"`, "", "system import in a service", ""},
		{"x/sys", `"golang.org/x/sys/unix"`, "", "system import in a service", ""},
		{"linkname", `"time"`, "//go:linkname now time.now\nfunc now() time.Time", "linkname directive in a service", ""},
		{"advance", emu, "func f() { emu.Advance(1) }", "emulator clock or dispatch control in a service", "emulator clock or dispatch control in a service"},
		{"virtual clock", "e " + emu, "func f() { e.UseVirtualClock(t) }", "emulator clock or dispatch control in a service", "emulator clock or dispatch control in a service"},
		{"real clock", emu, "func f() { emu.UseRealClock() }", "emulator clock or dispatch control in a service", "emulator clock or dispatch control in a service"},
		{"dispatch", emu, "var f = emu.SetDispatchVia", "emulator clock or dispatch control in a service", "emulator clock or dispatch control in a service"},
		{"old dispatch", emu, "func f() { emu.Dispatch(ctx, req) }", "emulator clock or dispatch control in a service", "emulator clock or dispatch control in a service"},
		{"dot emu", ". " + emu, "func f() { Advance(1) }", "dot import in a service", "dot import in a service"},
		{"unparsable", `"time"`, "func {", "invalid Go source", "invalid Go source"},

		{"allowed time", `"time"`, "const d = 3 * time.Second\n// time.Now() in a comment\nvar s = \"time.Now()\"", "", ""},
		{"allowed timestamp", timestamp, "var _ = timestamppb.New", "", ""},
		{"allowed emu", emu, "var _ = emu.Now()", "", ""},
		{"own method", `"time"`, "func f(c clock) time.Time { return c.Now() }", "", ""},
		{"allowed context", `"context"`, "var _, _ = context.WithCancel, context.Background", "", ""},
		{"allowed delivery", emu, "func f() { emu.Deliver(ctx, method, url, headers, body, timeout) }", "", ""},
		{"similar package names", `"example.invalid/net"`, "var _ net.Thing", "", ""},
		{"linkname in a string", `"strings"`, "var _ = strings.TrimSpace(`\n//go:linkname a b\n`)", "", ""},
	} {
		source := []byte("package p\nimport " + tc.imports + "\n" + tc.body + "\n")
		for clocked, want := range map[bool]string{true: tc.clocked, false: tc.anywhere} {
			got := ""
			if err := checkSource("services/x/x.go", source, clocked); err != nil {
				got = errRejection(t, err).Category
			}
			if got != want {
				t.Errorf("%s, clocked %t: %q, want %q", tc.name, clocked, got, want)
			}
		}
	}
}

// TestHandlerImports covers what the product's Cloud Tasks service imports,
// so a stricter rule cannot block the existing handlers unnoticed.
func TestHandlerImports(t *testing.T) {
	for name, source := range map[string]string{
		"handler.go": `package p
import (
	"context"
	"encoding/base64"
	"sort"
	"strings"
	"sync"

	cloudtaskspb "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	iampb "cloud.google.com/go/iam/apiv1/iampb"
	longrunningpb "cloud.google.com/go/longrunning/autogen/longrunningpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	emptypb "google.golang.org/protobuf/types/known/emptypb"

	"example.invalid/product/internal/emu"
)
func f(ctx context.Context) error { return status.Error(codes.NotFound, emu.Now().String()) }
`,
		"register.gen.go": `package p
import (
	cloudtaskspb "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"google.golang.org/grpc"
)
func register(s grpc.ServiceRegistrar) { cloudtaskspb.RegisterCloudTasksServer(s, nil) }
`,
	} {
		if err := checkSource("services/x/"+name, []byte(source), true); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func errRejection(t *testing.T, err error) *Rejection {
	t.Helper()
	rejection, ok := errors.AsType[*Rejection](err)
	if !ok {
		t.Fatalf("error = %v", err)
	}
	return rejection
}

func TestCheckSources(t *testing.T) {
	const bad = "package p\n\nimport \"time\"\n\nvar _ = time.Now()\n"
	const good = "package p\n"
	for _, tc := range []struct {
		name          string
		before, after map[string]string
		path          string // Of the rejection.
	}{
		{"handler", nil, map[string]string{"services/clocked/a.go": bad}, "services/clocked/a.go"},
		{"nested package", nil, map[string]string{"services/clocked/sub/a.go": bad}, "services/clocked/sub/a.go"},
		{"test file", nil, map[string]string{"services/clocked/a_test.go": bad}, "services/clocked/a_test.go"},
		{"existing line in a changed file", map[string]string{"services/clocked/a.go": bad}, map[string]string{"services/clocked/a.go": bad + "\n// changed\n"}, "services/clocked/a.go"},
		{"unchanged file", map[string]string{"services/clocked/a.go": bad}, map[string]string{"services/clocked/a.go": bad, "services/clocked/b.go": good}, ""},
		{"deleted file", map[string]string{"services/clocked/a.go": bad}, map[string]string{"README": "x"}, ""},
		{"other service", nil, map[string]string{"services/plain/a.go": bad, "services/clockedother/a.go": bad}, ""},
		{"not Go", nil, map[string]string{"services/clocked/a.yaml": bad}, ""},
		{"outside services", nil, map[string]string{"internal/clocked/a.go": bad}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			if _, err := Git(repo, nil, "init", "--template="); err != nil {
				t.Fatal(err)
			}
			tree := func(files map[string]string) string {
				if err := os.RemoveAll(filepath.Join(repo, "services")); err != nil {
					t.Fatal(err)
				}
				for name, content := range files {
					file := filepath.Join(repo, name)
					if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := Git(repo, nil, "add", "-A"); err != nil {
					t.Fatal(err)
				}
				id, err := Git(repo, nil, "write-tree")
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(id))
			}
			code, err := CheckSources(repo, tree(tc.before), tree(tc.after), []string{"clocked"})
			if tc.path == "" {
				if code != 0 || err != nil {
					t.Fatalf("exit %d, %v", code, err)
				}
				return
			}
			if code != 1 || err == nil || errRejection(t, err).Path != tc.path {
				t.Fatalf("exit %d, %v", code, err)
			}
		})
	}
}
