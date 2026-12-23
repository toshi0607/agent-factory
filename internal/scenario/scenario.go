// Package scenario loads corpus scenarios and resolves their protobuf requests.
package scenario

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recordservice"
)

// Scenario is one ordered set of calls and its cleanup.
type Scenario struct {
	Name         string `yaml:"name"`
	RPCUnderTest string `yaml:"rpc_under_test"`
	Cost         string `yaml:"cost"`
	Steps        []Step `yaml:"steps"`
	Cleanup      []Step `yaml:"cleanup"`

	Path   string `yaml:"-"` // File path relative to the corpus root.
	SHA256 string `yaml:"-"` // Hash of the original file bytes.
}

// Step is one request template for a unary RPC.
type Step struct {
	ID      string         `yaml:"id"`
	RPC     string         `yaml:"rpc"`
	Request map[string]any `yaml:"request"`

	method          protoreflect.MethodDescriptor
	refs            map[string]reference
	invalidTemplate bool
}

// Violation describes one corpus validation failure.
type Violation struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
	Rule     string `json:"rule"`
	Detail   string `json:"detail"`
}

var (
	slugPattern = regexp.MustCompile(`^[a-z0-9-]{3,60}$`)
	idPattern   = regexp.MustCompile(`^[a-z0-9-]+$`)
)

const (
	// MaxFiles is the largest number of scenario files that Load reads.
	MaxFiles = 1000
	// MaxFileSize is the largest scenario file in bytes.
	MaxFileSize = 64 << 10
)

func serviceDescriptor(name string) protoreflect.ServiceDescriptor {
	desc, _ := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name))
	service, _ := desc.(protoreflect.ServiceDescriptor)
	return service
}

// Method resolves a unary service/method name against linked protobuf descriptors.
func Method(rpc string) (protoreflect.MethodDescriptor, error) {
	service, name, _ := strings.Cut(rpc, "/")
	if sd := serviceDescriptor(service); sd != nil {
		if md := sd.Methods().ByName(protoreflect.Name(name)); md != nil {
			if md.IsStreamingClient() || md.IsStreamingServer() {
				return nil, fmt.Errorf("%q is a streaming RPC", rpc)
			}
			return md, nil
		}
	}
	return nil, fmt.Errorf("%q is not a linked RPC", rpc)
}

// Load reads YAML files in dir and reports schema, path, and template violations.
func Load(dir string) ([]Scenario, []Violation, error) {
	return load(os.DirFS(dir), ".", nil)
}

// LoadFile reads one scenario from a slash-separated path relative to dir.
func LoadFile(dir, file string) (Scenario, []Violation, error) {
	if path.Ext(file) != ".yaml" {
		return Scenario{}, nil, fmt.Errorf("expected a .yaml scenario file: %q", file)
	}
	scenarios, violations, err := load(os.DirFS(dir), file, nil)
	if err != nil {
		return Scenario{}, nil, err
	}
	if len(scenarios) != 1 || scenarios[0].Path != file {
		return Scenario{}, nil, fmt.Errorf("expected one scenario file: %q", file)
	}
	return scenarios[0], violations, nil
}

func load(root fs.FS, start string, checkStep func(Step, func(string, string, string))) ([]Scenario, []Violation, error) {
	scenarios := []Scenario{}
	violations := []Violation{}
	names := make(map[string]string)
	files := 0
	visit := func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if start != "." && (entry.IsDir() || !entry.Type().IsRegular()) {
			return fmt.Errorf("expected a regular scenario file: %q", file)
		}
		ext := path.Ext(file)
		if entry.IsDir() || (!strings.EqualFold(ext, ".yaml") && !strings.EqualFold(ext, ".yml")) {
			return nil
		}
		if files++; files > MaxFiles {
			return fmt.Errorf("more than %d scenario files", MaxFiles)
		}
		s := Scenario{Path: file}
		expected := strings.TrimSuffix(file, ext)
		service, slug, found := strings.Cut(expected, "/")
		report := func(step, rule, detail string) {
			name := expected
			if s.Name != "" {
				name = s.Name
			}
			violations = append(violations, Violation{name, step, rule, detail})
		}
		if ext != ".yaml" || !found || !slugPattern.MatchString(slug) {
			report("", "path", "expected <service>/<slug>.yaml with slug matching [a-z0-9-]{3,60}")
		}
		if !entry.Type().IsRegular() {
			report("", "path", "expected a regular scenario file")
			scenarios = append(scenarios, s)
			return nil
		}
		data, err := readLimited(root, file)
		if err != nil {
			return err
		}
		if len(data) > MaxFileSize {
			report("", "size", fmt.Sprintf("scenario files are limited to %d bytes", MaxFileSize))
			scenarios = append(scenarios, s)
			return nil
		}
		sum := sha256.Sum256(data)
		s.SHA256 = hex.EncodeToString(sum[:])
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&s); err != nil {
			report("", "yaml", err.Error())
			if _, ok := errors.AsType[*yaml.TypeError](err); !ok {
				scenarios = append(scenarios, s)
				return nil
			}
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			report("", "yaml", "expected a single YAML document")
		}
		if s.Name != expected {
			report("", "name", fmt.Sprintf("expected %q", expected))
		}
		if s.Name != "" {
			if previous, ok := names[s.Name]; ok {
				report("", "duplicate-name", fmt.Sprintf("also declared in %s", previous))
			} else {
				names[s.Name] = file
			}
		}
		s.validate(service, slug, report, checkStep)
		scenarios = append(scenarios, s)
		return nil
	}
	if start == "." {
		err := fs.WalkDir(root, start, visit)
		return scenarios, violations, err
	}
	info, err := fs.Lstat(root, start)
	if err == nil {
		err = visit(start, fs.FileInfoToDirEntry(info), nil)
	}
	return scenarios, violations, err
}

// readLimited reads at most one byte past MaxFileSize so oversized files are detectable.
func readLimited(root fs.FS, file string) ([]byte, error) {
	f, err := root.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxFileSize+1))
}

func (s *Scenario) validate(service, slug string, report func(string, string, string),
	checkStep func(Step, func(string, string, string)),
) {
	config := recordservice.Lookup(service)
	fullService := config.Proto
	sd := serviceDescriptor(fullService)
	if sd == nil {
		report("", "service", fmt.Sprintf("unknown service %q", service))
	}
	if s.Cost != "free" {
		report("", "cost", "cost must be free")
	}
	if sd == nil || sd.Methods().ByName(protoreflect.Name(s.RPCUnderTest)) == nil {
		report("", "rpc-under-test", fmt.Sprintf("%q is not a method of %s", s.RPCUnderTest, service))
	} else if !slices.ContainsFunc(s.Steps, func(step Step) bool {
		return step.RPC == fullService+"/"+s.RPCUnderTest
	}) {
		report("", "rpc-under-test-step", "rpc_under_test must appear in steps")
	}

	earlier := make(map[string]protoreflect.MethodDescriptor)
	for groupIndex, group := range [][]Step{s.Steps, s.Cleanup} {
		cleanup := groupIndex == 1
		for i := range group {
			step := &group[i]
			if !idPattern.MatchString(step.ID) {
				report(step.ID, "id", "step id must match [a-z0-9-]+")
			}
			_, duplicate := earlier[step.ID]
			if duplicate {
				report(step.ID, "duplicate-id", "step id already occurs in this scenario")
			}
			method, err := Method(step.RPC)
			switch {
			case err != nil:
				report(step.ID, "rpc", err.Error())
			case config.Deliveries && !cleanup && harness.IsStep(step.RPC):
			case string(method.Parent().FullName()) != fullService:
				report(step.ID, "rpc", "step RPC must belong to the scenario service")
			}
			step.method = method
			if step.Request == nil {
				report(step.ID, "request", "request must be a mapping")
			}
			step.compileReferences(earlier, config.Deliveries, report)
			if !duplicate {
				earlier[step.ID] = method
			}
			if method != nil && string(method.Parent().FullName()) == fullService {
				checkResources(config, *step, slug, report)
			}
			if checkStep != nil && !harness.IsStep(step.RPC) {
				checkStep(*step, report)
			}
		}
	}
	if fullService != "" {
		checkCleanup(config, *s, report)
	}
	if config.Deliveries {
		checkDeliveries(config, *s, report)
	}
}
