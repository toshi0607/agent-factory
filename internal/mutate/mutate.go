package mutate

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing/fstest"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/scenario"
)

// Config holds the inputs of one generation round.
type Config struct {
	Bases    []scenario.Scenario // Loaded with scenario.CheckFS, without violations.
	Engine   *extpolicy.Engine
	Runtimes []extpolicy.Runtime // The first one also resolves example requests.
	Max      int
	JobRead  int
	JobWrite int
	Previous []string // Keys (or slugs) chosen in earlier rounds.
}

// File is one generated scenario.
type File struct {
	Path string // <service>/<slug>.yaml
	Data []byte
}

// Dropped counts candidates removed before or during selection.
type Dropped struct {
	UnchangedRequest int `json:"unchanged_request"`
	CheckViolation   int `json:"check_violation"`
	Oversize         int `json:"oversize"`
	PreviousRound    int `json:"previous_round"`
	DuplicateRequest int `json:"duplicate_request"`
	CollapsedBase    int `json:"collapsed_base"`
	OverBudget       int `json:"over_budget"`
}

// Report is the aggregate result. It holds no request contents.
type Report struct {
	Bases                 int            `json:"bases"`
	GeneratedBasesSkipped int            `json:"generated_bases_skipped"`
	Candidates            int            `json:"candidates"`
	Dropped               Dropped        `json:"dropped"`
	Chosen                int            `json:"chosen"`
	ChosenPerRPC          map[string]int `json:"chosen_per_rpc"`
	ChosenPerOperator     map[string]int `json:"chosen_per_operator"`
	EstimatedCalls        map[string]int `json:"estimated_calls"`
}

// Result is the output of Generate in selection order.
type Result struct {
	Files  []File
	Keys   []string
	Report Report
}

// ErrSlugCollision stops generation when a hash prefix repeats.
var ErrSlugCollision = errors.New("generated slug hash prefix collides with an existing or chosen slug")

var generatedSlug = regexp.MustCompile(`^m-[0-9a-f]{12}-`)

const (
	maxCandidates = 200_000
	batchSize     = scenario.MaxFiles
	slugLimit     = 60
)

type base struct {
	scenario  scenario.Scenario
	service   string
	slug      string
	runPrefix string
	canonical [][]byte // Example request of each step.
}

type candidate struct {
	base      *base
	site      int
	rpc       string
	path      string
	op        string
	variant   int
	tier      int
	key       string
	hash      string
	slug      string
	data      []byte
	request   map[string]any // Site request before the slug rewrite.
	canonical string
	preceding string
	cost      map[string]int
}

type generator struct {
	Config
	engine   *extpolicy.Engine
	runtimes []extpolicy.Runtime
	vars     []scenario.Variables
	report   Report
}

// Generate enumerates, gates and selects candidates.
func Generate(cfg Config) (Result, error) {
	g := &generator{Config: cfg, engine: cfg.Engine, runtimes: cfg.Runtimes}
	for _, rt := range cfg.Runtimes {
		g.vars = append(g.vars, scenario.Variables{Project: rt.Project, Run: rt.Run, TestMember: rt.TestMember})
	}
	g.report = Report{ChosenPerRPC: map[string]int{}, ChosenPerOperator: map[string]int{}, EstimatedCalls: map[string]int{}}
	if len(g.runtimes) == 0 {
		return Result{}, errors.New("no policy runtime")
	}
	previous := make(map[string]bool, len(cfg.Previous))
	for _, line := range cfg.Previous {
		previous[line] = true
	}
	bases := make([]*base, 0, len(cfg.Bases))
	slugs := make(map[string]bool)
	for _, s := range cfg.Bases {
		service, slug, _ := strings.Cut(s.Name, "/")
		slugs[s.Name] = true
		if generatedSlug.MatchString(slug) {
			g.report.GeneratedBasesSkipped++
			continue
		}
		b := &base{scenario: s, service: service, slug: slug, runPrefix: "${RUN}-" + slug + "-"}
		for _, step := range s.Steps {
			request, err := step.Example(g.vars[0])
			if err != nil {
				return Result{}, errors.New("a base request could not be built")
			}
			b.canonical = append(b.canonical, wire(request))
		}
		bases = append(bases, b)
	}
	g.report.Bases = len(bases)
	slices.SortFunc(bases, func(a, b *base) int { return cmp.Compare(a.scenario.Name, b.scenario.Name) })

	var pending []*candidate
	for _, b := range bases {
		for i, step := range b.scenario.Steps {
			service, method, _ := strings.Cut(step.RPC, "/")
			if method != b.scenario.RPCUnderTest {
				continue
			}
			md, err := scenario.Method(step.RPC)
			if err != nil || string(md.Parent().FullName()) != service {
				return Result{}, errors.New("a base step has an unknown RPC")
			}
			s := &site{gen: g, base: b, index: i, step: step, method: md, rpc: step.RPC, request: step.Request, create: createShapeOf(md)}
			for _, d := range s.enumerate() {
				if g.report.Candidates++; g.report.Candidates > maxCandidates {
					return Result{}, fmt.Errorf("more than %d candidates", maxCandidates)
				}
				c, ok := g.build(s, d, previous)
				if ok {
					pending = append(pending, c)
				}
			}
		}
	}
	gated, err := g.gate(pending)
	if err != nil {
		return Result{}, err
	}
	return g.selectCandidates(gated, slugs)
}

func wire(m proto.Message) []byte {
	data, _ := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	return data
}

// build applies the scenario rewrites to one draft and serializes it.
func (g *generator) build(s *site, d draft, previous map[string]bool) (*candidate, bool) {
	b := s.base
	c := &candidate{base: b, site: s.index, rpc: s.rpc, path: d.path, op: d.op, variant: d.variant, tier: d.tier, request: d.request}
	c.key = fmt.Sprintf("%s|%s|%s|%s|%d", b.scenario.Name, s.step.ID, d.path, d.op, d.variant)
	sum := sha256.Sum256([]byte(c.key))
	c.hash = hex.EncodeToString(sum[:])
	c.slug = Slug(c.hash, d.op, b.slug)
	rpcs := make([]string, s.index)
	for i, step := range b.scenario.Steps[:s.index] {
		rpcs[i] = step.RPC
	}
	c.preceding = strings.Join(rpcs, ",")
	if previous[c.key] || previous[c.slug] {
		g.report.Dropped.PreviousRound++
		return nil, false
	}

	steps := make([]map[string]any, len(b.scenario.Steps))
	for i, step := range b.scenario.Steps {
		steps[i] = copyRequest(step.Request)
	}
	cleanup := make([]map[string]any, len(b.scenario.Cleanup))
	for i, step := range b.scenario.Cleanup {
		cleanup[i] = copyRequest(step.Request)
	}
	steps[s.index] = copyRequest(d.request)
	doubt := false
	if s.create != nil {
		before, okBefore := s.create.composed(s.request)
		after, okAfter := s.create.composed(d.request)
		switch {
		case !okBefore || !okAfter || responsePlaceholder(before):
			doubt = before != after || !okBefore || !okAfter
		case before != after:
			// Rule 5: later steps and cleanup follow the new name, and cleanup
			// no longer depends on the site's response.
			rename := func(v string) string {
				if v == before {
					return after
				}
				if rest, ok := strings.CutPrefix(v, before+"/"); ok {
					return after + "/" + rest
				}
				return v
			}
			for i := s.index + 1; i < len(steps); i++ {
				steps[i], _ = rewriteStrings(steps[i], rename).(map[string]any)
			}
			own := "${steps." + s.step.ID + ".response."
			for i := range cleanup {
				cleanup[i], _ = rewriteStrings(cleanup[i], func(v string) string {
					if v == own+"name}" {
						return after
					}
					if strings.Contains(v, own) {
						doubt = true
					}
					return rename(v)
				}).(map[string]any)
			}
		}
	}
	// Rule 7: the site's created resource and a deleted resource created in
	// this scenario keep a cleanup entry.
	if s.create != nil && !doubt {
		name, _ := s.create.composed(steps[s.index])
		doubt = !hasCleanup(b.scenario.Cleanup, cleanup, s.create.deleteRPC, name)
	}
	if deleteShaped(s.method) && !doubt {
		if name, ok := s.request["name"].(string); ok && createdBefore(b.scenario.Steps[:s.index], name) {
			doubt = !hasCleanup(b.scenario.Cleanup, cleanup, s.rpc, name)
		}
	}
	// A condition evaluated with an example response value is not evidence
	// that the recorded value passes.
	if g.engine.ConditionField("/"+s.rpc, d.path) && responsePlaceholder(d.request) {
		doubt = true
	}

	runOld, runNew := b.runPrefix, "${RUN}-"+c.slug+"-"
	rewrite := func(v string) string { return strings.ReplaceAll(v, runOld, runNew) }
	out := scenarioFile{Name: b.service + "/" + c.slug, RPCUnderTest: b.scenario.RPCUnderTest, Cost: b.scenario.Cost}
	for i, step := range b.scenario.Steps {
		request, _ := rewriteStrings(steps[i], rewrite).(map[string]any)
		out.Steps = append(out.Steps, stepFile{step.ID, step.RPC, request})
	}
	out.Cleanup = []stepFile{}
	for i, step := range b.scenario.Cleanup {
		request, _ := rewriteStrings(cleanup[i], rewrite).(map[string]any)
		out.Cleanup = append(out.Cleanup, stepFile{step.ID, step.RPC, request})
	}
	data, err := yaml.Marshal(out)
	switch {
	case err == nil && len(data) > scenario.MaxFileSize:
		g.report.Dropped.Oversize++
		return nil, false
	case err != nil || doubt:
		g.report.Dropped.CheckViolation++
		return nil, false
	}
	c.data = data
	return c, true
}

type scenarioFile struct {
	Name         string     `yaml:"name"`
	RPCUnderTest string     `yaml:"rpc_under_test"`
	Cost         string     `yaml:"cost"`
	Steps        []stepFile `yaml:"steps"`
	Cleanup      []stepFile `yaml:"cleanup"`
}

type stepFile struct {
	ID      string         `yaml:"id"`
	RPC     string         `yaml:"rpc"`
	Request map[string]any `yaml:"request"`
}

func createdBefore(steps []scenario.Step, name string) bool {
	for _, step := range steps {
		if md, err := scenario.Method(step.RPC); err == nil {
			if shape := createShapeOf(md); shape != nil {
				if created, ok := shape.composed(step.Request); ok && created == name {
					return true
				}
			}
		}
	}
	return false
}

func hasCleanup(steps []scenario.Step, requests []map[string]any, rpc, name string) bool {
	if rpc == "" || name == "" {
		return false
	}
	for i, step := range steps {
		if value, ok := requests[i]["name"].(string); ok && step.RPC == rpc && value == name {
			return true
		}
	}
	return false
}

// Slug derives the generated slug from the key hash and the base slug.
func Slug(hash, op, baseSlug string) string {
	slug := "m-" + hash[:12] + "-" + op + "-" + baseSlug
	if len(slug) > slugLimit {
		slug = slug[:slugLimit]
	}
	return strings.TrimRight(slug, "-")
}

// gate runs the corpus check on every candidate with every runtime and
// computes the canonical site request.
func (g *generator) gate(pending []*candidate) ([]*candidate, error) {
	var kept []*candidate
	for start := 0; start < len(pending); start += batchSize {
		batch := pending[start:min(len(pending), start+batchSize)]
		files := fstest.MapFS{}
		for _, c := range batch {
			files[c.base.service+"/"+c.slug+".yaml"] = &fstest.MapFile{Data: c.data}
		}
		rejected := make(map[string]bool)
		var loaded map[string]scenario.Scenario
		for i, rt := range g.runtimes {
			scenarios, violations, err := scenario.CheckFS(files, g.engine, rt)
			if err != nil {
				return nil, errors.New("could not check generated scenarios")
			}
			for _, v := range violations {
				rejected[v.Scenario] = true
			}
			if i == 0 {
				loaded = make(map[string]scenario.Scenario, len(scenarios))
				for _, s := range scenarios {
					loaded[s.Name] = s
				}
			}
		}
		for _, c := range batch {
			name := c.base.service + "/" + c.slug
			s, ok := loaded[name]
			if rejected[name] || !ok || len(s.Steps) != len(c.base.scenario.Steps) {
				g.report.Dropped.CheckViolation++
				continue
			}
			// Compare in base-slug terms so the generated slug does not count
			// as a change and equal requests from different operators match.
			step := s.Steps[c.site]
			step.Request = c.request
			request, err := step.Example(g.vars[0])
			if err != nil {
				g.report.Dropped.CheckViolation++
				continue
			}
			canonical := wire(request)
			if bytes.Equal(canonical, c.base.canonical[c.site]) {
				g.report.Dropped.UnchangedRequest++
				continue
			}
			c.canonical = string(canonical)
			c.cost = g.cost(s)
			kept = append(kept, c)
		}
	}
	return kept, nil
}

// classes maps the service's budget categories to the read and write budgets.
func (g *generator) classes(service string) (read, write string, err error) {
	for _, category := range g.engine.Categories(service) {
		switch {
		case strings.HasSuffix(category, "-read") && read == "":
			read = category
		case strings.HasSuffix(category, "-write") && write == "":
			write = category
		default:
			return "", "", errors.New("policy categories must be one read and one write category per service")
		}
	}
	if read == "" || write == "" {
		return "", "", errors.New("policy categories must be one read and one write category per service")
	}
	return read, write, nil
}

// cost mirrors the recorder's reservation: every step and cleanup call, three
// list calls for the sweep, and one delete per create-shaped call.
func (g *generator) cost(s scenario.Scenario) map[string]int {
	need := make(map[string]int)
	for _, step := range slices.Concat(s.Steps, s.Cleanup) {
		category, ok := g.engine.Category("/" + step.RPC)
		if !ok {
			category = "uncategorized"
		}
		need[category]++
		service, _, _ := strings.Cut(step.RPC, "/")
		if md, err := scenario.Method(step.RPC); err == nil && createShapeOf(md) != nil {
			_, write, err := g.classes(service)
			if err != nil {
				write = "uncategorized"
			}
			need[write]++
		}
	}
	if len(s.Steps) > 0 {
		service, _, _ := strings.Cut(s.Steps[0].RPC, "/")
		read, _, err := g.classes(service)
		if err != nil {
			read = "uncategorized"
		}
		need[read] += 3
	}
	return need
}

func (g *generator) budgetClass(category string) (string, bool) {
	switch {
	case strings.HasSuffix(category, "-read"):
		return "read", true
	case strings.HasSuffix(category, "-write"):
		return "write", true
	}
	return "", false
}

type tuple struct {
	tier, opRPC, opAll, pathRPC, variant int
	hash                                 string
}

func (t tuple) compare(u tuple) int {
	return cmp.Or(cmp.Compare(t.tier, u.tier), cmp.Compare(t.opRPC, u.opRPC), cmp.Compare(t.opAll, u.opAll),
		cmp.Compare(t.pathRPC, u.pathRPC), cmp.Compare(t.variant, u.variant), cmp.Compare(t.hash, u.hash))
}

func (g *generator) selectCandidates(gated []*candidate, existing map[string]bool) (Result, error) {
	// Deduplicate identical requests per base and site.
	type requestKey struct {
		base      string
		site      int
		canonical string
	}
	best := make(map[requestKey]*candidate)
	for _, c := range gated {
		k := requestKey{c.base.scenario.Name, c.site, c.canonical}
		if old, ok := best[k]; !ok || cmp.Or(cmp.Compare(c.tier, old.tier), cmp.Compare(c.hash, old.hash)) < 0 {
			best[k] = c
		}
	}
	g.report.Dropped.DuplicateRequest = len(gated) - len(best)
	// Collapse similar bases.
	type collapseKey struct {
		rpc, path, op string
		variant       int
		preceding     string
	}
	collapsed := make(map[collapseKey]*candidate)
	for _, c := range best {
		k := collapseKey{c.rpc, c.path, c.op, c.variant, c.preceding}
		if old, ok := collapsed[k]; !ok || c.hash < old.hash {
			collapsed[k] = c
		}
	}
	g.report.Dropped.CollapsedBase = len(best) - len(collapsed)
	queues := make(map[string][]*candidate)
	for _, c := range collapsed {
		queues[c.rpc] = append(queues[c.rpc], c)
	}
	rpcs := slices.Sorted(maps.Keys(queues))

	// All input scenarios count as already recorded, including generated ones.
	spent := map[string]int{}
	used := map[string]int{}
	for _, s := range g.Bases {
		for category, n := range g.cost(s) {
			class, ok := g.budgetClass(category)
			if !ok {
				return Result{}, errors.New("a base step has no read or write budget category")
			}
			used[class] += n
			g.report.EstimatedCalls[category] += n
		}
	}
	// The margin is 10% (rounded up) of the remaining budget.
	available := func(job, used int) int {
		left := job - used
		return max(0, left-(left+9)/10)
	}
	limit := map[string]int{"read": available(g.JobRead, used["read"]), "write": available(g.JobWrite, used["write"])}

	prefixes := make(map[string]string)
	for name := range existing {
		if _, slug, _ := strings.Cut(name, "/"); strings.HasPrefix(slug, "m-") && len(slug) >= 14 {
			prefixes[slug[2:14]] = name
		}
	}
	opRPC := map[string]map[string]int{}
	pathRPC := map[string]map[string]int{}
	opAll := map[string]int{}
	var result Result
	for len(result.Files) < g.Max {
		progressed := false
		for _, rpc := range rpcs {
			if len(result.Files) >= g.Max {
				break
			}
			if opRPC[rpc] == nil {
				opRPC[rpc], pathRPC[rpc] = map[string]int{}, map[string]int{}
			}
			for len(queues[rpc]) > 0 {
				queue := queues[rpc]
				at := 0
				rank := func(c *candidate) tuple {
					return tuple{c.tier, opRPC[rpc][c.op], opAll[c.op], pathRPC[rpc][c.path], c.variant, c.hash}
				}
				for i := 1; i < len(queue); i++ {
					if rank(queue[i]).compare(rank(queue[at])) < 0 {
						at = i
					}
				}
				c := queue[at]
				queues[rpc] = slices.Delete(queue, at, at+1)
				progressed = true
				fits := true
				for category, n := range c.cost {
					class, ok := g.budgetClass(category)
					if !ok || spent[class]+n > limit[class] {
						fits = false
					}
				}
				if !fits {
					g.report.Dropped.OverBudget++
					continue
				}
				name := c.base.service + "/" + c.slug
				if existing[name] || prefixes[c.hash[:12]] != "" {
					return Result{}, ErrSlugCollision
				}
				prefixes[c.hash[:12]] = name
				for category, n := range c.cost {
					class, _ := g.budgetClass(category)
					spent[class] += n
					g.report.EstimatedCalls[category] += n
				}
				opRPC[rpc][c.op]++
				opAll[c.op]++
				pathRPC[rpc][c.path]++
				g.report.ChosenPerRPC[rpc]++
				g.report.ChosenPerOperator[c.op]++
				result.Files = append(result.Files, File{Path: path.Join(c.base.service, c.slug+".yaml"), Data: c.data})
				result.Keys = append(result.Keys, c.key)
				break
			}
		}
		if !progressed {
			break
		}
	}
	g.report.Chosen = len(result.Files)
	result.Report = g.report
	return result, nil
}
