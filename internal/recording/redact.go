package recording

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	// ExampleProject is the default replacement project ID.
	ExampleProject = "example-project"
	// ExampleProjectNumber is the default replacement project number.
	ExampleProjectNumber = "123456789012"
	// ExampleTestMember is the default replacement test member.
	ExampleTestMember = "test-member@" + ExampleProject + ".iam.gserviceaccount.com"
	// ExampleRecorder is the default replacement recorder account.
	ExampleRecorder = "recorder@" + ExampleProject + ".iam.gserviceaccount.com"
	// ExampleRun is the default replacement run prefix.
	ExampleRun = "r0"
)

// Redactor replaces identifiers throughout a JSON record line.
type Redactor struct {
	pattern *regexp.Regexp
	values  map[string]string
}

// NewRedactor constructs a case-insensitive redactor from original-to-replacement pairs.
func NewRedactor(pairs map[string]string) *Redactor {
	originals := slices.Sorted(maps.Keys(pairs))
	slices.SortStableFunc(originals, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	r := &Redactor{values: make(map[string]string)}
	var alternatives []string
	for _, original := range originals {
		key := strings.ToLower(original)
		if _, seen := r.values[key]; original == "" || seen {
			continue
		}
		r.values[key] = pairs[original]
		alternatives = append(alternatives, regexp.QuoteMeta(original))
	}
	if len(alternatives) > 0 {
		r.pattern = regexp.MustCompile("(?i)" + strings.Join(alternatives, "|"))
	}
	return r
}

// Redact replaces occurrences in all JSON strings and returns one line without a newline.
func (r *Redactor) Redact(line []byte) ([]byte, error) {
	value, err := decodeJSON(line)
	if err != nil {
		return nil, err
	}
	if r.pattern == nil {
		return json.Marshal(value)
	}
	value, err = redact(value, func(s string) string {
		return r.pattern.ReplaceAllStringFunc(s, func(match string) string {
			if replacement, ok := r.values[strings.ToLower(match)]; ok {
				return replacement
			}
			for original, replacement := range r.values {
				if strings.EqualFold(original, match) {
					return replacement
				}
			}
			return match
		})
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func redact(value any, replace func(string) string) (any, error) {
	switch v := value.(type) {
	case string:
		return replace(v), nil
	case []any:
		for i, item := range v {
			updated, err := redact(item, replace)
			if err != nil {
				return nil, err
			}
			v[i] = updated
		}
	case map[string]any:
		result := make(map[string]any, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			updatedKey := replace(key)
			if _, exists := result[updatedKey]; exists {
				return nil, fmt.Errorf("redaction would create a duplicate JSON key")
			}
			updated, err := redact(v[key], replace)
			if err != nil {
				return nil, err
			}
			result[updatedKey] = updated
		}
		return result, nil
	}
	return value, nil
}

// Residual reports whether an original identifier occurs in the line.
func (r *Redactor) Residual(line []byte) bool {
	if r.pattern == nil {
		return false
	}
	if r.pattern.Match(line) {
		return true
	}
	value, err := decodeJSON(line)
	return err == nil && r.residual(value)
}

func (r *Redactor) residual(value any) bool {
	switch v := value.(type) {
	case string:
		return r.pattern.MatchString(v)
	case []any:
		return slices.ContainsFunc(v, r.residual)
	case map[string]any:
		for key, entry := range v {
			if r.pattern.MatchString(key) || r.residual(entry) {
				return true
			}
		}
	}
	return false
}
