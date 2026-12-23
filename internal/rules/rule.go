// Package rules loads detection rules from YAML files and evaluates events
// against them.
//
// A rule matches single events (where/regex/exclude) and can then require a
// threshold within a time window, or fire only the first time a combination
// of field values is seen. See docs/rules.md for the format.
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Severity orders alerts.
type Severity int

// Severities from least to most serious.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity parses a severity name.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", s, strings.Join(severityNames, ", "))
}

// UnmarshalYAML reads a severity name.
func (s *Severity) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseSeverity(n.Value)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// MarshalText writes the severity name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// StringList accepts a single string or a list in YAML.
type StringList []string

// UnmarshalYAML reads a string or a list of strings.
func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*l = StringList{n.Value}
		return nil
	case yaml.SequenceNode:
		var s []string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*l = s
		return nil
	}
	return errors.New("want a string or a list of strings")
}

// Rule is one detection rule as written in YAML.
type Rule struct {
	ID          string                `yaml:"id"`
	Title       string                `yaml:"title"`
	Description string                `yaml:"description"`
	Severity    Severity              `yaml:"severity"`
	Disabled    bool                  `yaml:"disabled"`
	Tags        []string              `yaml:"tags"`
	Where       map[string]StringList `yaml:"where"`   // field equals one of the values
	Regex       map[string]string     `yaml:"regex"`   // field matches; named groups become fields
	Exclude     map[string]string     `yaml:"exclude"` // field must not match
	Threshold   *Threshold            `yaml:"threshold"`
	FirstSeen   *FirstSeen            `yaml:"first_seen"`
	Suppress    Duration              `yaml:"suppress"` // no repeat alert for the same group within
	Block       *Block                `yaml:"block"`    // refuse the address in the WAF; needs threshold

	File  string     `yaml:"-"`
	Sigma *SigmaInfo `yaml:"-"` // set for rules loaded from Sigma files

	sigma *sigmaDetection

	where   map[string]map[string]bool
	regex   map[string]*regexp.Regexp
	exclude map[string]*regexp.Regexp
}

// Threshold fires when Count matching events share a group within Window.
// With Distinct, events with the same value of that field count as one.
type Threshold struct {
	Count    int      `yaml:"count"`
	Window   Duration `yaml:"window"`
	GroupBy  []string `yaml:"group_by"`
	Distinct string   `yaml:"distinct"`
}

// Block makes socd refuse an address in the WAF when the rule alerts, without
// asking anyone.
type Block struct {
	Field string   `yaml:"field"` // holds the address; must be in threshold.group_by
	For   Duration `yaml:"for"`
}

// maxBlock bounds automatic blocks. Longer ones are for a person to decide.
const maxBlock = 7 * 24 * time.Hour

func (r *Rule) checkBlock() error {
	b, t := r.Block, r.Threshold
	if t == nil {
		return errors.New("block needs a threshold: one event is not enough to shut someone out")
	}
	if !slices.Contains(t.GroupBy, b.Field) {
		return errors.New("block.field must be one of the fields in threshold.group_by")
	}
	if d := time.Duration(b.For); d < time.Minute || d > maxBlock {
		return fmt.Errorf("block.for must be between 1m and %s", maxBlock)
	}
	if r.Suppress > b.For || r.Suppress == 0 && t.Window > b.For {
		return errors.New("suppress (by default threshold.window) must not be longer than block.for, or an address that goes on after the block would not be blocked again")
	}
	return nil
}

// FirstSeen fires the first time a combination of Fields is seen.
type FirstSeen struct {
	Fields []string `yaml:"fields"`
}

// Duration reads Go durations such as "2m" or "1h30m" from YAML.
type Duration time.Duration

// UnmarshalYAML parses a duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalText writes the duration.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// compile validates the rule and prepares matchers.
func (r *Rule) compile() error {
	if !idPattern.MatchString(r.ID) {
		return fmt.Errorf("id %q: use lowercase letters, digits, '.', '_' and '-'", r.ID)
	}
	if r.Title == "" {
		return errors.New("title is required")
	}
	if len(r.Where) == 0 && len(r.Regex) == 0 && r.sigma == nil {
		return errors.New("needs at least one where or regex condition")
	}
	if r.Threshold != nil && r.FirstSeen != nil {
		return errors.New("threshold and first_seen cannot be combined")
	}
	if t := r.Threshold; t != nil {
		if t.Count < 2 {
			return errors.New("threshold.count must be at least 2")
		}
		if t.Window <= 0 {
			return errors.New("threshold.window is required")
		}
	}
	if r.Block != nil {
		if err := r.checkBlock(); err != nil {
			return err
		}
	}
	if f := r.FirstSeen; f != nil && len(f.Fields) == 0 {
		return errors.New("first_seen.fields is required")
	}

	r.where = map[string]map[string]bool{}
	for field, values := range r.Where {
		set := map[string]bool{}
		for _, v := range values {
			set[v] = true
		}
		r.where[field] = set
	}
	r.regex = map[string]*regexp.Regexp{}
	for field, expr := range r.Regex {
		re, err := regexp.Compile(expr)
		if err != nil {
			return fmt.Errorf("regex.%s: %w", field, err)
		}
		r.regex[field] = re
	}
	r.exclude = map[string]*regexp.Regexp{}
	for field, expr := range r.Exclude {
		re, err := regexp.Compile(expr)
		if err != nil {
			return fmt.Errorf("exclude.%s: %w", field, err)
		}
		r.exclude[field] = re
	}
	return nil
}

// LoadDir loads every *.yml and *.yaml file under dir (recursively). A file
// may hold several rules separated by "---". All errors are reported, and
// no rules are returned if any rule is invalid.
func LoadDir(dir string) ([]*Rule, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && p != dir {
			return filepath.SkipDir
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)

	var rules []*Rule
	var errs []error
	seen := map[string]string{}
	for _, f := range files {
		rs, err := loadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rs {
			if prev, dup := seen[r.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: rule %q already defined in %s", f, r.ID, prev))
				continue
			}
			seen[r.ID] = f
			rules = append(rules, r)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rules, nil
}

func loadFile(path string) ([]*Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var rules []*Rule
	for i := 0; ; i++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: document %d: %w", path, i+1, err)
		}
		var r *Rule
		if isSigma(&doc) {
			r, err = fromSigma(&doc, path, i)
			if err != nil {
				return nil, fmt.Errorf("%s: document %d (Sigma): %w", path, i+1, err)
			}
		} else {
			r, err = decodeNative(&doc)
			if err != nil {
				return nil, fmt.Errorf("%s: document %d: %w", path, i+1, err)
			}
		}
		r.File = path
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("%s: rule %q: %w", path, r.ID, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// decodeNative decodes a socd rule strictly, rejecting unknown keys so
// typos are caught.
func decodeNative(doc *yaml.Node) (*Rule, error) {
	b, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var r Rule
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// LoadFile loads the rules in one file, socd or Sigma format.
func LoadFile(path string) ([]*Rule, error) { return loadFile(path) }
