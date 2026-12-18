package rules

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// sigmaDetection is a compiled Sigma detection section.
type sigmaDetection struct {
	searches map[string]*sigmaSearch
	cond     condNode
	text     string
	mapping  map[string]string
	used     []string // Sigma field names the detection reads, copied into alerts
}

// sigmaSearch is one search identifier: an OR of groups, each an AND of
// field conditions.
type sigmaSearch struct {
	alts [][]*fieldCond
}

// fieldCond tests one field (or, for keywords, the whole message).
type fieldCond struct {
	field   string // empty for keywords
	all     bool   // every value must match (|all)
	null    bool   // field must be missing or empty
	exists  *bool  // |exists
	matches []func(string) bool
}

// sigmaEvent resolves Sigma field names against an event. JSON in the
// message (as in Caddy's access log) is parsed on first use.
type sigmaEvent struct {
	fields  map[string]string
	mapping map[string]string
	json    map[string]string
	parsed  bool
	kv      map[string]string
}

func (e *sigmaEvent) get(name string) (string, bool) {
	if m, ok := e.mapping[name]; ok {
		name = m
	}
	if v, ok := e.fields[name]; ok {
		return v, true
	}
	if !e.parsed {
		e.parsed = true
		e.json = flattenJSON(e.fields["message"])
	}
	if v, ok := e.json[name]; ok {
		return v, true
	}
	if e.kv == nil {
		e.kv = parseKV(e.fields["message"])
	}
	v, ok := e.kv[name]
	return v, ok
}

// hexArg matches the hex encoding auditd uses for arguments with spaces or
// special characters.
var hexArg = regexp.MustCompile(`^(?:[0-9A-F]{2})+$`)

// kvPair matches key=value and key="value" as in auditd and many daemons.
var kvPair = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_-]*)=("[^"]*"|'[^']*'|[^\s"']*)`)

// parseKV reads key=value pairs from a log message. Unquoted hex values of
// auditd's argument fields are decoded, as Sigma rules expect plain text.
func parseKV(s string) map[string]string {
	out := map[string]string{}
	for _, m := range kvPair.FindAllStringSubmatch(s, -1) {
		k, v := m[1], m[2]
		if _, dup := out[k]; dup {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		} else if auditHexField(k) && hexArg.MatchString(v) {
			if b, err := hex.DecodeString(v); err == nil {
				v = strings.ReplaceAll(string(b), "\x00", " ")
			}
		}
		out[k] = v
	}
	return out
}

func auditHexField(k string) bool {
	switch k {
	case "name", "exe", "comm", "cwd", "proctitle", "cmd":
		return true
	}
	return len(k) > 1 && k[0] == 'a' && k[1] >= '0' && k[1] <= '9'
}

// flattenJSON parses the first JSON object in s into dotted keys. Arrays of
// scalars are joined with ", ".
func flattenJSON(s string) map[string]string {
	i := strings.IndexByte(s, '{')
	if i < 0 {
		return nil
	}
	var v map[string]any
	dec := json.NewDecoder(strings.NewReader(s[i:]))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	out := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, c)
			}
		case []any:
			parts := make([]string, 0, len(t))
			for _, c := range t {
				switch c.(type) {
				case map[string]any, []any:
					continue
				}
				parts = append(parts, scalarString(c))
			}
			out[prefix] = strings.Join(parts, ", ")
		default:
			out[prefix] = scalarString(t)
		}
	}
	walk("", v)
	return out
}

func scalarString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	default:
		return fmt.Sprint(t)
	}
}

// match evaluates the detection. On a match, the fields the detection
// reads are added to fields so they show up in the alert.
func (d *sigmaDetection) match(fields map[string]string) bool {
	e := &sigmaEvent{fields: fields, mapping: d.mapping}
	if !d.cond.eval(d, e) {
		return false
	}
	for _, name := range d.used {
		if _, ok := fields[name]; ok {
			continue
		}
		if v, ok := e.get(name); ok && v != "" {
			fields[name] = v
		}
	}
	return true
}

func (s *sigmaSearch) match(e *sigmaEvent) bool {
	for _, group := range s.alts {
		ok := true
		for _, c := range group {
			if !c.match(e) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (c *fieldCond) match(e *sigmaEvent) bool {
	var v string
	var present bool
	if c.field == "" {
		v, present = e.fields["message"], true
	} else {
		v, present = e.get(c.field)
	}
	if c.exists != nil {
		return (present && v != "") == *c.exists
	}
	if c.null {
		return !present || v == ""
	}
	if !present {
		return false
	}
	if c.all {
		for _, m := range c.matches {
			if !m(v) {
				return false
			}
		}
		return len(c.matches) > 0
	}
	for _, m := range c.matches {
		if m(v) {
			return true
		}
	}
	return false
}

// compileDetection compiles the detection mapping of a Sigma rule.
func compileDetection(n *yaml.Node, mapping map[string]string) (*sigmaDetection, error) {
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("detection saknas eller är inte en mappning")
	}
	d := &sigmaDetection{searches: map[string]*sigmaSearch{}, mapping: mapping}
	var condYAML *yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i].Value, n.Content[i+1]
		switch key {
		case "condition":
			condYAML = val
			continue
		case "timeframe":
			return nil, errors.New("timeframe (gammal aggregering) stöds inte; använd socd.threshold")
		}
		s, err := compileSearch(val)
		if err != nil {
			return nil, fmt.Errorf("detection.%s: %w", key, err)
		}
		d.searches[key] = s
		for _, alt := range s.alts {
			for _, c := range alt {
				if c.field != "" && !slices.Contains(d.used, c.field) {
					d.used = append(d.used, c.field)
				}
			}
		}
	}
	if condYAML == nil {
		return nil, errors.New("detection.condition saknas")
	}
	var conds []string
	switch condYAML.Kind {
	case yaml.ScalarNode:
		conds = []string{condYAML.Value}
	case yaml.SequenceNode:
		if err := condYAML.Decode(&conds); err != nil {
			return nil, fmt.Errorf("detection.condition: %w", err)
		}
	default:
		return nil, errors.New("detection.condition: ska vara en sträng eller lista")
	}
	var alts []condNode
	for _, c := range conds {
		node, err := parseCondition(c, d.searches)
		if err != nil {
			return nil, fmt.Errorf("detection.condition %q: %w", c, err)
		}
		alts = append(alts, node)
	}
	d.text = strings.Join(conds, " | ")
	if len(alts) == 1 {
		d.cond = alts[0]
	} else {
		d.cond = orNode(alts)
	}
	return d, nil
}

func compileSearch(n *yaml.Node) (*sigmaSearch, error) {
	s := &sigmaSearch{}
	switch n.Kind {
	case yaml.MappingNode:
		g, err := compileMap(n)
		if err != nil {
			return nil, err
		}
		s.alts = append(s.alts, g)
	case yaml.SequenceNode:
		var keywords []*yaml.Node
		for _, item := range n.Content {
			switch item.Kind {
			case yaml.MappingNode:
				g, err := compileMap(item)
				if err != nil {
					return nil, err
				}
				s.alts = append(s.alts, g)
			case yaml.ScalarNode:
				keywords = append(keywords, item)
			default:
				return nil, errors.New("listor i listor stöds inte")
			}
		}
		if len(keywords) > 0 {
			c, err := compileValues("", nil, keywords)
			if err != nil {
				return nil, err
			}
			s.alts = append(s.alts, []*fieldCond{c})
		}
	case yaml.ScalarNode:
		c, err := compileValues("", nil, []*yaml.Node{n})
		if err != nil {
			return nil, err
		}
		s.alts = append(s.alts, []*fieldCond{c})
	default:
		return nil, errors.New("okänd sökning")
	}
	return s, nil
}

func compileMap(n *yaml.Node) ([]*fieldCond, error) {
	var group []*fieldCond
	for i := 0; i+1 < len(n.Content); i += 2 {
		parts := strings.Split(n.Content[i].Value, "|")
		val := n.Content[i+1]
		var values []*yaml.Node
		switch val.Kind {
		case yaml.ScalarNode:
			values = []*yaml.Node{val}
		case yaml.SequenceNode:
			values = val.Content
		default:
			return nil, fmt.Errorf("%s: värdet ska vara en sträng eller lista", parts[0])
		}
		c, err := compileValues(parts[0], parts[1:], values)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n.Content[i].Value, err)
		}
		group = append(group, c)
	}
	return group, nil
}

// compileValues builds the condition for one field (or keywords when field
// is empty) from its modifiers and values.
func compileValues(field string, mods []string, values []*yaml.Node) (*fieldCond, error) {
	c := &fieldCond{field: field}
	op := "eq"
	if field == "" {
		op = "contains"
	}
	var cased, windash bool
	var encode string
	reFlags := ""
	for _, m := range mods {
		switch m = strings.ToLower(m); m {
		case "contains", "startswith", "endswith", "re", "cidr", "lt", "lte", "gt", "gte", "exists":
			op = m
		case "all":
			c.all = true
		case "cased":
			cased = true
		case "windash":
			windash = true
		case "base64", "base64offset":
			encode = m
		case "i", "m", "s":
			reFlags += m
		default:
			return nil, fmt.Errorf("modifieraren |%s stöds inte", m)
		}
	}

	if op == "exists" {
		if len(values) != 1 {
			return nil, errors.New("|exists vill ha true eller false")
		}
		b, err := strconv.ParseBool(values[0].Value)
		if err != nil {
			return nil, errors.New("|exists vill ha true eller false")
		}
		c.exists = &b
		return c, nil
	}

	for _, vn := range values {
		if vn.Kind != yaml.ScalarNode {
			return nil, errors.New("värden ska vara strängar, tal eller null")
		}
		if vn.Tag == "!!null" {
			if len(values) == 1 {
				c.null = true
				return c, nil
			}
			return nil, errors.New("null i en lista stöds inte")
		}
		vals := []string{vn.Value}
		if windash {
			vals = windashVariants(vn.Value)
		}
		for _, v := range vals {
			var ms []func(string) bool
			var err error
			switch {
			case encode != "":
				ms, err = base64Matchers(op, encode, v)
			default:
				var m func(string) bool
				m, err = valueMatcher(op, v, cased, reFlags)
				ms = []func(string) bool{m}
			}
			if err != nil {
				return nil, err
			}
			c.matches = append(c.matches, ms...)
		}
	}
	return c, nil
}

func windashVariants(v string) []string {
	out := []string{v}
	if strings.Contains(v, "-") {
		out = append(out, strings.ReplaceAll(v, "-", "/"))
	}
	return out
}

func base64Matchers(op, encode, v string) ([]func(string) bool, error) {
	if encode == "base64" {
		m, err := valueMatcher(op, base64.StdEncoding.EncodeToString([]byte(v)), true, "")
		return []func(string) bool{m}, err
	}
	if op != "contains" {
		return nil, errors.New("|base64offset kräver |contains")
	}
	var out []func(string) bool
	start := []int{0, 2, 3}
	end := []int{0, 3, 2}
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + v))
		e := len(enc) - end[(len(v)+i)%3]
		if start[i] >= e {
			continue
		}
		lit := enc[start[i]:e]
		out = append(out, func(s string) bool { return strings.Contains(s, lit) })
	}
	return out, nil
}

func valueMatcher(op, v string, cased bool, reFlags string) (func(string) bool, error) {
	switch op {
	case "re":
		flags := reFlags
		if flags != "" {
			flags = "(?" + flags + ")"
		}
		re, err := regexp.Compile(flags + v)
		if err != nil {
			return nil, fmt.Errorf("|re: %w", err)
		}
		return re.MatchString, nil
	case "cidr":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, fmt.Errorf("|cidr: %w", err)
		}
		return func(s string) bool {
			a, err := netip.ParseAddr(strings.TrimPrefix(s, "::ffff:"))
			return err == nil && p.Contains(a.Unmap())
		}, nil
	case "lt", "lte", "gt", "gte":
		want, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("|%s vill ha ett tal", op)
		}
		return func(s string) bool {
			got, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
			if err != nil {
				return false
			}
			switch op {
			case "lt":
				return got < want
			case "lte":
				return got <= want
			case "gt":
				return got > want
			}
			return got >= want
		}, nil
	}

	if hasWildcard(v) {
		expr := globRegex(v)
		switch op {
		case "eq":
			expr = "^" + expr + "$"
		case "startswith":
			expr = "^" + expr
		case "endswith":
			expr = expr + "$"
		}
		prefix := "(?s)"
		if !cased {
			prefix = "(?is)"
		}
		re, err := regexp.Compile(prefix + expr)
		if err != nil {
			return nil, err
		}
		return re.MatchString, nil
	}

	lit := unescapeSigma(v)
	if !cased {
		lit = strings.ToLower(lit)
	}
	norm := func(s string) string {
		if cased {
			return s
		}
		return strings.ToLower(s)
	}
	switch op {
	case "eq":
		return func(s string) bool { return norm(s) == lit }, nil
	case "contains":
		return func(s string) bool { return strings.Contains(norm(s), lit) }, nil
	case "startswith":
		return func(s string) bool { return strings.HasPrefix(norm(s), lit) }, nil
	case "endswith":
		return func(s string) bool { return strings.HasSuffix(norm(s), lit) }, nil
	}
	return nil, fmt.Errorf("okänd operation %s", op)
}

// hasWildcard reports whether v has an unescaped * or ?.
func hasWildcard(v string) bool {
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '*', '?':
			return true
		}
	}
	return false
}

// globRegex turns a Sigma wildcard string into a regular expression.
func globRegex(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		ch := v[i]
		switch {
		case ch == '\\' && i+1 < len(v) && (v[i+1] == '*' || v[i+1] == '?' || v[i+1] == '\\'):
			b.WriteString(regexp.QuoteMeta(string(v[i+1])))
			i++
		case ch == '*':
			b.WriteString(".*")
		case ch == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	return b.String()
}

func unescapeSigma(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) && (v[i+1] == '*' || v[i+1] == '?' || v[i+1] == '\\') {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// ---- condition ----

type condNode interface {
	eval(d *sigmaDetection, e *sigmaEvent) bool
}

type identNode string
type notNode struct{ n condNode }
type andNode []condNode
type orNode []condNode
type ofNode struct {
	all   bool
	names []string
}

func (n identNode) eval(d *sigmaDetection, e *sigmaEvent) bool {
	return d.searches[string(n)].match(e)
}
func (n notNode) eval(d *sigmaDetection, e *sigmaEvent) bool { return !n.n.eval(d, e) }
func (n andNode) eval(d *sigmaDetection, e *sigmaEvent) bool {
	for _, c := range n {
		if !c.eval(d, e) {
			return false
		}
	}
	return true
}
func (n orNode) eval(d *sigmaDetection, e *sigmaEvent) bool {
	for _, c := range n {
		if c.eval(d, e) {
			return true
		}
	}
	return false
}
func (n ofNode) eval(d *sigmaDetection, e *sigmaEvent) bool {
	for _, name := range n.names {
		ok := d.searches[name].match(e)
		if n.all && !ok {
			return false
		}
		if !n.all && ok {
			return true
		}
	}
	return n.all
}

type condParser struct {
	toks     []string
	pos      int
	searches map[string]*sigmaSearch
}

func tokenize(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	return strings.Fields(s)
}

func parseCondition(s string, searches map[string]*sigmaSearch) (condNode, error) {
	if strings.Contains(s, "|") {
		return nil, errors.New("aggregering med | stöds inte; använd socd.threshold")
	}
	p := &condParser{toks: tokenize(s), searches: searches}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("oväntat %q", p.toks[p.pos])
	}
	return n, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}

func (p *condParser) or() (condNode, error) {
	var parts orNode
	for {
		n, err := p.and()
		if err != nil {
			return nil, err
		}
		parts = append(parts, n)
		if p.peek() != "or" {
			break
		}
		p.pos++
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return parts, nil
}

func (p *condParser) and() (condNode, error) {
	var parts andNode
	for {
		n, err := p.not()
		if err != nil {
			return nil, err
		}
		parts = append(parts, n)
		if p.peek() != "and" {
			break
		}
		p.pos++
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return parts, nil
}

func (p *condParser) not() (condNode, error) {
	if p.peek() == "not" {
		p.pos++
		n, err := p.not()
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	}
	return p.primary()
}

func (p *condParser) primary() (condNode, error) {
	if p.pos >= len(p.toks) {
		return nil, errors.New("villkoret tar slut för tidigt")
	}
	tok := p.toks[p.pos]
	low := strings.ToLower(tok)
	switch {
	case tok == "(":
		p.pos++
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("saknar )")
		}
		p.pos++
		return n, nil
	case (low == "1" || low == "any" || low == "all") && p.pos+1 < len(p.toks) && strings.ToLower(p.toks[p.pos+1]) == "of":
		if p.pos+2 >= len(p.toks) {
			return nil, fmt.Errorf("%s of vad?", tok)
		}
		pattern := p.toks[p.pos+2]
		p.pos += 3
		var names []string
		for _, name := range sigmaSorted(p.searches) {
			if strings.EqualFold(pattern, "them") {
				if !strings.HasPrefix(name, "_") {
					names = append(names, name)
				}
				continue
			}
			if ok, _ := path.Match(pattern, name); ok {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("inga sökningar matchar %q", pattern)
		}
		return ofNode{all: low == "all", names: names}, nil
	}
	if _, ok := p.searches[tok]; !ok {
		return nil, fmt.Errorf("okänd sökning %q", tok)
	}
	p.pos++
	return identNode(tok), nil
}
