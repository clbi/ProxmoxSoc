package rules

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SigmaInfo describes a rule that was loaded from a Sigma file
// (https://sigmahq.io). Sigma rules can be dropped into the rules directory
// unchanged; socd reads the detection, condition, level and logsource.
type SigmaInfo struct {
	ID         string   // the rule's Sigma UUID
	Status     string   // stable, test, experimental, ...
	Author     string   //
	References []string //
	Logsource  string   // e.g. "linux/sshd" or "webserver"
	Condition  string   // the condition as written
}

// sigmaDoc is a Sigma rule as written in YAML. Unknown top-level keys are
// allowed, as the Sigma specification permits custom attributes.
type sigmaDoc struct {
	Title          string            `yaml:"title"`
	ID             string            `yaml:"id"`
	Status         string            `yaml:"status"`
	Description    string            `yaml:"description"`
	Author         string            `yaml:"author"`
	References     []string          `yaml:"references"`
	Tags           []string          `yaml:"tags"`
	Level          string            `yaml:"level"`
	FalsePositives StringList        `yaml:"falsepositives"`
	Logsource      map[string]string `yaml:"logsource"`
	Detection      yaml.Node         `yaml:"detection"`
	Action         string            `yaml:"action"`
	Socd           *sigmaExt         `yaml:"socd"`
}

// sigmaExt is socd's own custom attribute in a Sigma file. It lets a Sigma
// rule use socd features such as thresholds without changing the detection.
type sigmaExt struct {
	ID        string                `yaml:"id"`
	Title     string                `yaml:"title"`
	Severity  *Severity             `yaml:"severity"`
	Disabled  bool                  `yaml:"disabled"`
	Tags      []string              `yaml:"tags"`
	Where     map[string]StringList `yaml:"where"`
	Regex     map[string]string     `yaml:"regex"`
	Exclude   map[string]string     `yaml:"exclude"`
	Threshold *Threshold            `yaml:"threshold"`
	FirstSeen *FirstSeen            `yaml:"first_seen"`
	Suppress  Duration              `yaml:"suppress"`
}

// isSigma reports whether a YAML document looks like a Sigma rule.
func isSigma(doc *yaml.Node) bool {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		switch doc.Content[i].Value {
		case "detection", "correlation", "logsource":
			return true
		}
	}
	return false
}

// isSigmaCorrelation reports whether the document is a Sigma correlation
// rule, which socd does not run (use socd.threshold instead).
func isSigmaCorrelation(doc *yaml.Node) bool {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == "correlation" {
			return true
		}
	}
	return false
}

var sigmaLevels = map[string]Severity{
	"informational": Info, "info": Info, "low": Low, "medium": Medium, "high": High, "critical": Critical,
}

// logsource maps a Sigma logsource to the syslog app names that carry
// those logs. An empty list means any app. ok is false when socd has no
// such logs (e.g. Windows or process creation events).
func sigmaLogsource(ls map[string]string) (name string, apps []string, mapping map[string]string, err error) {
	product := strings.ToLower(ls["product"])
	service := strings.ToLower(ls["service"])
	category := strings.ToLower(ls["category"])

	switch {
	case category == "webserver" && (product == "" || product == "linux"):
		return "webserver", []string{"caddy", "nginx", "apache2", "httpd"}, webserverFields, nil
	case category == "webserver":
		return "", nil, nil, fmt.Errorf("logsource webserver/%s stöds inte", product)
	case category != "":
		return "", nil, nil, fmt.Errorf("logsource category %q stöds inte (socd tar emot syslog, inte %s-händelser)", category, category)
	case product != "linux":
		if product == "" && service == "" {
			return "", nil, nil, errors.New("logsource saknas")
		}
		return "", nil, nil, fmt.Errorf("logsource product %q stöds inte", product)
	}

	switch service {
	case "", "syslog":
		return strings.TrimSuffix("linux/"+service, "/"), nil, nil, nil
	case "auditd":
		return "linux/auditd", []string{"auditd", "audisp-syslog", "audit", "kernel"}, nil, nil
	case "sshd":
		return "linux/sshd", []string{"sshd", "sshd-session"}, nil, nil
	case "auth":
		return "linux/auth", []string{"sshd", "sshd-session", "sudo", "su", "login", "passwd", "chpasswd", "useradd", "usermod", "userdel", "groupadd", "gpasswd", "systemd-logind", "unix_chkpwd", "polkitd", "pkexec"}, nil, nil
	case "sudo":
		return "linux/sudo", []string{"sudo"}, nil, nil
	case "cron":
		return "linux/cron", []string{"cron", "CRON", "crond", "crontab", "anacron"}, nil, nil
	case "clamav":
		return "linux/clamav", []string{"clamd", "freshclam", "clamscan"}, nil, nil
	case "vsftpd":
		return "linux/vsftpd", []string{"vsftpd"}, nil, nil
	case "guacamole":
		return "linux/guacamole", []string{"guacd", "guacamole"}, nil, nil
	}
	return "", nil, nil, fmt.Errorf("logsource linux/%s stöds inte", service)
}

// webserverFields maps Sigma's webserver field names onto the fields of a
// Caddy JSON access log.
var webserverFields = map[string]string{
	"cs-method":     "request.method",
	"c-uri":         "request.uri",
	"cs-uri":        "request.uri",
	"cs-uri-query":  "request.uri",
	"cs-uri-stem":   "request.uri",
	"sc-status":     "status",
	"c-ip":          "request.client_ip",
	"src_ip":        "request.client_ip",
	"cs-host":       "request.host",
	"cs-user-agent": "request.headers.User-Agent",
	"c-useragent":   "request.headers.User-Agent",
	"cs-referer":    "request.headers.Referer",
	"cs-referrer":   "request.headers.Referer",
	"cs-cookie":     "request.headers.Cookie",
}

var idUnsafe = regexp.MustCompile(`[^a-z0-9._-]+`)

// sigmaRuleID derives a socd rule id from the file name, which in the
// SigmaHQ repository is unique and readable (lnx_sshd_susp_ssh).
func sigmaRuleID(path string, index int) string {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	id := strings.Trim(idUnsafe.ReplaceAllString(base, "-"), "-._")
	if id == "" {
		id = "sigma"
	}
	if index > 0 {
		id = fmt.Sprintf("%s-%d", id, index+1)
	}
	return id
}

// fromSigma turns a Sigma document into a socd rule.
func fromSigma(doc *yaml.Node, path string, index int) (*Rule, error) {
	if isSigmaCorrelation(doc) {
		return nil, errors.New("Sigma-korrelationsregler stöds inte; använd socd.threshold i basregeln")
	}
	var s sigmaDoc
	if err := doc.Decode(&s); err != nil {
		return nil, err
	}
	if s.Action != "" {
		return nil, fmt.Errorf("Sigma action %q (regelsamlingar) stöds inte", s.Action)
	}
	if s.Title == "" {
		return nil, errors.New("title saknas")
	}
	lsName, apps, mapping, err := sigmaLogsource(s.Logsource)
	if err != nil {
		return nil, err
	}
	det, err := compileDetection(&s.Detection, mapping)
	if err != nil {
		return nil, err
	}

	title := s.Title + " ({{host}})"
	if lsName == "webserver" {
		// Show who did it; c-ip etc. are filled from the access log.
		for _, f := range []string{"c-ip", "cs-host", "c-uri"} {
			if !slices.Contains(det.used, f) {
				det.used = append(det.used, f)
			}
		}
		title = s.Title + " från {{c-ip}} mot {{cs-host}}"
	}
	r := &Rule{
		ID:    sigmaRuleID(path, index),
		Title: title,
		// Sigma rules fire on every matching event. Without a socd
		// setting, alert at most once per hour per host so a scan does not
		// flood Home Assistant.
		Suppress:    Duration(time.Hour),
		Description: strings.TrimSpace(s.Description),
		Severity:    Medium,
		Tags:        append([]string{"sigma"}, s.Tags...),
		Where:       map[string]StringList{},
		sigma:       det,
		Sigma: &SigmaInfo{
			ID: s.ID, Status: s.Status, Author: s.Author, References: s.References,
			Logsource: lsName, Condition: det.text,
		},
	}
	if len(s.FalsePositives) > 0 {
		fp := strings.Join(s.FalsePositives, "; ")
		if r.Description != "" {
			r.Description += " "
		}
		r.Description += "Falsklarm: " + fp + "."
	}
	if s.Level != "" {
		sv, ok := sigmaLevels[strings.ToLower(s.Level)]
		if !ok {
			return nil, fmt.Errorf("okänd level %q", s.Level)
		}
		r.Severity = sv
	}
	switch strings.ToLower(s.Status) {
	case "deprecated", "unsupported":
		r.Disabled = true
	}
	if len(apps) > 0 {
		r.Where["app"] = apps
	}

	if x := s.Socd; x != nil {
		if x.ID != "" {
			r.ID = x.ID
		}
		if x.Title != "" {
			r.Title = x.Title
		}
		if x.Severity != nil {
			r.Severity = *x.Severity
		}
		r.Disabled = r.Disabled || x.Disabled
		r.Tags = append(r.Tags, x.Tags...)
		for k, v := range x.Where {
			r.Where[k] = v
		}
		r.Regex, r.Exclude = x.Regex, x.Exclude
		r.Threshold, r.FirstSeen = x.Threshold, x.FirstSeen
		if x.Suppress > 0 || x.Threshold != nil || x.FirstSeen != nil {
			r.Suppress = x.Suppress
		}
	}
	return r, nil
}

// sigmaSorted returns the keys of m in order, for stable output.
func sigmaSorted(m map[string]*sigmaSearch) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
