package modsecurity

import (
	"log"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/logtail"
)

// AuditEntry represents a parsed ModSecurity audit log entry.
type AuditEntry struct {
	UniqueID   string
	Timestamp  string
	SourceIP   string
	SourcePort string
	DestIP     string
	DestPort   string
	Method     string
	URI        string
	Host       string
	UserAgent  string
	StatusCode string
	Rules      []RuleMatch
	Action     string // "Intercepted" or ""
	EngineMode string // "ENABLED" or "DETECTION_ONLY"
	Denied     bool   // a rule's message says it denied the request
}

// Blocked reports whether ModSecurity stopped the request. Rules that only
// log (pass, tracking rules, DetectionOnly) write entries too. The response
// status does not tell: a site answers 403 on its own, and a block may
// redirect or drop the connection.
func (e *AuditEntry) Blocked() bool {
	if e.EngineMode == "DETECTION_ONLY" {
		return false // this mode never stops a request
	}
	return e.Denied || strings.HasPrefix(e.Action, "Intercepted")
}

// Reportable reports whether the entry is an event: a block, or a request
// let through that matched a rule about a known kind of attack. A rule that
// only logs and names no attack (such as one that tracks API logins) is
// ordinary traffic.
func (e *AuditEntry) Reportable() bool {
	return len(e.Rules) > 0 && (e.Blocked() || MapAttackToEventType(e.AttackCategory()) != "modsecurity_block")
}

// RuleMatch represents a single ModSecurity rule match from the H section.
type RuleMatch struct {
	ID       string
	Msg      string
	Data     string
	Severity string // CRITICAL, ERROR, WARNING, NOTICE
	Tags     []string
}

// AuditEventFunc is called when a ModSecurity block/detection is parsed.
type AuditEventFunc func(entry AuditEntry)

// knownAuditLogPaths are the common locations for ModSecurity audit logs.
var knownAuditLogPaths = []string{
	"/var/log/modsec_audit.log",
	"/var/log/bunkerweb/modsec_audit.log",
	"/var/log/apache2/modsec_audit.log",
	"/var/log/httpd/modsec_audit.log",
	"/usr/local/apache/logs/modsec_audit.log",
	"/var/log/nginx/modsec_audit.log",
}

// regex to match section boundaries: --<id>-<section>--
var sectionBoundary = regexp.MustCompile(`^--([a-zA-Z0-9]+)-([A-Z])--$`)

// regex to extract fields from H section Message: lines
var reRuleID = regexp.MustCompile(`\[id "(\d+)"\]`)
var reRuleMsg = regexp.MustCompile(`\[msg "([^"]+)"\]`)
var reRuleData = regexp.MustCompile(`\[data "([^"]+)"\]`)
var reRuleSeverity = regexp.MustCompile(`\[severity "([^"]+)"\]`)
var reRuleTag = regexp.MustCompile(`\[tag "([^"]+)"\]`)

// AuditLogWatcher tails a ModSecurity audit log and emits parsed events.
type AuditLogWatcher struct {
	logPath string
	onEvent AuditEventFunc
	mu      sync.Mutex
	stop    chan struct{}

	// Rate limiting: group events per IP within a window
	recentIPs map[string]time.Time
	rateLimit time.Duration

	cur auditEntryState // the entry being read (tail goroutine only)
}

// DetectAuditLogPath finds the ModSecurity audit log, checking env var first.
func DetectAuditLogPath() string {
	if p := os.Getenv("MODSEC_AUDIT_LOG"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	for _, p := range knownAuditLogPaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	return ""
}

// NewAuditLogWatcher creates a watcher for the ModSecurity audit log.
// Returns nil if no audit log is found.
func NewAuditLogWatcher(onEvent AuditEventFunc) *AuditLogWatcher {
	path := DetectAuditLogPath()
	if path == "" {
		return nil
	}

	log.Printf("[modsec-audit] detected audit log: %s", path)

	return &AuditLogWatcher{
		logPath:   path,
		onEvent:   onEvent,
		stop:      make(chan struct{}),
		recentIPs: make(map[string]time.Time),
		rateLimit: 10 * time.Second, // max 1 event per IP per 10s
	}
}

// Run starts tailing the audit log. Blocks until Stop() is called.
func (w *AuditLogWatcher) Run() {
	log.Printf("[modsec-audit] watching %s", w.logPath)

	for {
		select {
		case <-w.stop:
			return
		default:
		}

		if err := w.tail(); err != nil {
			log.Printf("[modsec-audit] error: %v — retrying in 10s", err)
			select {
			case <-w.stop:
				return
			case <-time.After(10 * time.Second):
			}
		}
	}
}

// Stop signals the watcher to stop.
func (w *AuditLogWatcher) Stop() {
	close(w.stop)
}

// Path returns the audit log path being watched.
func (w *AuditLogWatcher) Path() string {
	return w.logPath
}

// Bounds on what the tail keeps (the audit log holds request bodies, and
// its writer may not be root): a line over maxAuditLine is dropped, and of
// an entry only the sections parsed below are kept, maxAuditSection bytes
// each.
const (
	maxAuditRead    = 4 << 20
	maxAuditLine    = 256 << 10
	maxAuditSection = 64 << 10
)

func (w *AuditLogWatcher) tail() error {
	t := logtail.New(w.logPath)
	t.MaxRead, t.MaxLine = maxAuditRead, maxAuditLine
	t.OnReset = func() { w.cur = auditEntryState{} } // rotated mid-entry
	if err := t.Start(); err != nil {
		return err
	}
	w.cur = auditEntryState{}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-w.stop:
			return nil
		case <-ticker.C:
		}
		if err := t.Drain(w.feedLine); err != nil {
			return err
		}
	}
}

// auditEntryState is the serial-format entry being read. Its boundaries
// ("--<id>-<section>--") are those with the id of its A section: ModSecurity
// picks the id at random for every transaction, so a request (its body is
// logged in the entry) can't know it, and a boundary with any other id is
// just text. Only the sections parsed (A, B, F, H) are kept, the first time
// each comes.
type auditEntryState struct {
	id       string
	section  string
	sections map[string]*strings.Builder
	started  time.Time
}

// auditEntryStale: an entry whose Z boundary never came (a line dropped as
// too long, a writer killed) is given up this long after its A boundary,
// when another transaction's A boundary comes. A request body is written
// with the rest of its entry, at once, so a boundary inside it never comes
// that late.
const auditEntryStale = 30 * time.Second

// auditNow is replaced in tests.
var auditNow = time.Now

// parsedSections are the sections parseSections reads.
var parsedSections = map[string]bool{"A": true, "B": true, "F": true, "H": true}

// feedLine reads one line of the audit log.
func (w *AuditLogWatcher) feedLine(line string) {
	line = strings.TrimSuffix(line, "\r")
	cur := &w.cur
	if m := sectionBoundary.FindStringSubmatch(line); m != nil {
		id, sec := m[1], m[2]
		switch {
		case cur.id == "" && sec == "A", cur.id == id && sec == "A",
			sec == "A" && auditNow().Sub(cur.started) > auditEntryStale:
			*cur = auditEntryState{id: id, section: "A", sections: map[string]*strings.Builder{}, started: auditNow()}
			cur.sections["A"] = &strings.Builder{}
			return
		case cur.id != "" && cur.id == id && sec == "Z":
			sections := make(map[string]string, len(cur.sections))
			for k, b := range cur.sections {
				sections[k] = b.String()
			}
			*cur = auditEntryState{}
			w.handleEntry(w.parseSections(sections))
			return
		case cur.id != "" && cur.id == id:
			cur.section = ""
			if parsedSections[sec] && cur.sections[sec] == nil {
				cur.section = sec
				cur.sections[sec] = &strings.Builder{}
			}
			return
		}
		// Another id: text of the current section, if any.
	}
	if cur.id == "" || cur.section == "" {
		return
	}
	b := cur.sections[cur.section]
	if b.Len()+len(line)+1 > maxAuditSection {
		return
	}
	b.WriteString(line)
	b.WriteByte('\n')
}

// processBuffer reads the complete lines of buf and leaves the last,
// incomplete one in it.
func (w *AuditLogWatcher) processBuffer(buf *string) {
	for {
		i := strings.IndexByte(*buf, '\n')
		if i < 0 {
			// The last entry of a file may end without a line feed.
			if sectionBoundary.MatchString(strings.TrimSuffix(*buf, "\r")) {
				w.feedLine(*buf)
				*buf = ""
			}
			return
		}
		line := (*buf)[:i]
		*buf = (*buf)[i+1:]
		w.feedLine(line)
	}
}

// handleEntry reports a parsed entry, at most once per address and
// rateLimit.
func (w *AuditLogWatcher) handleEntry(entry *AuditEntry) {
	// Only entries with rule matches are events. An entry without one (a request logged for
	// its status alone, like the agent's own virtual-patch probe, whose rule is nolog) must
	// not use up the address's rate limit either, nor must a rule that only logs.
	if entry == nil || !entry.Reportable() {
		return
	}

	// Rate limit: skip if we recently reported this IP. Requests let through have their own
	// limit, so that they never hide a block.
	if entry.SourceIP != "" {
		key := entry.SourceIP
		if !entry.Blocked() {
			key += " passed"
		}
		w.mu.Lock()
		lastSeen, exists := w.recentIPs[key]
		now := time.Now()
		if exists && now.Sub(lastSeen) < w.rateLimit {
			w.mu.Unlock()
			return
		}
		w.recentIPs[key] = now
		// Prune old entries periodically
		if len(w.recentIPs) > 1000 {
			for ip, t := range w.recentIPs {
				if now.Sub(t) > 5*time.Minute {
					delete(w.recentIPs, ip)
				}
			}
		}
		w.mu.Unlock()
	}

	w.onEvent(*entry)
}

// parseSections builds the entry of the sections of one transaction.
func (w *AuditLogWatcher) parseSections(sections map[string]string) *AuditEntry {
	entry := &AuditEntry{}

	// Parse section A: timestamp, unique ID, source IP/port, dest IP/port
	if a, ok := sections["A"]; ok {
		w.parseSectionA(a, entry)
	}

	// Parse section B: request line + headers
	if b, ok := sections["B"]; ok {
		w.parseSectionB(b, entry)
	}

	// Parse section F: response headers (status code)
	if f, ok := sections["F"]; ok {
		w.parseSectionF(f, entry)
	}

	// Parse section H: rule matches, action, engine mode
	if h, ok := sections["H"]; ok {
		w.parseSectionH(h, entry)
	}

	// Skip entries without a valid source IP (malformed)
	ip := net.ParseIP(entry.SourceIP)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		entry.SourceIP = v4.String()
	} else {
		entry.SourceIP = ip.String()
	}

	return entry
}

// parseSectionA extracts timestamp, unique ID, and connection info.
// Format: [timestamp] unique_id source_ip source_port dest_ip dest_port
func (w *AuditLogWatcher) parseSectionA(text string, entry *AuditEntry) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}

	// Extract timestamp in brackets
	if idx := strings.Index(text, "]"); idx > 0 {
		entry.Timestamp = strings.TrimPrefix(text[:idx+1], "[")
		text = strings.TrimSpace(text[idx+1:])
	}

	parts := strings.Fields(text)
	if len(parts) >= 1 {
		entry.UniqueID = parts[0]
	}
	if len(parts) >= 2 {
		entry.SourceIP = parts[1]
	}
	if len(parts) >= 3 {
		entry.SourcePort = parts[2]
	}
	if len(parts) >= 4 {
		entry.DestIP = parts[3]
	}
	if len(parts) >= 5 {
		entry.DestPort = parts[4]
	}
}

// parseSectionB extracts the request method, URI, and key headers.
func (w *AuditLogWatcher) parseSectionB(text string, entry *AuditEntry) {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) == 0 {
		return
	}

	// First line is the request line: METHOD URI PROTOCOL
	reqParts := strings.Fields(lines[0])
	if len(reqParts) >= 1 {
		entry.Method = reqParts[0]
	}
	if len(reqParts) >= 2 {
		entry.URI = reqParts[1]
		// Truncate long URIs
		if len(entry.URI) > 500 {
			entry.URI = entry.URI[:500]
		}
	}

	// Parse headers
	for _, line := range lines[1:] {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "host:") {
			entry.Host = strings.TrimSpace(line[5:])
		} else if strings.HasPrefix(lower, "user-agent:") {
			entry.UserAgent = strings.TrimSpace(line[11:])
			if len(entry.UserAgent) > 200 {
				entry.UserAgent = entry.UserAgent[:200]
			}
		}
	}
}

// parseSectionF extracts the response status code.
func (w *AuditLogWatcher) parseSectionF(text string, entry *AuditEntry) {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) == 0 {
		return
	}

	// First line: HTTP/1.1 403 Forbidden
	parts := strings.Fields(lines[0])
	if len(parts) >= 2 {
		entry.StatusCode = parts[1]
	}
}

// parseSectionH extracts rule matches, action, and engine mode.
func (w *AuditLogWatcher) parseSectionH(text string, entry *AuditEntry) {
	lines := strings.Split(text, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)

		if strings.HasPrefix(line, "Message:") {
			// Only the start of the message is ModSecurity's: the rest can hold
			// request data.
			if strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(line, "Message:")), "Access denied") {
				entry.Denied = true
			}
			rule := RuleMatch{}

			if m := reRuleID.FindStringSubmatch(line); len(m) > 1 {
				rule.ID = m[1]
			}
			if m := reRuleMsg.FindStringSubmatch(line); len(m) > 1 {
				rule.Msg = m[1]
			}
			if m := reRuleData.FindStringSubmatch(line); len(m) > 1 {
				rule.Data = m[1]
				// Truncate matched data for privacy
				if len(rule.Data) > 200 {
					rule.Data = rule.Data[:200]
				}
			}
			if m := reRuleSeverity.FindStringSubmatch(line); len(m) > 1 {
				rule.Severity = m[1]
			}

			// Extract all tags
			for _, tm := range reRuleTag.FindAllStringSubmatch(line, -1) {
				if len(tm) > 1 {
					rule.Tags = append(rule.Tags, tm[1])
				}
			}

			// Only add rules that have an ID (skip generic messages)
			if rule.ID != "" {
				entry.Rules = append(entry.Rules, rule)
			}
		} else if strings.HasPrefix(line, "Action:") {
			entry.Action = strings.TrimSpace(strings.TrimPrefix(line, "Action:"))
		} else if strings.HasPrefix(line, "Engine-Mode:") {
			entry.EngineMode = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "Engine-Mode:")), "\"")
		}
	}
}

// HighestSeverity returns the highest severity from all rule matches.
// CRITICAL > ERROR > WARNING > NOTICE
func (e *AuditEntry) HighestSeverity() string {
	severityRank := map[string]int{
		"CRITICAL": 4,
		"ERROR":    3,
		"WARNING":  2,
		"NOTICE":   1,
	}

	highest := ""
	highestRank := 0

	for _, r := range e.Rules {
		if rank, ok := severityRank[r.Severity]; ok && rank > highestRank {
			highest = r.Severity
			highestRank = rank
		}
	}

	return highest
}

// AttackCategory extracts the primary attack category from rule tags.
// Returns tags like "attack-sqli", "attack-xss", etc. Comodo WAF rules have
// no attack-* tags: their category comes from the rule message
// (comodoCategory).
func (e *AuditEntry) AttackCategory() string {
	for _, r := range e.Rules {
		for _, tag := range r.Tags {
			if strings.HasPrefix(tag, "attack-") {
				return tag
			}
		}
	}
	for _, r := range e.Rules {
		if isComodoRule(r) {
			if c := comodoCategory(r.Msg); c != "" {
				return c
			}
		}
	}
	return "unknown"
}

// cveTag is a rule tag that is exactly a CVE id ("CVE-2021-44228", or CRS-style
// "cve/cve-2021-44228"). Only whole tags count, never text inside a tag or a message: those
// can carry request data an attacker chose.
var cveTag = regexp.MustCompile(`(?i)^(?:cve/)?(CVE-\d{4}-\d{4,7})$`)

// CVEs returns the CVEs the matched rules are about, without duplicates and at most 10: our
// virtual patches by rule id first, then rules tagged with a CVE.
func (e *AuditEntry) CVEs() []string {
	var out []string
	seen := map[string]bool{}
	add := func(cve string) {
		cve = strings.ToUpper(cve)
		if !seen[cve] && len(out) < 10 {
			seen[cve] = true
			out = append(out, cve)
		}
	}
	for _, r := range e.Rules {
		if cve, ok := VirtualPatchCVE(r.ID); ok {
			add(cve)
		}
	}
	for _, r := range e.Rules {
		for _, tag := range r.Tags {
			if m := cveTag.FindStringSubmatch(tag); m != nil {
				add(m[1])
			}
		}
	}
	return out
}

// Ruleset names the rule set that matched: "comodo" for Comodo WAF rules,
// "" otherwise (OWASP CRS, custom rules).
func (e *AuditEntry) Ruleset() string {
	for _, r := range e.Rules {
		if isComodoRule(r) {
			return "comodo"
		}
	}
	return ""
}

// isComodoRule: Comodo WAF (CWAF) messages start with "COMODO WAF:" and
// its rules carry the CWAF tag.
func isComodoRule(r RuleMatch) bool {
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(r.Msg)), "COMODO WAF") {
		return true
	}
	for _, t := range r.Tags {
		if strings.EqualFold(t, "CWAF") {
			return true
		}
	}
	return false
}

// comodoCategories maps words of a Comodo WAF rule message to the CRS
// attack tag of the same kind, first match wins. A message that names none
// of them stays unclassified.
var comodoCategories = []struct {
	words []string
	tag   string
}{
	{[]string{"sql injection", "sqli", "blind sql", "sql attack"}, "attack-sqli"},
	{[]string{"xss", "cross site scripting", "cross-site scripting"}, "attack-xss"},
	{[]string{"remote file inclusion", "remote file injection", "rfi attack"}, "attack-rfi"},
	{[]string{"local file inclusion", "lfi attack", "directory traversal", "path traversal", "traversal attack"}, "attack-lfi"},
	{[]string{"php injection", "php code injection"}, "attack-injection-php"},
	{[]string{"command injection", "remote command execution", "os command", "code injection", "code execution", "shellshock", "backdoor", "web shell", "webshell"}, "attack-rce"},
	{[]string{"session fixation"}, "attack-fixation"},
	{[]string{"information leakage", "information disclosure", "source code leakage", "leakage"}, "attack-disclosure"},
}

// comodoCategory classifies a Comodo WAF rule message
// ("COMODO WAF: SQLi Attack Detected||example.com|F|2"), "" when unknown.
func comodoCategory(msg string) string {
	m := strings.ToLower(msg)
	if i := strings.Index(m, "||"); i >= 0 {
		m = m[:i] // "||host|F|2": the request's host, not the rule
	}
	for _, c := range comodoCategories {
		for _, w := range c.words {
			if strings.Contains(m, w) {
				return c.tag
			}
		}
	}
	return ""
}

// MapSeverityToInfraFence converts ModSecurity severity to InfraFence severity.
func MapSeverityToInfraFence(modSecSeverity string) string {
	switch strings.ToUpper(modSecSeverity) {
	case "CRITICAL":
		return "critical"
	case "ERROR":
		return "high"
	case "WARNING":
		return "warning"
	case "NOTICE":
		return "info"
	default:
		return "info"
	}
}

// MapAttackToEventType converts CRS attack tags to InfraFence event types.
func MapAttackToEventType(attackTag string) string {
	mapping := map[string]string{
		"attack-sqli":            "sql_injection",
		"attack-xss":            "xss_attempt",
		"attack-rce":            "rce_attempt",
		"attack-lfi":            "path_traversal",
		"attack-rfi":            "path_traversal",
		"attack-injection-php":  "rce_attempt",
		"attack-fixation":       "web_exploit",
		"attack-reputation-ip":  "web_exploit",
		"attack-generic":        "web_exploit",
		"attack-protocol":       "web_exploit",
		"attack-disclosure":     "config_probe",
	}

	if eventType, ok := mapping[attackTag]; ok {
		return eventType
	}
	return "modsecurity_block"
}
