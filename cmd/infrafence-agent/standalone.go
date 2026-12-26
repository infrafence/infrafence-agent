package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/firewall"
)

// Standalone mode ("standalone": true in the config): an air-gapped server
// with no dashboard and no registration. The same engine runs; only where
// its inputs come from changes:
//
//   - the settings the dashboard's sync would send come from "policy" in
//     the config file, read again at every local sync (at start, then
//     every 5 minutes): standaloneSync builds the sync response from it,
//     from the bans in force and from the lists of the last bundle import
//     (bundleListsPath), and syncAndApply applies it as usual;
//   - lists, signatures, rules and agent updates come only from signed
//     offline bundles ("infrafence-agent bundle import", bundlecmd.go);
//   - the API client refuses every request without touching the network
//     (api.Client.SetStandalone), and the heartbeat, the real-time push,
//     the downloads (threat feeds, bot lists, YARA Forge, country
//     database), the automatic updates and the uploads are not started:
//     nothing ever contacts the dashboard or GitHub;
//   - events stay in the local event journal (bounded, as always) and go
//     to the log (journald/syslog), and those of at least
//     alert_min_severity to alert_command (standaloneEvents).
//
// Bans the agent makes last localBanFor (24 hours) or their own duration;
// there is no dashboard to escalate repeat offenders.

// standaloneMode: the agent runs standalone (set once at start).
var standaloneMode atomic.Bool

// bundleListsPath keeps the lists of the last bundle import as the sync
// sends them (airgap.SyncLists); a standalone agent's local sync uses them.
var bundleListsPath = "/var/lib/infrafence/bundle-lists.json"

// standalonePolicy is "policy" in a standalone agent's config: the settings
// the dashboard's sync carries, with the dashboard's own JSON types.
type standalonePolicy struct {
	// Mode: "protect" (default) or "monitor" (detect and log, no ban).
	Mode string `json:"mode"`
	// Allowlist: addresses and networks never blocked.
	Allowlist []string `json:"allowlist"`
	// Blocklist: addresses and networks always blocked (firewall rules).
	Blocklist        []string `json:"blocklist"`
	BlockedCountries []string `json:"blocked_countries"`
	// Brute-force detection: failures within the window (seconds) before a
	// ban; 0 keeps the built-in values.
	BFThreshold       int                    `json:"bf_threshold"`
	BFWindow          int                    `json:"bf_window"`
	WAFConfig         *api.WAFConfig         `json:"waf_config"`
	BotPolicy         *api.BotPolicy         `json:"bot_policy"`
	MonitorConfig     *api.MonitorConfig     `json:"monitor_config"`
	MalwareScanConfig *api.MalwareScanConfig `json:"malware_scan_config"`
	SigmaConfig       *api.SigmaConfig       `json:"sigma_config"`
	SessionConfig     *api.SessionConfig     `json:"session_config"`
	SSHServiceUsers   *[]string              `json:"ssh_service_users"`
	// DetectionRules: custom SSH patterns (service "ssh").
	DetectionRules []api.DetectionRule `json:"detection_rules"`
}

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

// parseStandalonePolicy reads and checks a policy. Unknown keys are refused
// (a typo must not pass silently): the agent then keeps the settings it
// applied last.
func parseStandalonePolicy(raw json.RawMessage) (*standalonePolicy, error) {
	var p standalonePolicy
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		if dec.More() {
			return nil, errors.New("policy: more than one JSON value")
		}
	}
	switch p.Mode {
	case "", "protect", "monitor":
	default:
		return nil, fmt.Errorf("policy: mode %q (protect or monitor)", p.Mode)
	}
	for _, a := range p.Allowlist {
		if _, _, err := addrOrNet(a); err != nil {
			return nil, fmt.Errorf("policy: allowlist: %w", err)
		}
	}
	for _, b := range p.Blocklist {
		ip, n, err := addrOrNet(b)
		if err != nil {
			return nil, fmt.Errorf("policy: blocklist: %w", err)
		}
		if ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
			return nil, fmt.Errorf("policy: blocklist: %s cannot be blocked", b)
		}
		if n != nil {
			ones, bits := n.Mask.Size()
			if bits == 32 && ones < 8 || bits == 128 && ones < 16 {
				return nil, fmt.Errorf("policy: blocklist: %s is too broad (at least /8 for IPv4, /16 for IPv6)", b)
			}
			if n.Contains(net.IPv4(127, 0, 0, 1)) || n.Contains(net.IPv6loopback) {
				return nil, fmt.Errorf("policy: blocklist: %s covers the loopback address", b)
			}
		}
	}
	for i, c := range p.BlockedCountries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if !countryCode.MatchString(c) {
			return nil, fmt.Errorf("policy: blocked_countries: %q is not a two-letter country code", p.BlockedCountries[i])
		}
		p.BlockedCountries[i] = c
	}
	if p.BFThreshold < 0 || p.BFWindow < 0 {
		return nil, errors.New("policy: bf_threshold and bf_window cannot be negative")
	}
	return &p, nil
}

// addrOrNet parses an address or a CIDR network.
func addrOrNet(s string) (net.IP, *net.IPNet, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, nil, fmt.Errorf("%q is not an address or a network", s)
		}
		return nil, n, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, nil, fmt.Errorf("%q is not an address or a network", s)
	}
	return ip, nil, nil
}

// blocklistRuleID is a stable firewall rule id for a blocklist entry, far
// above the dashboard's ids.
func blocklistRuleID(entry string) int64 {
	h := fnv.New64a()
	h.Write([]byte(entry))
	return int64(1<<62 | h.Sum64()&(1<<60-1))
}

// bundleSyncLists is the lists the bundle imports gave, decoded: each one
// from the newest bundle that carried it (applySyncLists merges them).
type bundleSyncLists struct {
	ThreatFeed        []api.ThreatEntry          `json:"threat_feed,omitempty"`
	BotFingerprints   []api.BotFingerprint       `json:"bot_fingerprints,omitempty"`
	WafRules          []api.WafRule              `json:"waf_rules,omitempty"`
	MalwareSignatures []api.MalwareSyncSignature `json:"malware_signatures,omitempty"`
}

// loadBundleLists reads bundleListsPath; empty when there is none.
func loadBundleLists() (bundleSyncLists, error) {
	var l bundleSyncLists
	data, err := os.ReadFile(bundleListsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return l, nil
		}
		return l, err
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return bundleSyncLists{}, fmt.Errorf("%s: %w", bundleListsPath, err)
	}
	return l, nil
}

// Replaced in tests.
var (
	standaloneConfig = config.LoadAny
	standaloneBans   = firewall.Bans
	standaloneNow    = time.Now
)

// standalonePolicyErr is the last policy error ("" once a policy applies),
// for the status.
var standalonePolicyErr atomic.Pointer[string]

func noteStandalonePolicy(err error) {
	s := ""
	if err != nil {
		s = statusText(err.Error(), statusTextMax)
	}
	standalonePolicyErr.Store(&s)
}

func standalonePolicyProblem() string {
	if p := standalonePolicyErr.Load(); p != nil {
		return *p
	}
	return ""
}

// standaloneSync is the standalone agent's sync: the policy read again from
// the config file, the bans in force (so the sync's cleanup keeps them,
// with their expiry) and the lists of the last bundle import. An error
// (config unreadable, policy refused) fails the sync: the settings applied
// last stay, as when the dashboard is unreachable.
func standaloneSync() (*api.SyncResponse, error) {
	resp, err := buildStandaloneSync()
	noteStandalonePolicy(err)
	if err != nil {
		log.Printf("[standalone] %v: the settings applied last stay in force", err)
	}
	return resp, err
}

func buildStandaloneSync() (*api.SyncResponse, error) {
	cfg, err := standaloneConfig()
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", config.Path(), err)
	}
	if cfg == nil {
		return nil, fmt.Errorf("config %s is missing", config.Path())
	}
	p, err := parseStandalonePolicy(cfg.Policy)
	if err != nil {
		return nil, err
	}
	lists, err := loadBundleLists()
	if err != nil {
		// The lists already loaded stay (the agent's own caches).
		log.Printf("[standalone] bundle lists not used: %v", err)
	}
	monitorCfg := p.MonitorConfig
	if monitorCfg != nil {
		c := *monitorCfg
		c.AutoUpdate = "notify" // updates only come from bundles
		monitorCfg = &c
	}
	s := &api.SyncResponse{
		Config: api.SyncConfig{
			BFThreshold:       p.BFThreshold,
			BFWindow:          p.BFWindow,
			MonitorMode:       p.Mode == "monitor",
			WAFConfig:         p.WAFConfig,
			BlockedCountries:  p.BlockedCountries,
			MonitorConfig:     monitorCfg,
			MalwareScanConfig: p.MalwareScanConfig,
			SigmaConfig:       p.SigmaConfig,
			SessionConfig:     p.SessionConfig,
			SSHServiceUsers:   p.SSHServiceUsers,
			// The panel plugins are entitled as on a paid plan.
			Plan: "enterprise",
		},
		DetectionRules:    p.DetectionRules,
		BotPolicy:         p.BotPolicy,
		ThreatFeed:        lists.ThreatFeed,
		BotFingerprints:   lists.BotFingerprints,
		WafRules:          lists.WafRules,
		MalwareSignatures: lists.MalwareSignatures,
	}
	for i, a := range p.Allowlist {
		a = strings.TrimSpace(a)
		e := api.WhitelistEntry{ID: int64(i + 1)}
		if strings.Contains(a, "/") {
			e.IPRange = &a
		} else {
			e.IPAddress = &a
		}
		s.Whitelists = append(s.Whitelists, e)
	}
	for _, b := range p.Blocklist {
		b = strings.TrimSpace(b)
		r := api.Rule{ID: blocklistRuleID(b), Type: "block", Protocol: "all", Status: "synced"}
		if strings.Contains(b, "/") {
			r.IPRange = &b
		} else {
			r.IPAddress = &b
		}
		s.Rules = append(s.Rules, r)
	}
	// The bans in force: made here (no dashboard lists them), each with
	// its expiry. Automatic, so Learning lifts them as it would the
	// dashboard's.
	now := standaloneNow()
	manual := false
	for _, b := range standaloneBans() {
		ban := api.Ban{IPAddress: b.IP, Manual: &manual, Source: "local"}
		if !b.Expires.IsZero() {
			if !b.Expires.After(now) {
				continue
			}
			exp := b.Expires.UTC().Format(time.RFC3339)
			ban.ExpiresAt = &exp
		}
		s.Bans = append(s.Bans, ban)
	}
	return s, nil
}

// ── Events ────────────────────────────────────────────────────────────

const (
	// eventLogBurst event lines at most per eventLogWindow; the rest are
	// counted and summed up in one line (they stay in the event journal).
	eventLogBurst  = 30
	eventLogWindow = 10 * time.Second
	// eventAlertGap: alert_command runs at most this often; the events in
	// between are counted in the next run.
	eventAlertGap = time.Minute
)

// severityRank orders the severities the agent uses.
var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "warning": 2, "high": 3, "critical": 4}

// standaloneEvents writes a standalone agent's events to the log and runs
// alert_command for the serious ones.
type standaloneEvents struct {
	mu          sync.Mutex
	now         func() time.Time
	minRank     int
	alert       *alertRunner
	windowStart time.Time
	logged      int
	unlogged    int
	lastAlert   time.Time
	suppressed  int
	logf        func(format string, args ...any)
}

// newStandaloneEvents builds the sink from the config (a refused command
// is logged and not used).
func newStandaloneEvents(cfg *config.Config) *standaloneEvents {
	s := &standaloneEvents{now: time.Now, minRank: severityRank["high"], logf: log.Printf}
	if r, ok := severityRank[strings.ToLower(cfg.AlertMinSeverity)]; ok {
		s.minRank = r
	} else if cfg.AlertMinSeverity != "" {
		log.Printf("[config] alert_min_severity %q unknown: using high", cfg.AlertMinSeverity)
	}
	if cfg.AlertCommand != "" {
		if _, err := config.ResolveAlertCommand(cfg.AlertCommand); err != nil {
			log.Printf("[config] alert_command not used: %v", err)
		} else {
			s.alert = newAlertRunner(cfg.AlertCommand, 0)
			log.Printf("[standalone] events of severity %s and above also go to %s", cfg.AlertMinSeverity, cfg.AlertCommand)
		}
	}
	return s
}

// note handles one event (the API client's observer: every event reported).
func (s *standaloneEvents) note(e api.EventRequest) {
	if s == nil {
		return
	}
	s.mu.Lock()
	now := s.now()
	if now.Sub(s.windowStart) >= eventLogWindow {
		if s.unlogged > 0 {
			s.logf("[event] %d more event(s) in the last %s not logged (kept in the event journal)", s.unlogged, eventLogWindow)
		}
		s.windowStart, s.logged, s.unlogged = now, 0, 0
	}
	logIt := s.logged < eventLogBurst
	if logIt {
		s.logged++
	} else {
		s.unlogged++
	}
	var env []string
	if s.alert != nil && severityRank[strings.ToLower(e.Severity)] >= s.minRank {
		if now.Sub(s.lastAlert) >= eventAlertGap {
			env = eventAlertEnv(e, s.suppressed)
			s.lastAlert, s.suppressed = now, 0
		} else {
			s.suppressed++
		}
	}
	s.mu.Unlock()
	if logIt {
		s.logf("[event] %s", eventLine(e))
	}
	if env != nil {
		s.alert.runEnv("event "+statusText(e.Type, 64), env)
	}
}

// eventLine is one event on one line: severity, type, address and the
// details sorted by key, made safe for the log (statusText).
func eventLine(e api.EventRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "severity=%s type=%s", statusText(e.Severity, 16), statusText(e.Type, 64))
	if e.SourceIP != "" {
		fmt.Fprintf(&b, " ip=%s", statusText(e.SourceIP, 64))
	}
	keys := make([]string, 0, len(e.Details))
	for k := range e.Details {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, " %s=%q", statusText(k, 64), statusText(e.Details[k], 200))
	}
	return b.String()
}

// eventAlertEnv is alert_command's whole environment for an event.
func eventAlertEnv(e api.EventRequest, suppressed int) []string {
	host, _ := os.Hostname()
	return []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"INFRAFENCE_EVENT=security_event",
		"INFRAFENCE_HOSTNAME=" + host,
		"INFRAFENCE_EVENT_TYPE=" + statusText(e.Type, 64),
		"INFRAFENCE_SEVERITY=" + statusText(e.Severity, 16),
		"INFRAFENCE_SOURCE_IP=" + statusText(e.SourceIP, 64),
		"INFRAFENCE_OCCURRED_AT=" + statusText(e.OccurredAt, 40),
		"INFRAFENCE_SUMMARY=" + statusText(eventLine(e), 512),
		"INFRAFENCE_EVENTS_SUPPRESSED=" + strconv.Itoa(suppressed),
	}
}

// runEnv runs the command with env in the background, one run at a time
// (as alert does for the offline alerts).
func (r *alertRunner) runEnv(what string, env []string) {
	if r == nil {
		return
	}
	if !r.running.CompareAndSwap(false, true) {
		log.Printf("[standalone] alert_command still running: not run for %s", what)
		return
	}
	go func() {
		defer r.running.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), alertCommandTimeout)
		defer cancel()
		out, err := r.run(ctx, r.command, env)
		out = bytes.TrimSpace(out)
		if len(out) > alertOutputMax {
			out = append(out[:alertOutputMax], "…"...)
		}
		if err != nil {
			log.Printf("[standalone] alert_command %s (%s) failed: %v %s", r.command, what, err, out)
			return
		}
		log.Printf("[standalone] alert_command %s run (%s) %s", r.command, what, out)
	}()
}

// maxLocalFindings bounds the malware_scan_finding events of one root (or
// of the system checks); the rest are counted in one more event.
const maxLocalFindings = 100

// reportFindingsLocally: a standalone agent has no dashboard to take the
// scheduled malware scan's findings, so each becomes an event, logged and
// passed to alert_command by severity like every other (standaloneEvents).
// Connected agents send them in the scan's chunks instead.
func reportFindingsLocally(client *api.Client, scanID, root string, findings []api.MalwareScanFinding, fw []api.MalwareFrameworkIssue) {
	if !standaloneMode.Load() {
		return
	}
	n := 0
	for _, f := range findings {
		if n++; n > maxLocalFindings {
			break
		}
		d := map[string]string{"scan_id": scanID, "file": f.FilePath, "signature": f.SignatureID, "name": f.Name, "finding_type": f.Type}
		if root != "" {
			d["web_root"] = root
		}
		if f.Domain != "" {
			d["domain"] = f.Domain
		}
		if f.MatchLine > 0 {
			d["line"] = strconv.Itoa(f.MatchLine)
		}
		reportEvent(client, "malware_scan_finding", findingSeverity(f.Severity), d)
	}
	for _, f := range fw {
		if n++; n > maxLocalFindings {
			break
		}
		d := map[string]string{"scan_id": scanID, "file": f.FilePath, "check": f.CheckID, "name": f.Title, "framework": f.Framework}
		if root != "" {
			d["web_root"] = root
		}
		if f.Domain != "" {
			d["domain"] = f.Domain
		}
		reportEvent(client, "malware_scan_finding", findingSeverity(f.Severity), d)
	}
	if n > maxLocalFindings {
		reportEvent(client, "malware_scan_finding", "high", map[string]string{"scan_id": scanID, "web_root": root,
			"more": strconv.Itoa(len(findings) + len(fw) - maxLocalFindings)})
	}
}

// findingSeverity: a finding's severity as an event's (unknown: high).
func findingSeverity(s string) string {
	s = strings.ToLower(s)
	if _, ok := severityRank[s]; ok {
		return s
	}
	return "high"
}

// holdUntilPolicy: a standalone agent that has never applied a policy (its
// first start, and the policy may be refused) detects without banning until
// one applies; the first successful local sync sets the policy's mode.
// Returns whether it held.
func holdUntilPolicy(ws banWatchers) bool {
	prot.Lock()
	synced := prot.settings.Synced
	prot.Unlock()
	if synced {
		return false
	}
	ws.setMonitorMode(true)
	firewall.SetEarlyDrop(false)
	log.Printf("[standalone] no policy applied yet: monitor mode (detection only) until one applies")
	return true
}

// geoProtectURL is the dashboard whose addresses country blocks spare
// (looked up in DNS): none for a standalone agent, even if the config
// still names one.
func geoProtectURL(cfg *config.Config) string {
	if cfg.Standalone {
		return ""
	}
	return cfg.ServerURL
}

// keepRulesOnEmptySync: a dashboard sync listing no firewall rule keeps the
// rules in force (it may be a dashboard fault, the rules come over the
// WebSocket); a standalone agent's local sync always lists the whole
// policy blocklist, so no rule there means every entry was removed.
func keepRulesOnEmptySync() bool { return !standaloneMode.Load() }
