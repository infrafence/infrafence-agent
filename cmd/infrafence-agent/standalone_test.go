package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/firewall"
)

func TestParseStandalonePolicy(t *testing.T) {
	p, err := parseStandalonePolicy(json.RawMessage(`{"mode":"monitor","allowlist":["203.0.113.7","10.0.0.0/8","2001:db8::/32"],
		"blocklist":["198.51.100.9","198.51.100.0/24"],"blocked_countries":["kp"," ru "],"bf_threshold":5,"bf_window":600,
		"monitor_config":{"block_threat_feeds":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != "monitor" || p.BlockedCountries[0] != "KP" || p.BlockedCountries[1] != "RU" || !p.MonitorConfig.BlockThreatFeeds {
		t.Fatalf("policy %+v", p)
	}
	if p, err := parseStandalonePolicy(nil); err != nil || p.Mode != "" {
		t.Fatalf("no policy: %+v %v", p, err)
	}
	for name, raw := range map[string]string{
		"typo":            `{"allowlsit":["1.2.3.4"]}`,
		"mode":            `{"mode":"block"}`,
		"allow garbage":   `{"allowlist":["not-an-ip"]}`,
		"block loopback":  `{"blocklist":["127.0.0.1"]}`,
		"block too broad": `{"blocklist":["0.0.0.0/0"]}`,
		"block /4":        `{"blocklist":["16.0.0.0/4"]}`,
		"block v6 broad":  `{"blocklist":["2000::/3"]}`,
		"block lo net":    `{"blocklist":["127.0.0.0/8"]}`,
		"country":         `{"blocked_countries":["Italy"]}`,
		"negative":        `{"bf_threshold":-1}`,
		"not json":        `{`,
		"two values":      `{} {}`,
	} {
		if _, err := parseStandalonePolicy(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func setStandaloneTest(t *testing.T, policy string, bans []firewall.Ban) {
	t.Helper()
	dir := t.TempDir()
	oldCfg, oldBans, oldNow, oldLists := standaloneConfig, standaloneBans, standaloneNow, bundleListsPath
	t.Cleanup(func() {
		standaloneConfig, standaloneBans, standaloneNow, bundleListsPath = oldCfg, oldBans, oldNow, oldLists
	})
	standaloneConfig = func() (*config.Config, error) {
		return &config.Config{Standalone: true, Policy: json.RawMessage(policy)}, nil
	}
	standaloneBans = func() []firewall.Ban { return bans }
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	standaloneNow = func() time.Time { return now }
	bundleListsPath = filepath.Join(dir, "bundle-lists.json")
}

func TestStandaloneSync(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	setStandaloneTest(t, `{"mode":"protect","allowlist":["203.0.113.7","10.0.0.0/8"],"blocklist":["198.51.100.9","198.51.100.0/24"],
		"blocked_countries":["KP"],"bf_threshold":4,"monitor_config":{"auto_update":"auto","block_threat_feeds":true}}`,
		[]firewall.Ban{
			{IP: "192.0.2.1", Expires: now.Add(time.Hour)},
			{IP: "192.0.2.2"},
			{IP: "192.0.2.3", Expires: now.Add(-time.Minute)},
		})
	if err := os.WriteFile(bundleListsPath, []byte(`{"threat_feed":[{"ip":"192.0.2.9","cidr":null,"source":"x"}],
		"waf_rules":[{"id":1,"category":"sql_injection","pattern":"union select","target":"uri","is_regex":false}],
		"malware_signatures":[{"signature_id":"s1","name":"n","pattern":"p","severity":"high","type":"webshell"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := standaloneSync()
	if err != nil {
		t.Fatal(err)
	}
	c := s.Config
	if c.MonitorMode || c.BFThreshold != 4 || len(c.BlockedCountries) != 1 || c.Plan != "enterprise" || c.Suspended {
		t.Fatalf("config %+v", c)
	}
	if c.MonitorConfig.AutoUpdate != "notify" || !c.MonitorConfig.BlockThreatFeeds {
		t.Fatalf("monitor config %+v", c.MonitorConfig)
	}
	if len(s.Whitelists) != 2 || *s.Whitelists[0].IPAddress != "203.0.113.7" || *s.Whitelists[1].IPRange != "10.0.0.0/8" {
		t.Fatalf("whitelists %+v", s.Whitelists)
	}
	if len(s.Rules) != 2 || *s.Rules[0].IPAddress != "198.51.100.9" || *s.Rules[1].IPRange != "198.51.100.0/24" || s.Rules[0].Type != "block" || s.Rules[0].Status != "synced" {
		t.Fatalf("rules %+v", s.Rules)
	}
	if s.Rules[0].ID != blocklistRuleID("198.51.100.9") || s.Rules[0].ID == s.Rules[1].ID || s.Rules[0].ID < 1<<62 {
		t.Fatalf("rule ids %d %d", s.Rules[0].ID, s.Rules[1].ID)
	}
	if len(s.Bans) != 2 || s.Bans[0].ExpiresAt == nil || s.Bans[1].ExpiresAt != nil || *s.Bans[0].Manual {
		t.Fatalf("bans %+v", s.Bans)
	}
	if len(s.ThreatFeed) != 1 || len(s.WafRules) != 1 || len(s.MalwareSignatures) != 1 || s.AgentUpdate != nil {
		t.Fatalf("lists %+v", s)
	}
	if standalonePolicyProblem() != "" {
		t.Fatalf("policy problem %q", standalonePolicyProblem())
	}
}

func TestStandaloneSyncBadPolicy(t *testing.T) {
	setStandaloneTest(t, `{"mode":"maybe"}`, nil)
	if _, err := standaloneSync(); err == nil {
		t.Fatal("bad policy synced")
	}
	if !strings.Contains(standalonePolicyProblem(), "mode") {
		t.Fatalf("problem %q", standalonePolicyProblem())
	}
	// A broken bundle list file does not fail the sync.
	setStandaloneTest(t, `{}`, nil)
	if err := os.WriteFile(bundleListsPath, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := standaloneSync(); err != nil || len(s.ThreatFeed) != 0 {
		t.Fatalf("broken lists: %v", err)
	}
	if standalonePolicyProblem() != "" {
		t.Fatalf("problem left: %q", standalonePolicyProblem())
	}
}

func TestStandaloneEvents(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var lines []string
	var runs [][]string
	done := make(chan struct{}, 10)
	r := &alertRunner{command: "/x", run: func(_ context.Context, _ string, env []string) ([]byte, error) {
		mu.Lock()
		runs = append(runs, env)
		mu.Unlock()
		done <- struct{}{}
		return nil, nil
	}}
	s := &standaloneEvents{now: func() time.Time { return now }, minRank: severityRank["high"], alert: r,
		logf: func(f string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, a...)); mu.Unlock() }}

	s.note(api.EventRequest{Type: "ssh_bruteforce", Severity: "high", SourceIP: "192.0.2.1", Details: map[string]string{"user": "root\x1b[31m"}})
	<-done
	mu.Lock()
	if len(lines) != 1 || !strings.Contains(lines[0], "type=ssh_bruteforce") || !strings.Contains(lines[0], "ip=192.0.2.1") || strings.Contains(lines[0], "\x1b") {
		t.Fatalf("line %q", lines)
	}
	env := strings.Join(runs[0], "\n")
	mu.Unlock()
	for _, want := range []string{"INFRAFENCE_EVENT=security_event", "INFRAFENCE_EVENT_TYPE=ssh_bruteforce", "INFRAFENCE_SEVERITY=high", "INFRAFENCE_SOURCE_IP=192.0.2.1", "INFRAFENCE_EVENTS_SUPPRESSED=0"} {
		if !strings.Contains(env, want) {
			t.Fatalf("env lacks %s:\n%s", want, env)
		}
	}
	// Within the alert gap: counted, not run; info events never run it.
	s.note(api.EventRequest{Type: "x", Severity: "critical"})
	s.note(api.EventRequest{Type: "y", Severity: "info"})
	now = now.Add(eventAlertGap)
	for r.running.Load() {
		time.Sleep(time.Millisecond)
	}
	s.note(api.EventRequest{Type: "z", Severity: "critical"})
	<-done
	mu.Lock()
	if len(runs) != 2 || !strings.Contains(strings.Join(runs[1], "\n"), "INFRAFENCE_EVENTS_SUPPRESSED=1") {
		t.Fatalf("runs %v", runs)
	}
	mu.Unlock()

	// A flood: at most eventLogBurst lines per window, then one summary.
	now = now.Add(eventLogWindow)
	s.alert = nil
	mu.Lock()
	lines = nil
	mu.Unlock()
	for i := 0; i < eventLogBurst+20; i++ {
		s.note(api.EventRequest{Type: "http_flood", Severity: "medium"})
	}
	now = now.Add(eventLogWindow)
	s.note(api.EventRequest{Type: "last", Severity: "low"})
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != eventLogBurst+2 || !strings.Contains(lines[eventLogBurst], "20 more event(s)") {
		t.Fatalf("%d lines, summary %q", len(lines), lines[eventLogBurst])
	}
	var nilSink *standaloneEvents
	nilSink.note(api.EventRequest{}) // connected agents have none
}

func TestNewStandaloneEvents(t *testing.T) {
	s := newStandaloneEvents(&config.Config{AlertMinSeverity: "Critical", AlertCommand: "relative/cmd"})
	if s.minRank != severityRank["critical"] || s.alert != nil {
		t.Fatalf("sink %+v", s)
	}
	if s := newStandaloneEvents(&config.Config{AlertMinSeverity: "loud"}); s.minRank != severityRank["high"] {
		t.Fatalf("unknown severity: %d", s.minRank)
	}
}

func TestReportFindingsLocally(t *testing.T) {
	type ev struct {
		typ, sev string
		d        map[string]string
	}
	var got []ev
	old := reportEvent
	reportEvent = func(_ *api.Client, typ, sev string, d map[string]string) { got = append(got, ev{typ, sev, d}) }
	defer func() { reportEvent = old; standaloneMode.Store(false) }()

	findings := []api.MalwareScanFinding{{FilePath: "/var/www/a.php", SignatureID: "S1", Name: "webshell", Severity: "critical", Type: "webshell", MatchLine: 7}}
	fw := []api.MalwareFrameworkIssue{{CheckID: "wp_debug", Title: "debug on", Severity: "weird", FilePath: "/var/www/wp-config.php", Framework: "wordpress"}}
	reportFindingsLocally(nil, "s1", "/var/www", findings, fw)
	if len(got) != 0 {
		t.Fatal("connected agent reported findings as events")
	}
	standaloneMode.Store(true)
	reportFindingsLocally(nil, "s1", "/var/www", findings, fw)
	if len(got) != 2 || got[0].typ != "malware_scan_finding" || got[0].sev != "critical" || got[0].d["file"] != "/var/www/a.php" ||
		got[0].d["line"] != "7" || got[1].sev != "high" || got[1].d["check"] != "wp_debug" {
		t.Fatalf("%+v", got)
	}
	got = nil
	many := make([]api.MalwareScanFinding, maxLocalFindings+5)
	reportFindingsLocally(nil, "s1", "", many, nil)
	if len(got) != maxLocalFindings+1 || got[maxLocalFindings].d["more"] != "5" {
		t.Fatalf("%d events, last %+v", len(got), got[len(got)-1])
	}
}

// Removing the last blocklist entry unblocks it: a standalone local sync
// with no rule is the whole (empty) list, not a dashboard fault.
func TestStandaloneLastBlocklistEntryRemoved(t *testing.T) {
	defer standaloneMode.Store(false)
	setStandaloneTest(t, `{"blocklist":["198.51.100.9"]}`, nil)
	one, err := standaloneSync()
	if err != nil || len(one.Rules) != 1 {
		t.Fatalf("%v %+v", err, one)
	}
	prev := syncCacheOf(one, nil)
	if len(prev.Rules) != 1 {
		t.Fatalf("cache %+v", prev.Rules)
	}
	setStandaloneTest(t, `{"blocklist":[]}`, nil)
	none, err := standaloneSync()
	if err != nil || len(none.Rules) != 0 {
		t.Fatalf("%v %+v", err, none)
	}
	// A dashboard sync with no rule keeps them (connected)...
	if !keepRulesOnEmptySync() || len(syncCacheOf(none, &prev).Rules) != 1 {
		t.Fatal("connected agent dropped its rules on an empty sync")
	}
	// ...a standalone one does not.
	standaloneMode.Store(true)
	if keepRulesOnEmptySync() || len(syncCacheOf(none, &prev).Rules) != 0 {
		t.Fatal("standalone agent kept a removed blocklist entry")
	}
	// A policy that cannot be read fails the sync: nothing is applied, the
	// rules in force stay.
	setStandaloneTest(t, `{"blocklist":["not an ip"]}`, nil)
	if _, err := standaloneSync(); err == nil {
		t.Fatal("bad policy synced")
	}
}

func TestGeoProtectURL(t *testing.T) {
	if geoProtectURL(&config.Config{Standalone: true, ServerURL: "https://dash.example"}) != "" ||
		geoProtectURL(&config.Config{ServerURL: "https://dash.example"}) != "https://dash.example" {
		t.Fatal("geoProtectURL")
	}
}

func TestHoldUntilPolicy(t *testing.T) {
	prot.Lock()
	saved := prot.settings
	prot.settings.Synced = true
	prot.Unlock()
	defer func() { prot.Lock(); prot.settings = saved; prot.Unlock() }()
	if holdUntilPolicy(banWatchers{}) {
		t.Fatal("held although a policy applied before")
	}
	prot.Lock()
	prot.settings.Synced = false
	prot.Unlock()
	if !holdUntilPolicy(banWatchers{}) {
		t.Fatal("not held before any policy applied")
	}
}

func TestPolicyCheck(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	os.WriteFile(good, []byte(`{"mode":"monitor","allowlist":["10.0.0.0/8"]}`), 0o600)
	var out bytes.Buffer
	if err := policyCheckCmd([]string{good}, &out); err != nil || !strings.Contains(out.String(), "OK (mode monitor, 1 allowed") {
		t.Fatalf("%v %s", err, out.String())
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"mode":"block"}`), 0o600)
	if err := policyCheckCmd([]string{bad}, &out); err == nil {
		t.Fatal("bad policy accepted")
	}
	os.WriteFile(bad, []byte(`{`), 0o600)
	if err := policyCheckCmd([]string{bad}, &out); err == nil {
		t.Fatal("bad JSON accepted")
	}
	// No argument: the config file's policy.
	cfg := filepath.Join(dir, "config.json")
	t.Setenv("INFRAFENCE_CONFIG", cfg)
	if err := policyCheckCmd(nil, &out); err == nil {
		t.Fatal("missing config accepted")
	}
	os.WriteFile(cfg, []byte(`{"server_url":"https://dash.example","agent_token":"x"}`), 0o600)
	if err := policyCheckCmd(nil, &out); err == nil || !strings.Contains(err.Error(), "not a standalone config") {
		t.Fatalf("connected config: %v", err)
	}
	os.WriteFile(cfg, []byte(`{"standalone":true,"policy":{"blocklist":["198.51.100.0/24"]}}`), 0o600)
	out.Reset()
	if err := policyCheckCmd(nil, &out); err != nil || !strings.Contains(out.String(), "mode protect, 0 allowed, 1 blocked") {
		t.Fatalf("%v %s", err, out.String())
	}
}
