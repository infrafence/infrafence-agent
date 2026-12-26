package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/malware"
)

func withSyncCache(t *testing.T) string {
	t.Helper()
	oldPath, oldLast, oldOwner := syncCachePath, lastSyncCache, syncCacheOwner
	syncCachePath = filepath.Join(t.TempDir(), "sync-cache.json")
	syncCacheOwner = api.SpoolOwner{AgentID: 7, Dashboard: api.DashboardID("https://dash.example")}
	syncCacheState.Lock()
	oldBytes, oldAt := syncCacheState.last, syncCacheState.savedAt
	syncCacheState.last, syncCacheState.savedAt = nil, time.Time{}
	lastSyncCache = nil
	syncCacheState.Unlock()
	t.Cleanup(func() {
		syncCacheState.Lock()
		syncCacheState.last, syncCacheState.savedAt = oldBytes, oldAt
		lastSyncCache = oldLast
		syncCacheState.Unlock()
		syncCachePath, syncCacheOwner = oldPath, oldOwner
	})
	return syncCachePath
}

func sampleSync() *api.SyncResponse {
	port := 22
	s := &api.SyncResponse{
		Rules: []api.Rule{
			{ID: 1, Type: "block", Protocol: "tcp", IPRange: strp("203.0.113.0/24"), Port: &port, Status: "synced"},
			{ID: 2, Type: "block", CountryCode: strp("RU"), Status: "synced"}, // countries: geo, not the chain
			{ID: 3, Type: "block", IPAddress: strp("198.51.100.1"), Status: "failed"},
		},
		DetectionRules:    []api.DetectionRule{{ID: 1, Service: "ssh", Pattern: "Invalid user", Reason: "x"}, {ID: 2, Service: "ftp", Pattern: "y"}},
		BotPolicy:         &api.BotPolicy{Categories: map[string]string{"ai-crawler": "block"}, Bots: map[string]string{"semrush": "allow"}},
		MalwareSignatures: []api.MalwareSyncSignature{{SignatureID: "dyn-1", Name: "eval", Pattern: "eval\\(base64_decode", IsRegex: true, Severity: "high", Type: "webshell"}},
		MalwareAllowlist:  []api.MalwareIgnoreEntry{{FilePath: "/var/www/a.php", SignatureID: "dyn-1"}},
	}
	s.Config.WAFConfig = &api.WAFConfig{DisabledPatterns: []string{"sqli-12"}}
	s.Config.MonitorConfig = &api.MonitorConfig{BlockThreatFeeds: true}
	s.Config.MalwareScanConfig = &api.MalwareScanConfig{Enabled: true, IntervalHours: 6, Intensity: "low"}
	return s
}

func TestSyncCacheOfKeepsWhatProtectionNeeds(t *testing.T) {
	c := syncCacheOf(sampleSync(), nil)
	if len(c.Rules) != 1 || c.Rules[0].ID != 1 {
		t.Fatalf("rules %+v", c.Rules)
	}
	if len(c.DetectionRules) != 1 || c.DetectionRules[0].Service != "ssh" {
		t.Fatalf("detection rules %+v", c.DetectionRules)
	}
	if c.WAFConfig == nil || c.BotPolicy == nil || c.MonitorConfig == nil || c.MalwareScanConfig == nil || len(c.MalwareSignatures) != 1 || len(c.MalwareAllowlist) != 1 {
		t.Fatalf("%+v", c)
	}
	// A sync that sends no rules, signatures or allow list (as the agent
	// keeps those in force) keeps the previous ones in the cache.
	empty := &api.SyncResponse{}
	next := syncCacheOf(empty, &c)
	if len(next.Rules) != 1 || len(next.MalwareSignatures) != 1 || len(next.MalwareAllowlist) != 1 || next.MalwareScanConfig == nil {
		t.Fatalf("%+v", next)
	}
	// Settings the dashboard sends every time follow it (nil WAF config:
	// every type on).
	if next.WAFConfig != nil || next.BotPolicy != nil {
		t.Fatalf("%+v", next)
	}
}

func TestSyncCacheSaveLoadRestore(t *testing.T) {
	p := withSyncCache(t)
	saveSyncCache(sampleSync())
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	first := syncCacheSavedAt()
	if first.IsZero() {
		t.Fatal("saved time not recorded")
	}
	// Unchanged: not written again.
	old := time.Now().Add(-time.Hour)
	os.Chtimes(p, old, old)
	saveSyncCache(sampleSync())
	if st2, _ := os.Stat(p); st2.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("rewritten although unchanged")
	}
	// Changed: written.
	changed := sampleSync()
	changed.Config.WAFConfig.DisabledPatterns = append(changed.Config.WAFConfig.DisabledPatterns, "xss-3")
	saveSyncCache(changed)
	if st3, _ := os.Stat(p); !st3.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("change not written")
	}

	c := loadSyncCache()
	if c == nil || len(c.Rules) != 1 || c.SavedAt == 0 || c.BotPolicy.Bots["semrush"] != "allow" {
		t.Fatalf("%+v", c)
	}

	// Restore on a fresh start: bot policy, signatures and ignored findings
	// are in force before any sync.
	botState.Lock()
	savedBots := botState.policy
	savedKey := botState.policyKey
	botState.policy, botState.policyKey = api.BotPolicy{}, ""
	botState.Unlock()
	oldScanner, oldAllow := malwareScanner, malwareAllowList
	malwareScanner, malwareAllowList = malware.New(), malware.NewAllowList()
	t.Cleanup(func() {
		botState.Lock()
		botState.policy, botState.policyKey = savedBots, savedKey
		botState.Unlock()
		malwareScanner, malwareAllowList = oldScanner, oldAllow
	})
	c.MonitorConfig = nil // host settings start capture goroutines; covered elsewhere
	c.MalwareScanConfig = nil
	restoreSyncCache(c, banWatchers{})
	botState.Lock()
	pol := botState.policy
	botState.Unlock()
	if pol.Categories["ai-crawler"] != "block" || pol.Bots["semrush"] != "allow" {
		t.Fatalf("bot policy %+v", pol)
	}
	if !malwareAllowList.IsUserIgnored("/var/www/a.php", "dyn-1") {
		t.Fatal("ignored finding not restored")
	}
	if syncCacheSavedAt().IsZero() {
		t.Fatal("saved time not restored")
	}
}

func TestSyncCacheCorruptSetAside(t *testing.T) {
	p := withSyncCache(t)
	os.WriteFile(p, []byte("{not json"), 0o600)
	if c := loadSyncCache(); c != nil {
		t.Fatalf("%+v", c)
	}
	if _, err := os.Stat(p + ".corrupt"); err != nil {
		t.Fatal("corrupt cache not set aside")
	}
	if c := loadSyncCache(); c != nil {
		t.Fatal("missing cache read")
	}
}

func TestThreatFeedCacheAtomicNeverEmptied(t *testing.T) {
	old := threatFeedCache
	threatFeedCache = filepath.Join(t.TempDir(), "threat_feed.json")
	t.Cleanup(func() { threatFeedCache = old })
	cidr := "185.220.101.0/24"
	saveThreatFeedCache([]api.ThreatEntry{{CIDR: &cidr, Source: "dashboard"}})
	saveThreatFeedCache(nil) // a sync without a feed keeps the copy
	got := loadThreatFeedCache()
	if len(got) != 1 || *got[0].CIDR != cidr {
		t.Fatalf("%+v", got)
	}
	st, _ := os.Stat(threatFeedCache)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(threatFeedCache))
	if len(entries) != 1 {
		t.Fatalf("temporary file left: %v", entries)
	}
	data, _ := os.ReadFile(threatFeedCache)
	var raw []json.RawMessage
	if json.Unmarshal(data, &raw) != nil || len(raw) != 1 {
		t.Fatalf("format changed: %s", data)
	}
}

func TestSyncCacheMalwareAllowlistPresentEmptyClears(t *testing.T) {
	prev := syncCacheOf(sampleSync(), nil)
	// The dashboard's JSON: an empty list is present (the user cleared it),
	// null or a missing key is absent (keep the previous list).
	for body, want := range map[string]int{
		`{"malware_allowlist":[]}`:   0,
		`{"malware_allowlist":null}`: 1,
		`{}`:                         1,
	} {
		var s api.SyncResponse
		if err := json.Unmarshal([]byte(body), &s); err != nil {
			t.Fatal(err)
		}
		if got := syncCacheOf(&s, &prev); len(got.MalwareAllowlist) != want {
			t.Errorf("%s: %d ignored findings cached, want %d", body, len(got.MalwareAllowlist), want)
		}
		// Rules and signatures: the sync's empty placeholders never clear.
		if got := syncCacheOf(&s, &prev); len(got.Rules) != 1 || len(got.MalwareSignatures) != 1 {
			t.Errorf("%s: rules %d signatures %d", body, len(got.Rules), len(got.MalwareSignatures))
		}
	}

	// The scanner follows the same rule.
	oldAllow := malwareAllowList
	malwareAllowList = malware.NewAllowList()
	t.Cleanup(func() { malwareAllowList = oldAllow })
	applyMalwareAllowlist(prev.MalwareAllowlist)
	applyMalwareAllowlist(nil)
	if !malwareAllowList.IsUserIgnored("/var/www/a.php", "dyn-1") {
		t.Fatal("absent list cleared the allow list")
	}
	applyMalwareAllowlist([]api.MalwareIgnoreEntry{})
	if malwareAllowList.IsUserIgnored("/var/www/a.php", "dyn-1") {
		t.Fatal("empty list did not clear the allow list")
	}
}

func TestSyncCacheWebSocketRules(t *testing.T) {
	withSyncCache(t)
	saveSyncCache(sampleSync())
	cacheDashboardRule(api.Rule{ID: 9, Type: "block", IPAddress: strp("192.0.2.9")})
	cacheDashboardRule(api.Rule{ID: 10, Type: "block", CountryCode: strp("CN")}) // geo: not cached
	c := loadSyncCache()
	if c == nil || len(c.Rules) != 2 || c.Rules[1].ID != 9 {
		t.Fatalf("%+v", c)
	}
	// Removed from the dashboard: gone from the cache, a restart does not
	// bring it back.
	uncacheDashboardRule(1)
	uncacheDashboardRule(9)
	if c := loadSyncCache(); c == nil || len(c.Rules) != 0 {
		t.Fatalf("%+v", c)
	}
	// An empty sync still keeps the (now empty) list; a sync listing rules
	// replaces it.
	full := sampleSync()
	full.Rules = full.Rules[:1]
	saveSyncCache(full)
	if c := loadSyncCache(); len(c.Rules) != 1 || c.Rules[0].ID != 1 {
		t.Fatalf("%+v", c.Rules)
	}
}

func TestSyncCacheOfAnotherAgentDiscarded(t *testing.T) {
	p := withSyncCache(t)
	saveSyncCache(sampleSync())
	if c := loadSyncCache(); c == nil || c.AgentID != 7 || c.Dashboard == "" {
		t.Fatalf("identity not saved: %+v", c)
	}
	data, _ := os.ReadFile(p)
	if strings.Contains(string(data), "dash.example") {
		t.Fatal("dashboard URL stored in clear")
	}
	for _, other := range []api.SpoolOwner{
		{AgentID: 8, Dashboard: syncCacheOwner.Dashboard},
		{AgentID: 7, Dashboard: api.DashboardID("https://other.example")},
	} {
		os.WriteFile(p, data, 0o600)
		saved := syncCacheOwner
		syncCacheOwner = other
		c := loadSyncCache()
		syncCacheOwner = saved
		if c != nil {
			t.Fatalf("cache of another agent used by %+v", other)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("cache of another agent not removed")
		}
	}
	// A cache written before 1.0.53 (no identity) is used.
	os.WriteFile(p, []byte(`{"saved_at":1,"rules":[{"id":1,"type":"block","status":"synced"}]}`), 0o600)
	if c := loadSyncCache(); c == nil || len(c.Rules) != 1 {
		t.Fatalf("legacy cache: %+v", c)
	}
}

func TestClearAgentState(t *testing.T) {
	p := withSyncCache(t)
	dir := filepath.Dir(p)
	oldSpool, oldStatus := unsentEventsPath, localStatusPath
	unsentEventsPath, localStatusPath = filepath.Join(dir, "unsent-events.json"), filepath.Join(dir, "status.json")
	t.Cleanup(func() { unsentEventsPath, localStatusPath = oldSpool, oldStatus })
	journal := filepath.Join(dir, "event-journal")
	os.Mkdir(journal, 0o700)
	os.WriteFile(filepath.Join(journal, "seg-0000000000000001.log"), []byte("x\n"), 0o600)
	for _, f := range []string{p, p + ".corrupt", unsentEventsPath, localStatusPath} {
		os.WriteFile(f, []byte("{}"), 0o600)
	}
	removed, err := clearAgentState()
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 5 {
		t.Fatalf("removed %v", removed)
	}
	for _, f := range []string{p, p + ".corrupt", unsentEventsPath, localStatusPath, journal} {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Errorf("%s left", f)
		}
	}
	// Nothing left: nothing to do, no error.
	if removed, err := clearAgentState(); err != nil || len(removed) != 0 {
		t.Fatalf("%v %v", removed, err)
	}
}
