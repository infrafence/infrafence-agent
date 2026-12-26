package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/malware"
)

func withSyncCache(t *testing.T) string {
	t.Helper()
	oldPath, oldLast := syncCachePath, lastSyncCache
	syncCachePath = filepath.Join(t.TempDir(), "sync-cache.json")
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
		syncCachePath = oldPath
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
