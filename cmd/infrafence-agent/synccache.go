package main

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/malware"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

// The rest of the last successful sync that protection depends on and that
// protstate.go does not keep, in /var/lib/infrafence/sync-cache.json (0600,
// replaced atomically, written only when it changed):
//
//   - the dashboard's firewall rules in force (the INFRAFENCE-RULES chain
//     is rebuilt from memory at start, so a restart would drop them);
//   - the custom SSH detection patterns, the WAF settings (types switched
//     off, disabled patterns: dropping them would bring false positives
//     back) and the bot policy (per-category and per-bot actions);
//   - the host settings (threat-feed blocking, DNS inspection, port scan
//     detection, extra access logs);
//   - the malware signatures, the findings marked as false positives and
//     the scan schedule (with the realtime watcher of upload folders).
//
// restoreSyncCache puts them back at start, before the first sync, which
// replaces all of it when the dashboard answers. Nothing in it expires: an
// old copy is kept in use (and shown as such by "infrafence-agent status")
// rather than dropped. The rules the dashboard sends over the WebSocket
// between syncs are added to it and removed from it as they come.
//
// It names the agent and the dashboard it came from (AgentID, Dashboard:
// api.DashboardID, never the token): a cache of another agent or dashboard,
// left by an earlier installation, is discarded at start. A cache without
// them (before 1.0.53) is used once; a new registration clears it anyway
// (clearAgentState).

var syncCachePath = "/var/lib/infrafence/sync-cache.json"

// syncCacheOwner is this agent's identity, set at start before
// loadSyncCache.
var syncCacheOwner api.SpoolOwner

type syncCache struct {
	SavedAt           int64                      `json:"saved_at"`
	AgentID           int64                      `json:"agent_id,omitempty"`
	Dashboard         string                     `json:"dashboard,omitempty"`
	Rules             []api.Rule                 `json:"rules,omitempty"`
	DetectionRules    []api.DetectionRule        `json:"detection_rules,omitempty"`
	WAFConfig         *api.WAFConfig             `json:"waf_config,omitempty"`
	BotPolicy         *api.BotPolicy             `json:"bot_policy,omitempty"`
	MonitorConfig     *api.MonitorConfig         `json:"monitor_config,omitempty"`
	MalwareSignatures []api.MalwareSyncSignature `json:"malware_signatures,omitempty"`
	MalwareAllowlist  []api.MalwareIgnoreEntry   `json:"malware_allowlist,omitempty"`
	MalwareScanConfig *api.MalwareScanConfig     `json:"malware_scan_config,omitempty"`
}

var syncCacheState struct {
	sync.Mutex
	last    []byte // content written last, without SavedAt
	savedAt time.Time
}

// syncCacheOf picks from a sync what the cache keeps.
//
//   - Rules: a sync listing no rule keeps the rules in force (see
//     syncAndApply: the dashboard's sync always sends an empty placeholder,
//     the rules come over the WebSocket); a sync listing rules is the
//     whole list and replaces them. Standalone: always the whole list
//     (keepRulesOnEmptySync).
//   - Malware signatures: an empty list keeps the previous ones, as the
//     scanner does: the sync sends an empty placeholder, the signatures
//     come from their own endpoint.
//   - Malware allow list: a list present in the sync, even empty, replaces
//     the previous one (the user cleared it); an absent one (null, or not
//     sent when the dashboard could not read it) keeps it.
func syncCacheOf(s *api.SyncResponse, prev *syncCache) syncCache {
	c := syncCache{
		AgentID:           syncCacheOwner.AgentID,
		Dashboard:         syncCacheOwner.Dashboard,
		WAFConfig:         s.Config.WAFConfig,
		BotPolicy:         s.BotPolicy,
		MonitorConfig:     s.Config.MonitorConfig,
		MalwareSignatures: s.MalwareSignatures,
		MalwareAllowlist:  s.MalwareAllowlist,
		MalwareScanConfig: s.Config.MalwareScanConfig,
	}
	for _, r := range s.Rules {
		if cacheableRule(r) {
			c.Rules = append(c.Rules, r)
		}
	}
	if len(s.Rules) == 0 && prev != nil && keepRulesOnEmptySync() {
		c.Rules = prev.Rules
	}
	for _, dr := range s.DetectionRules {
		if dr.Service == "ssh" {
			c.DetectionRules = append(c.DetectionRules, dr)
		}
	}
	if prev != nil {
		if len(c.MalwareSignatures) == 0 {
			c.MalwareSignatures = prev.MalwareSignatures
		}
		if c.MalwareAllowlist == nil {
			c.MalwareAllowlist = prev.MalwareAllowlist
		}
		if c.MalwareScanConfig == nil {
			c.MalwareScanConfig = prev.MalwareScanConfig
		}
	}
	return c
}

// cacheableRule: a rule the firewall applies (not a country rule, which the
// geoip check handles) and in force.
func cacheableRule(r api.Rule) bool {
	if r.CountryCode != nil && *r.CountryCode != "" {
		return false
	}
	return r.Status == "pending" || r.Status == "synced"
}

// loadSyncCache reads the cache; nil when there is none, it is unreadable
// (set aside as .corrupt, as protstate.go does) or it belongs to another
// agent or dashboard (removed).
func loadSyncCache() *syncCache {
	data, err := os.ReadFile(syncCachePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[sync-cache] read %s: %v", syncCachePath, err)
		}
		return nil
	}
	var c syncCache
	if err := json.Unmarshal(data, &c); err != nil {
		log.Printf("[sync-cache] %s is not valid (%v): starting without it", syncCachePath, err)
		_ = os.Rename(syncCachePath, syncCachePath+".corrupt")
		return nil
	}
	if (c.AgentID != 0 || c.Dashboard != "") && (c.AgentID != syncCacheOwner.AgentID || c.Dashboard != syncCacheOwner.Dashboard) {
		log.Printf("[sync-cache] %s was left by agent %d of dashboard %s, this is agent %d of dashboard %s: discarded",
			syncCachePath, c.AgentID, c.Dashboard, syncCacheOwner.AgentID, syncCacheOwner.Dashboard)
		_ = os.Remove(syncCachePath)
		return nil
	}
	return &c
}

// lastSyncCache is the cache as last saved or restored, for syncCacheOf.
var lastSyncCache *syncCache

// syncCacheKey is c without SavedAt, to tell whether it changed.
func syncCacheKey(c syncCache) ([]byte, error) {
	c.SavedAt = 0
	return json.Marshal(c)
}

// saveSyncCache stores what a successful sync applied, when it changed.
func saveSyncCache(s *api.SyncResponse) {
	syncCacheState.Lock()
	defer syncCacheState.Unlock()
	storeSyncCacheLocked(syncCacheOf(s, lastSyncCache))
}

// storeSyncCacheLocked writes c when it changed. syncCacheState held.
func storeSyncCacheLocked(c syncCache) {
	key, err := syncCacheKey(c)
	if err != nil {
		return
	}
	now := time.Now()
	if bytes.Equal(key, syncCacheState.last) {
		return
	}
	c.SavedAt = now.Unix()
	if err := writeFileAtomic(syncCachePath, c); err != nil {
		log.Printf("[sync-cache] save %s: %v", syncCachePath, err)
		return
	}
	syncCacheState.last, syncCacheState.savedAt = key, now
	lastSyncCache = &c
}

// cacheDashboardRule adds (or replaces) a rule the WebSocket delivered and
// the firewall applied, so a restart before the next sync keeps it.
func cacheDashboardRule(r api.Rule) {
	if r.Status == "" {
		r.Status = "pending" // the WebSocket message may not carry it
	}
	if !cacheableRule(r) {
		return
	}
	updateCachedRules(func(rules []api.Rule) []api.Rule {
		rules = slices.DeleteFunc(rules, func(x api.Rule) bool { return x.ID == r.ID })
		return append(rules, r)
	})
}

// uncacheDashboardRule drops a rule deleted from the dashboard (WebSocket
// rule.removed) from the cache, so a restart does not bring it back.
func uncacheDashboardRule(id int64) {
	updateCachedRules(func(rules []api.Rule) []api.Rule {
		return slices.DeleteFunc(rules, func(x api.Rule) bool { return x.ID == id })
	})
}

func updateCachedRules(f func([]api.Rule) []api.Rule) {
	syncCacheState.Lock()
	defer syncCacheState.Unlock()
	c := syncCache{AgentID: syncCacheOwner.AgentID, Dashboard: syncCacheOwner.Dashboard}
	if lastSyncCache != nil {
		c = *lastSyncCache
		c.AgentID, c.Dashboard = syncCacheOwner.AgentID, syncCacheOwner.Dashboard
	}
	c.Rules = f(slices.Clone(c.Rules))
	if len(c.Rules) == 0 {
		c.Rules = nil
	}
	storeSyncCacheLocked(c)
}

// syncCacheSavedAt is when the cache was last written (zero: never).
func syncCacheSavedAt() time.Time {
	syncCacheState.Lock()
	defer syncCacheState.Unlock()
	return syncCacheState.savedAt
}

// restoreSyncRules applies the cached dashboard rules after firewall.Init,
// before the first sync (whose ReconcileRules drops those no longer
// listed). Not while protection is switched off.
func restoreSyncRules(c *syncCache) {
	if c == nil || len(c.Rules) == 0 || protectionDisabled() {
		return
	}
	n := 0
	for _, r := range c.Rules {
		spec := firewall.RuleSpec{Type: r.Type, Protocol: r.Protocol, IPAddress: r.IPAddress, IPRange: r.IPRange, Port: r.Port}
		if err := firewall.ApplyRuleID(r.ID, spec); err != nil {
			log.Printf("[sync-cache] rule %d not restored: %v", r.ID, err)
			continue
		}
		n++
	}
	log.Printf("[sync-cache] %d dashboard firewall rule(s) restored from the last sync", n)
}

// restoreSyncCache applies the rest of the cache before the watchers run
// and before the first sync.
func restoreSyncCache(c *syncCache, ws banWatchers) {
	if c == nil {
		return
	}
	syncCacheState.Lock()
	if key, err := syncCacheKey(*c); err == nil {
		syncCacheState.last = key
	}
	if c.SavedAt > 0 {
		syncCacheState.savedAt = time.Unix(c.SavedAt, 0)
	}
	lastSyncCache = c
	syncCacheState.Unlock()

	if ws.auth != nil {
		applyDetectionRules(ws.auth, c.DetectionRules)
	}
	if ws.web != nil {
		applyWAFConfig(ws.web, c.WAFConfig)
	}
	restoreBotPolicy(c.BotPolicy)
	if c.MonitorConfig != nil {
		// Automatic updates stay off until a sync gives the update window
		// with them (see syncAndApply): a heartbeat before the first sync
		// must not install a release outside the window.
		auto := autoUpdate.Load()
		applyHostSettings(c.MonitorConfig)
		autoUpdate.Store(auto)
		if len(c.MonitorConfig.CustomLogPaths) > 0 {
			watcher.SetCustomLogPaths(c.MonitorConfig.CustomLogPaths)
		}
	}
	applyMalwareSignatures(c.MalwareSignatures)
	applyMalwareAllowlist(c.MalwareAllowlist)
	if c.MalwareScanConfig != nil {
		applyMalwareScanConfig(c.MalwareScanConfig)
	}
	saved := "never"
	if c.SavedAt > 0 {
		saved = time.Unix(c.SavedAt, 0).UTC().Format(time.RFC3339)
	}
	log.Printf("[sync-cache] restored from %s (saved %s): %d rule(s), %d SSH pattern(s), %d malware signature(s), %d ignored finding(s)",
		syncCachePath, saved, len(c.Rules), len(c.DetectionRules), len(c.MalwareSignatures), len(c.MalwareAllowlist))
}

// restoreBotPolicy installs a saved bot policy without re-applying: the bot
// list is applied with it when runIntelUpdater loads the downloaded one.
func restoreBotPolicy(p *api.BotPolicy) {
	if p == nil {
		return
	}
	key, _ := json.Marshal(*p)
	botState.Lock()
	botState.policy, botState.policyKey = *p, string(key)
	botState.Unlock()
}

// applyDetectionRules sets the dashboard's SSH patterns (an empty list
// removes them).
func applyDetectionRules(w *watcher.Watcher, rules []api.DetectionRule) {
	var custom []watcher.SSHPattern
	for _, dr := range rules {
		if dr.Service != "ssh" {
			continue
		}
		if p := watcher.ParsePattern(dr.Pattern, dr.Reason); p != nil {
			custom = append(custom, *p)
		}
	}
	w.SetCustomPatterns(custom)
}

// applyWAFConfig sets the dashboard's WAF settings (nil: every type on).
func applyWAFConfig(webW *watcher.WebWatcher, c *api.WAFConfig) {
	if c == nil {
		webW.UpdateWAFConfig(nil)
		return
	}
	webW.UpdateWAFConfig(&watcher.WAFConfig{
		EnabledTypes:     c.EnabledTypes,
		DetectOnlyTypes:  c.DetectOnlyTypes,
		Thresholds:       c.Thresholds,
		ScorePoints:      c.ScorePoints,
		DisabledPatterns: c.DisabledPatterns,
	})
}

// applyMalwareSignatures loads the dashboard's signatures (none: the ones
// loaded stay, because the sync sends an empty placeholder and the
// signatures come from their own endpoint).
func applyMalwareSignatures(sigs []api.MalwareSyncSignature) {
	if len(sigs) == 0 || malwareScanner == nil {
		return
	}
	dyn := make([]malware.Signature, len(sigs))
	for i, s := range sigs {
		dyn[i] = malware.Signature{
			ID:       s.SignatureID,
			Name:     s.Name,
			Pattern:  s.Pattern,
			Severity: s.Severity,
			Type:     s.Type,
			IsRegex:  s.IsRegex,
			PHPOnly:  s.PHPOnly,
			Priority: s.Priority,
		}
	}
	malwareScanner.LoadDynamicSignatures(dyn)
}

// applyMalwareAllowlist sets the findings marked as false positives: a
// list, even empty, replaces the one loaded; nil (absent from the sync)
// keeps it.
func applyMalwareAllowlist(list []api.MalwareIgnoreEntry) {
	if list == nil || malwareAllowList == nil {
		return
	}
	entries := make([]malware.IgnoreEntry, len(list))
	for i, e := range list {
		entries[i] = malware.IgnoreEntry{FilePath: e.FilePath, SignatureID: e.SignatureID}
	}
	malwareAllowList.SetUserIgnored(entries)
}

// applyMalwareScanConfig applies the scan schedule and starts or stops the
// realtime watcher of the upload folders.
func applyMalwareScanConfig(cfg *api.MalwareScanConfig) {
	if malwareScheduler == nil {
		return
	}
	malwareScheduler.UpdateConfig(cfg.Enabled, cfg.IntervalHours, cfg.Intensity)
	malwareCustomPaths = cfg.CustomScanPaths
	applyMalwareScanLimits(cfg)
	if cfg.Enabled && malwareRTWatcher != nil {
		go func() {
			webRoots := malware.DetectWebRoots(malwareCustomPaths)
			if len(webRoots) > 0 {
				malwareRTWatcher.SetDirectories(webRoots)
				malwareRTWatcher.Start()
			}
		}()
	} else if !cfg.Enabled && malwareRTWatcher != nil {
		malwareRTWatcher.Stop()
	}
}
