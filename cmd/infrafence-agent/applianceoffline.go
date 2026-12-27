package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/intel"
	"github.com/infrafence/infrafence-agent/internal/pf"
)

// The appliance's settings of the last successful sync, kept in
// <state dir>/sync-settings.json (0600, replaced atomically) so a restart
// while the dashboard cannot be reached keeps protecting as before: the
// allow list, Learning mode, the blocked countries, threat-feed blocking,
// port scan settings and the brute-force threshold. The bans have their own
// file (pf-state.json). Restored before the first table setup; the first
// successful sync replaces them. The file names the agent and its
// dashboard (api.DashboardID): settings of another agent or dashboard are
// discarded at start; a file without them (before 1.0.53) is used.

func applianceSettingsPath() string { return filepath.Join(applianceStateDir, "sync-settings.json") }

type applianceSaved struct {
	SavedAt     int64    `json:"saved_at"`
	AgentID     int64    `json:"agent_id,omitempty"`
	Dashboard   string   `json:"dashboard,omitempty"`
	Allow       []string `json:"allow"`
	Countries   []string `json:"countries"`
	Learning    bool     `json:"learning"`
	ThreatOn    bool     `json:"threat_on"`
	ScanOn      bool     `json:"scan_on"`
	ScanBan     bool     `json:"scan_ban"`
	BFThreshold int      `json:"bf_threshold,omitempty"`
	BFWindow    int      `json:"bf_window,omitempty"`
	// Blocklist: a standalone appliance's policy blocklist (threat table).
	Blocklist []string `json:"blocklist,omitempty"`
}

// saveSettings stores the settings of a successful sync when they changed.
func (a *appliance) saveSettings(s applianceSaved) {
	s.AgentID, s.Dashboard = a.cfg.AgentID, api.DashboardID(a.cfg.ServerURL)
	a.mu.Lock()
	same := a.saved != nil && savedEqual(*a.saved, s)
	a.mu.Unlock()
	if same {
		return
	}
	s.SavedAt = a.now().Unix()
	data, err := json.Marshal(s)
	if err != nil {
		return
	}
	if err := applianceWrite(applianceSettingsPath(), data, 0o600); err != nil {
		log.Printf("[appliance] save %s: %v", applianceSettingsPath(), err)
		return
	}
	a.mu.Lock()
	a.saved = &s
	a.mu.Unlock()
}

func savedEqual(x, y applianceSaved) bool {
	x.SavedAt, y.SavedAt = 0, 0
	return x.AgentID == y.AgentID && x.Dashboard == y.Dashboard &&
		slices.Equal(x.Allow, y.Allow) && slices.Equal(x.Countries, y.Countries) &&
		x.Learning == y.Learning && x.ThreatOn == y.ThreatOn && x.ScanOn == y.ScanOn && x.ScanBan == y.ScanBan &&
		x.BFThreshold == y.BFThreshold && x.BFWindow == y.BFWindow && slices.Equal(x.Blocklist, y.Blocklist)
}

// restoreSettings puts back the saved settings, before the first table
// setup (guardTick). Returns them (nil: none).
func (a *appliance) restoreSettings() *applianceSaved {
	data, err := os.ReadFile(applianceSettingsPath())
	if err != nil {
		return nil
	}
	var s applianceSaved
	if err := json.Unmarshal(data, &s); err != nil {
		log.Printf("[appliance] %s is not valid (%v): starting without the saved settings", applianceSettingsPath(), err)
		return nil
	}
	if dash := api.DashboardID(a.cfg.ServerURL); (s.AgentID != 0 || s.Dashboard != "") && (s.AgentID != a.cfg.AgentID || s.Dashboard != dash) {
		log.Printf("[appliance] %s was saved by agent %d of dashboard %s, this is agent %d of dashboard %s: discarded",
			applianceSettingsPath(), s.AgentID, s.Dashboard, a.cfg.AgentID, dash)
		_ = os.Remove(applianceSettingsPath())
		return nil
	}
	a.store.SetMonitor(s.Learning)
	a.store.SetAllowList(s.Allow)
	if s.BFThreshold > 0 && s.BFWindow > 0 {
		a.bf.Set(s.BFThreshold, time.Duration(s.BFWindow)*time.Second)
	}
	a.mu.Lock()
	a.allow, a.countries = s.Allow, s.Countries
	a.threatOn, a.scanOn, a.scanBan = s.ThreatOn, s.ScanOn, s.ScanBan
	a.blocklist = s.Blocklist
	if a.protection != "detect_only" {
		a.protection = map[bool]string{true: "learning", false: "active"}[s.Learning]
	}
	a.saved = &s
	a.mu.Unlock()
	log.Printf("[appliance] settings of the last sync restored (saved %s): %d allow-list entries, %d countries, threat feeds %s, learning %t",
		time.Unix(s.SavedAt, 0).UTC().Format(time.RFC3339), len(s.Allow), len(s.Countries), map[bool]string{true: "blocked", false: "not blocked"}[s.ThreatOn], s.Learning)
	return &s
}

// applyRestored fills the threat and country tables from the restored
// settings and the cached feeds, before the first sync.
func (a *appliance) applyRestored(s *applianceSaved) {
	if s == nil {
		return
	}
	if s.ThreatOn || len(s.Blocklist) > 0 {
		a.mu.Lock()
		threat := append([]string(nil), a.threatFeeds...)
		a.threat = threat
		a.mu.Unlock()
		_ = a.store.SetSet(pf.TableThreat, threatTable(s.Blocklist, threat, s.ThreatOn))
	}
	if len(s.Countries) > 0 {
		a.applyCountries()
	}
}

// collectApplianceStatus is the appliance's local status (localstatus.go).
func (a *appliance) collectApplianceStatus() localStatus {
	now := a.now()
	st := localStatus{Version: version, AgentID: a.cfg.AgentID, Kind: "opnsense", PID: os.Getpid(), UpdatedAt: now.UTC(), Mode: "protect", FIPS: fipsStatus(),
		Protection: statusProtection{Enabled: true}, Dashboard: dashboardStatus(a.link), Connection: "connected"}
	if a.standalone {
		st.Connection, st.PolicyError = "standalone", standalonePolicyProblem()
	}
	if a.store.Monitor() {
		st.Mode = "monitor"
	}
	for _, b := range a.store.Bans() {
		st.Bans.Total++
		if b.Source == "local" {
			st.Bans.Own++
		}
	}
	st.Bans.Dashboard = st.Bans.Total - st.Bans.Own
	q := a.client.EventQueueInfo()
	st.Events.Queued, st.Events.Dropped, st.Events.Merged = q.Queued, q.Dropped, q.Merged
	st.Events.OnDisk, st.Events.DiskBytes = q.OnDisk, q.DiskBytes
	if !q.Oldest.IsZero() {
		oldest := q.Oldest.UTC()
		st.Events.Oldest = &oldest
	}
	a.mu.Lock()
	if a.protection == "detect_only" {
		st.Protection = statusProtection{Enabled: false, Reason: a.protWhy}
	}
	st.AllowList, st.BlockedCountries = len(a.allow), len(a.countries)
	lastSync, geoSource := a.lastSync, a.geoSource
	var saved time.Time
	if a.saved != nil && a.saved.SavedAt > 0 {
		saved = time.Unix(a.saved.SavedAt, 0)
	}
	a.mu.Unlock()
	if a.standalone {
		st.Lists = append(st.Lists, statusList{Name: "local_policy", UpdatedAt: timePtr(lastSync)})
	} else {
		st.Lists = append(st.Lists, dashboardList(lastSync, saved, now))
	}
	st.Lists = append(st.Lists, listStatuses(now)...)
	if geoSource == "infrafence-geoip" && a.geo != nil {
		if l, ok := fileList("geoip_countries", a.geo.Path(), 0, 45*24*time.Hour, now); ok {
			st.Lists = append(st.Lists, l)
		}
	}
	return st
}

// loadApplianceFeeds loads the cached threat feeds and records their age.
func (a *appliance) loadApplianceFeeds() time.Time {
	feeds, feedsAt := intel.LoadCache[api.ThreatEntry]("threat_feeds.json")
	a.setThreatFeeds(feeds)
	noteList("threat_feeds", len(feeds), feedsAt, threatFeedsStaleAfter)
	if len(feeds) > 0 {
		log.Printf("[threat-feed] %d downloaded entries loaded from the cache (fetched %s)", len(feeds), feedsAt.UTC().Format(time.RFC3339))
	}
	return feedsAt
}
