package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/intel"
	"github.com/infrafence/infrafence-agent/internal/pf"
	"github.com/infrafence/infrafence-agent/internal/pf/pftest"
)

// A restart while the dashboard is down keeps the allow list, the
// countries, threat-feed blocking and the bans of the last sync.
func TestApplianceRestartOfflineKeepsProtection(t *testing.T) {
	a, _, dash := testAppliance(t)
	intel.SetCacheDir(filepath.Join(applianceStateDir, "intel"))
	t.Cleanup(func() { intel.SetCacheDir("/etc/infrafence/intel") })
	os.MkdirAll(applianceGeoIPDir, 0o755)
	os.WriteFile(filepath.Join(applianceGeoIPDir, "RU-IPv4"), []byte("5.8.0.0/16\n"), 0o644)
	dash.sync["bans"] = []map[string]any{{"id": 1, "ip_address": "80.94.95.1", "expires_at": nil}}
	dash.sync["whitelists"] = []map[string]any{{"id": 1, "ip_address": "37.19.221.10"}}
	dash.sync["config"] = map[string]any{"bf_threshold": 4, "bf_window": 120, "blocked_countries": []string{"RU"},
		"monitor_config": map[string]any{"block_threat_feeds": true}}
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(applianceSettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// The downloaded feeds, cached before the restart.
	cidr := "185.220.101.0/24"
	if err := intel.SaveCache("threat_feeds.json", []api.ThreatEntry{{CIDR: &cidr}}); err != nil {
		t.Fatal(err)
	}

	// Restart: the dashboard does not answer.
	dash.mu.Lock()
	dash.down = true
	dash.mu.Unlock()
	cfg := &config.Config{ServerURL: a.cfg.ServerURL, AgentToken: "agent-token-for-tests", AgentID: 7}
	client := api.New(cfg.ServerURL, cfg.AgentToken)
	f := pftest.NewFake()
	b := newAppliance(cfg, client, f.Run)
	b.refreshConfig(true)
	if n := b.store.Load(); n != 1 {
		t.Fatalf("bans restored %d", n)
	}
	restored := b.restoreSettings()
	if restored == nil {
		t.Fatal("settings not restored")
	}
	clock := &fakeClock{t: time.Now()}
	b.link = newLinkMonitor(clock.now, 15*time.Minute)
	b.guardTick()
	b.loadApplianceFeeds()
	b.applyRestored(restored)
	b.syncs = newSyncRunner(b.sync)
	if err := b.sync(); err == nil {
		t.Fatal("sync to a closed port succeeded")
	}

	bans := strings.Join(f.Entries(pf.TableBans), " ")
	if !strings.Contains(bans, "80.94.95.1") || !strings.Contains(bans, "!37.19.221.10") {
		t.Fatalf("bans table %s", bans)
	}
	if got := strings.Join(f.Entries(pf.TableThreat), " "); !strings.Contains(got, cidr) {
		t.Fatalf("threat table %s", got)
	}
	if got := strings.Join(f.Entries(pf.TableGeo), " "); !strings.Contains(got, "5.8.0.0/16") {
		t.Fatalf("geo table %s", got)
	}
	// The allow list holds for local detections too.
	if why := b.store.Why("37.19.221.10"); why == "" {
		t.Fatal("allow-listed address could be banned offline")
	}

	// The local status says offline, with the restored settings' age.
	ls := b.collectApplianceStatus()
	if ls.Dashboard.Online || ls.Kind != "opnsense" || ls.AllowList != 1 || ls.BlockedCountries != 1 || ls.Bans.Dashboard != 1 {
		t.Fatalf("%+v", ls)
	}
	var dashList statusList
	for _, l := range ls.Lists {
		if l.Name == "dashboard_settings" {
			dashList = l
		}
	}
	if dashList.UpdatedAt == nil || !strings.Contains(dashList.Note, "restored") {
		t.Fatalf("%+v", ls.Lists)
	}
}

// Learning mode survives a restart offline: nothing is blocked.
func TestApplianceRestartOfflineKeepsLearning(t *testing.T) {
	a, _, dash := testAppliance(t)
	dash.sync["bans"] = []map[string]any{{"id": 1, "ip_address": "80.94.95.1"}}
	dash.sync["config"] = map[string]any{"bf_threshold": 3, "bf_window": 60, "monitor_mode": true}
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	dash.mu.Lock()
	dash.down = true
	dash.mu.Unlock()
	cfg := &config.Config{ServerURL: a.cfg.ServerURL, AgentToken: "t", AgentID: 7}
	f := pftest.NewFake()
	b := newAppliance(cfg, api.New(cfg.ServerURL, cfg.AgentToken), f.Run)
	b.refreshConfig(true)
	b.store.Load()
	if b.restoreSettings() == nil {
		t.Fatal("settings not restored")
	}
	b.guardTick()
	if got := positiveEntries(f.Entries(pf.TableBans)); len(got) != 0 {
		t.Fatalf("Learning restored but bans blocked: %v", got)
	}
	if b.applianceState().Protection != "learning" {
		t.Fatal(b.applianceState().Protection)
	}
}

// Settings saved by another agent or for another dashboard are not used.
func TestApplianceSettingsOfAnotherAgentDiscarded(t *testing.T) {
	a, _, _ := testAppliance(t)
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(applianceSettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), a.cfg.ServerURL) || !strings.Contains(string(data), `"agent_id":7`) {
		t.Fatalf("saved identity: %s", data)
	}
	for _, cfg := range []*config.Config{
		{ServerURL: a.cfg.ServerURL, AgentToken: "t", AgentID: 8},
		{ServerURL: "https://other.example", AgentToken: "t", AgentID: 7},
	} {
		os.WriteFile(applianceSettingsPath(), data, 0o600)
		b := newAppliance(cfg, api.New(cfg.ServerURL, cfg.AgentToken), pftest.NewFake().Run)
		if b.restoreSettings() != nil {
			t.Fatalf("settings of agent 7 used by %+v", cfg)
		}
		if _, err := os.Stat(applianceSettingsPath()); !os.IsNotExist(err) {
			t.Fatal("settings of another agent not removed")
		}
	}
}
