package main

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/pf"
	"github.com/infrafence/infrafence-agent/internal/pf/pftest"
	"github.com/infrafence/infrafence-agent/internal/platform"
)

const applianceTestPolicy = `{"mode": "protect", "allowlist": ["37.19.221.10"], "blocklist": ["198.51.100.0/24", "203.0.113.7"],
	"blocked_countries": ["RU"], "bf_threshold": 4, "bf_window": 120, "monitor_config": {"block_threat_feeds": true}}`

// standaloneAppliance is an appliance started as runAppliance starts a
// standalone one (paths in a temporary directory, pf faked), with its
// policy read from *policy at every sync.
func standaloneAppliance(t *testing.T, policy *string) (*appliance, *pftest.Fake) {
	t.Helper()
	if applianceStateDir == "/var/db/infrafence" {
		testAppliance(t) // moves the appliance paths into a temporary directory
	}
	setStandaloneTest(t, *policy, nil)
	standaloneConfig = func() (*config.Config, error) {
		return &config.Config{Standalone: true, Policy: json.RawMessage(*policy)}, nil
	}
	t.Cleanup(func() { standaloneMode.Store(false); standalonePolicyErr.Store(nil) })
	cfg := &config.Config{Standalone: true}
	f := pftest.NewFake()
	a := newAppliance(cfg, api.New("", ""), f.Run)
	a.setStandalone(cfg)
	a.info = platform.Info{Kind: platform.KindOPNsense, Product: "OPNsense", Version: "26.7.1", Arch: "amd64"}
	a.refreshConfig(true)
	a.store.Load()
	restored := a.restoreSettings()
	clock := &fakeClock{t: time.Now()}
	a.link = newLinkMonitor(clock.now, 15*time.Minute)
	if restored == nil {
		a.holdUntilPolicy()
	}
	a.guardTick()
	a.applyRestored(restored)
	a.syncs = newSyncRunner(a.sync)
	return a, f
}

func writeBundleThreat(t *testing.T, ip string) {
	t.Helper()
	if err := os.WriteFile(bundleListsPath, []byte(`{"threat_feed":[{"ip":"`+ip+`","cidr":null,"source":"spamhaus-drop"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApplianceStandaloneAppliesPolicy(t *testing.T) {
	policy := applianceTestPolicy
	a, f := standaloneAppliance(t, &policy)
	os.MkdirAll(applianceGeoIPDir, 0o755)
	os.WriteFile(filepath.Join(applianceGeoIPDir, "RU-IPv4"), []byte("5.8.0.0/16\n"), 0o644)
	writeBundleThreat(t, "185.220.101.7")

	// Nothing applied yet: Learning, nothing blocked.
	if !a.store.Monitor() {
		t.Fatal("a first start blocks before a policy applied")
	}
	if got := positiveEntries(f.Entries(pf.TableThreat)); len(got) != 0 {
		t.Fatalf("threat table before the policy: %v", got)
	}
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	if a.store.Monitor() {
		t.Fatal("protect policy left Learning on")
	}
	threat := strings.Join(f.Entries(pf.TableThreat), " ")
	for _, want := range []string{"198.51.100.0/24", "203.0.113.7", "185.220.101.7", "!37.19.221.10"} {
		if !strings.Contains(threat, want) {
			t.Fatalf("threat table %s: no %s", threat, want)
		}
	}
	if geo := strings.Join(f.Entries(pf.TableGeo), " "); !strings.Contains(geo, "5.8.0.0/16") {
		t.Fatalf("geo table %s", geo)
	}
	if why := a.store.Why("37.19.221.10"); why == "" {
		t.Fatal("allow-listed address could be banned")
	}
	// The local status and the GUI's.
	ls := a.collectApplianceStatus()
	if ls.Connection != "standalone" || ls.PolicyError != "" || ls.AllowList != 1 || ls.BlockedCountries != 1 || ls.Mode != "protect" {
		t.Fatalf("%+v", ls)
	}
	found := false
	for _, l := range ls.Lists {
		if l.Name == "dashboard_settings" {
			t.Fatalf("dashboard list on a standalone appliance: %+v", ls.Lists)
		}
		found = found || l.Name == "local_policy" && l.UpdatedAt != nil
	}
	if !found {
		t.Fatalf("no local_policy list: %+v", ls.Lists)
	}
	var gui applianceStatus
	data, err := os.ReadFile(applianceStatusPath())
	if err != nil || json.Unmarshal(data, &gui) != nil || !gui.Standalone || gui.LastSync == "" {
		t.Fatalf("GUI status %s %v", data, err)
	}

	// Threat feeds off: the blocklist stays; an entry removed is gone.
	policy = `{"mode": "protect", "blocklist": ["203.0.113.7"]}`
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	got := positiveEntries(f.Entries(pf.TableThreat))
	if strings.Join(got, " ") != "203.0.113.7" {
		t.Fatalf("threat table %v", got)
	}
	// Monitor: nothing blocked.
	policy = `{"mode": "monitor", "blocklist": ["203.0.113.7"]}`
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	if !a.store.Monitor() || len(positiveEntries(f.Entries(pf.TableThreat))) != 0 {
		t.Fatalf("monitor policy blocks: %v", f.Entries(pf.TableThreat))
	}
}

// A refused policy keeps the last one, across a restart too.
func TestApplianceStandaloneRefusedPolicyKeepsLast(t *testing.T) {
	policy := applianceTestPolicy
	a, f := standaloneAppliance(t, &policy)
	if err := a.sync(); err != nil {
		t.Fatal(err)
	}
	policy = `{"mode": "protect", "blocklist": ["not-an-address"]}`
	if err := a.sync(); err == nil {
		t.Fatal("bad policy applied")
	}
	if !strings.Contains(strings.Join(f.Entries(pf.TableThreat), " "), "198.51.100.0/24") || a.store.Monitor() {
		t.Fatalf("last policy not kept: %v", f.Entries(pf.TableThreat))
	}
	if ls := a.collectApplianceStatus(); !strings.Contains(ls.PolicyError, "not-an-address") {
		t.Fatalf("policy error %q", ls.PolicyError)
	}

	// Restart with the policy still refused: the saved settings apply.
	b, g := standaloneAppliance(t, &policy)
	if b.store.Monitor() {
		t.Fatal("restart held although a policy applied before")
	}
	if err := b.sync(); err == nil {
		t.Fatal("bad policy applied")
	}
	threat := strings.Join(g.Entries(pf.TableThreat), " ")
	if !strings.Contains(threat, "198.51.100.0/24") || !strings.Contains(threat, "203.0.113.7") {
		t.Fatalf("blocklist not restored: %s", threat)
	}
}

// A first start with a refused policy detects, blocks nothing, and logs
// the events (no dashboard).
func TestApplianceStandaloneFirstPolicyRefused(t *testing.T) {
	policy := `{"mode": "protect", "typo": true}`
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	a, f := standaloneAppliance(t, &policy)
	if err := a.sync(); err == nil {
		t.Fatal("bad policy applied")
	}
	if !a.store.Monitor() {
		t.Fatal("not in Learning")
	}
	a.banAndReport("80.94.95.1", "ssh_bruteforce", "ssh", 6, nil)
	if got := positiveEntries(f.Entries(pf.TableBans)); len(got) != 0 {
		t.Fatalf("banned before a policy: %v", got)
	}
	if !strings.Contains(buf.String(), "[event] severity=critical type=brute_force ip=80.94.95.1") || !strings.Contains(buf.String(), `action="would_ban"`) {
		t.Fatalf("event not logged:\n%s", buf.String())
	}
}

// Nothing reaches a dashboard: the client refuses, the dashboard's rules
// never become blocklists when connected.
func TestApplianceStandaloneNoDashboard(t *testing.T) {
	policy := applianceTestPolicy
	a, _ := standaloneAppliance(t, &policy)
	if _, err := a.client.Sync(); !api.IsStandalone(err) {
		t.Fatalf("client sync: %v", err)
	}
	if a.linkConfig().OfflineAlertCommand != "" {
		t.Fatal("offline alert on a standalone appliance")
	}
	c, _, _ := testAppliance(t)
	r := "198.51.100.0/24"
	if got := c.policyBlocklist(&api.SyncResponse{Rules: []api.Rule{{Type: "block", IPRange: &r}}}); got != nil {
		t.Fatalf("connected appliance took dashboard rules: %v", got)
	}
	if got := threatTable([]string{"a"}, []string{"b"}, false); strings.Join(got, ",") != "a" {
		t.Fatal(got)
	}
}

func TestApplianceSetModeStandalone(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	os.WriteFile(p, []byte(`{"standalone": true, "policy": {"mode": "monitor"}}`), 0o600)
	t.Setenv("INFRAFENCE_CONFIG", p)
	res, code := applianceSetMode("protect", "admin")
	if code != 1 || res["status"] != "unsupported" || !strings.Contains(res["message"], "policy") {
		t.Fatalf("%v %d", res, code)
	}
	if err := standaloneRegisterRefusal(config.LoadAny); err == nil {
		t.Fatal("registration over a standalone config allowed")
	}
	os.WriteFile(p, []byte(`{"server_url": "https://dash.example", "agent_token": "t"}`), 0o600)
	if err := standaloneRegisterRefusal(config.LoadAny); err != nil {
		t.Fatal(err)
	}
}

func TestApplianceGeoDB(t *testing.T) {
	testAppliance(t)
	t.Setenv("GEOIP_DB_PATH", "")
	if got := applianceGeoDB(); got != "" {
		t.Fatalf("no database: %q", got)
	}
	os.MkdirAll(applianceStateDir, 0o750)
	os.WriteFile(applianceGeoPath(), []byte("x"), 0o644)
	if got := applianceGeoDB(); got != applianceGeoPath() {
		t.Fatalf("%q", got)
	}
	t.Setenv("GEOIP_DB_PATH", "/x.mmdb")
	if got := applianceGeoDB(); got != "/x.mmdb" {
		t.Fatalf("%q", got)
	}
}
