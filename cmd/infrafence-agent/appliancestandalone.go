package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
)

// Standalone mode on a firewall appliance ("standalone": true in
// /usr/local/etc/infrafence/config.json; docs/airgapped.md): an air-gapped
// OPNsense/FreeBSD firewall with no dashboard. The same guarantees as on a
// Linux server (standalone.go):
//
//   - the API client refuses every request without opening a connection;
//     the heartbeat, the real-time push, the threat-feed and country
//     database downloads are not started, and the dashboard's name is never
//     looked up;
//   - the sync is the local one: standaloneSync builds it from the policy
//     (read again at every sync) and the lists of the last bundle import,
//     and the appliance applies it as it applies the dashboard's, to its pf
//     tables. The policy's blocklist goes into the threat table (always,
//     whatever block_threat_feeds says), where pf drops it on the plugin's
//     block rules; the bans stay the appliance's own (pf-state.json);
//   - an appliance that has never applied a policy stays in Learning
//     (detects, blocks nothing) until one applies;
//   - events go to the log (daemon(8) sends it to syslog, the plugin's hook
//     to /var/log/infrafence/), rate-limited, and those of at least
//     alert_min_severity to alert_command; they stay in the event journal.

// setStandalone switches a to standalone mode. Before any request and
// before the event spool and the producers start.
func (a *appliance) setStandalone(cfg *config.Config) {
	a.standalone = true
	standaloneMode.Store(true)
	a.client.SetStandalone()
	a.fetch = standaloneApplianceSync
	events := newStandaloneEvents(cfg)
	a.client.SetEventObserver(events.note)
	log.Printf("[standalone] standalone mode: no dashboard; settings from the policy in %s, lists and updates from signed offline bundles", config.Path())
}

// standaloneApplianceSync is the local sync for the appliance: the
// server's (policy and bundle lists) without the bans, which the appliance
// keeps itself with their own expiry (a sync's bans would be taken as the
// dashboard's).
func standaloneApplianceSync() (*api.SyncResponse, error) {
	resp, err := standaloneSync()
	if err != nil {
		return nil, err
	}
	resp.Bans = nil
	return resp, nil
}

// linkConfig is the config the dashboard reachability monitor runs with:
// standalone, no dashboard to miss and no offline alert.
func (a *appliance) linkConfig() *config.Config {
	if !a.standalone {
		return a.cfg
	}
	c := *a.cfg
	c.OfflineAlertCommand = ""
	return &c
}

// holdUntilPolicy: no policy was ever applied here (no saved settings),
// so nothing is blocked until the first local sync applies one.
func (a *appliance) holdUntilPolicy() {
	a.store.SetMonitor(true)
	a.mu.Lock()
	if a.protection != "detect_only" {
		a.protection = "learning"
	}
	a.mu.Unlock()
	log.Printf("[standalone] no policy applied yet: Learning (detection only) until one applies")
}

// policyBlocklist is the policy's blocklist from a standalone sync (its
// block rules); none for a dashboard's sync, whose rules are for servers.
func (a *appliance) policyBlocklist(resp *api.SyncResponse) []string {
	if !a.standalone {
		return nil
	}
	var out []string
	for _, r := range resp.Rules {
		if r.Type != "block" || r.Status == "deleted" {
			continue
		}
		switch {
		case r.IPRange != nil && *r.IPRange != "":
			out = append(out, strings.TrimSpace(*r.IPRange))
		case r.IPAddress != nil && *r.IPAddress != "":
			out = append(out, strings.TrimSpace(*r.IPAddress))
		}
	}
	return out
}

// threatTable is what the threat table holds: the policy's blocklist, and
// the threat feeds when they are blocked.
func threatTable(blocklist, feeds []string, threatOn bool) []string {
	out := append([]string(nil), blocklist...)
	if threatOn {
		out = append(out, feeds...)
	}
	return out
}

// applianceGeoPath is where the appliance keeps the country database it
// downloads from the dashboard or imports from a bundle.
func applianceGeoPath() string { return filepath.Join(applianceStateDir, "country.mmdb") }

// applianceGeoDB is the country database the appliance opens at start:
// GEOIP_DB_PATH, else its own copy when there is one (else the default
// search paths).
func applianceGeoDB() string {
	if p := os.Getenv("GEOIP_DB_PATH"); p != "" {
		return p
	}
	if _, err := os.Stat(applianceGeoPath()); err == nil {
		return applianceGeoPath()
	}
	return ""
}
