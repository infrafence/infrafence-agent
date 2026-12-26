package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/preflight"
	"github.com/infrafence/infrafence-agent/internal/remediation"
	"github.com/infrafence/infrafence-agent/internal/updater"
	"github.com/infrafence/infrafence-agent/internal/webserver"
)

// Host policy: what the agent may change on this server. Settings come from
// the dashboard (monitor_config) and default to the conservative choice;
// the preflight scan can veto a setting (e.g. a hosting panel owns the web
// server config). Changes the agent already made are never silently undone.
var (
	hostReport          atomic.Pointer[preflight.Report]
	allowWebserverEdits atomic.Bool
	// autoUpdate is on only when the dashboard says "auto": installing a new
	// binary is something the customer chooses explicitly (off until then).
	autoUpdate atomic.Bool

	webserverMu        sync.Mutex
	modsecSetupAt      time.Time
	webserverLastState string

	notifiedUpdate sync.Map // version -> struct{}
)

func currentReport() preflight.Report {
	if r := hostReport.Load(); r != nil {
		return *r
	}
	return preflight.Report{}
}

// applyHostSettings reads the dashboard settings from monitor_config.
func applyHostSettings(cfg *api.MonitorConfig) {
	webserverEdits, blockFeeds, dnsInspect := false, false, true
	scanDetect, scanBan := true, false
	if cfg != nil {
		if cfg.PortScanDetection != nil {
			scanDetect = *cfg.PortScanDetection
		}
		scanBan = cfg.PortScanBan
		webserverEdits = cfg.WebserverChanges
		blockFeeds = cfg.BlockThreatFeeds
		if cfg.DNSInspection != nil {
			dnsInspect = *cfg.DNSInspection
		}
	}
	dnsInspector.SetEnabled(dnsInspect)
	portScanWatcher.SetEnabled(scanDetect)
	portScanBan.Store(scanBan)
	allowWebserverEdits.Store(webserverEdits)
	autoUpdate.Store(autoUpdateChosen(cfg))
	intelState.Lock()
	intelState.blockInbound = blockFeeds
	intelState.Unlock()
}

// webserverEditsAllowed: the dashboard enabled it and preflight found no
// hosting panel / configuration management owning the web server config.
func webserverEditsAllowed() (bool, string) {
	if !allowWebserverEdits.Load() {
		return false, "disabled in dashboard settings"
	}
	d := currentReport().Decisions
	if !d.WebserverChangesSafe {
		return false, d.WebserverChangesReason
	}
	return true, ""
}

// applyWebserverChanges sets up ModSecurity rules and web-server level UA
// blocking only when allowed. It reports whether the web server now refuses the bots with a
// "block" action; where it does not, webblock.go keeps them off.
func applyWebserverChanges(client *api.Client, wsType string, blockFps []webserver.UAFingerprint) (refusesBots bool) {
	webserverMu.Lock()
	defer webserverMu.Unlock()

	ok, reason := webserverEditsAllowed()
	state := "on"
	if !ok {
		state = "off: " + reason
	}
	if state != webserverLastState {
		webserverLastState = state
		log.Printf("[host] web server config changes %s", state)
	}
	if !ok {
		return false
	}

	report := func(eventType, severity string, details map[string]string) {
		if err := client.ReportEvents([]api.EventRequest{{
			Type: eventType, Severity: severity, Details: details,
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[host] failed to report %s: %v", eventType, err)
		}
	}

	// ModSecurity: Apache only (not LiteSpeed, which reads Apache's config
	// but must not have Apache reloaded under it); one attempt a day at most.
	if wsType == "apache" && modsecEngine != nil && modsecEngine.IsAvailable() && time.Since(modsecSetupAt) > 24*time.Hour {
		modsecSetupAt = time.Now()
		if err := modsecEngine.Setup(); err != nil {
			log.Printf("[modsec] setup failed: %v", err)
			report("webserver_config_error", "warning", map[string]string{"webserver": "apache", "action": "modsec_setup_failed", "error": err.Error()})
		} else {
			modsecSetupAt = time.Now().Add(100 * 365 * 24 * time.Hour) // done
			report("modsecurity_enabled", "info", map[string]string{"status": "active"})
		}
	}

	// UA blocking needs at least one bot with a "block" action; otherwise
	// there is nothing to enforce and no reason to edit the config, beyond
	// emptying a file an earlier version wrote with unchecked patterns.
	if len(blockFps) == 0 {
		if err := webserver.RepairUABlock(wsType, report); err != nil {
			log.Printf("[ua-block] %s repair error: %v", wsType, err)
		}
		return false
	}
	var update, setup error
	switch wsType {
	case "nginx":
		update = webserver.UpdateNginxUABlocklist(blockFps, report)
		setup = webserver.SetupNginxUABlock(report)
	case "apache":
		update = webserver.UpdateApacheUABlock(blockFps, report)
		setup = webserver.SetupApacheUABlock(report)
	default:
		return false
	}
	if update != nil {
		log.Printf("[ua-block] %s update error: %v", wsType, update)
	}
	if setup != nil {
		log.Printf("[ua-block] %s setup error: %v", wsType, setup)
	}
	return update == nil && setup == nil
}

// autoUpdateChosen is true only for an explicit "auto" in the dashboard;
// no setting, "notify" or anything else means notify only.
func autoUpdateChosen(cfg *api.MonitorConfig) bool {
	return cfg != nil && cfg.AutoUpdate == "auto"
}

// maybeUpdate installs a new agent version when the customer chose automatic
// updates, otherwise only reports it once (customers who schedule their own
// changes, and everyone who never chose). Automatic updates wait for the
// update window (updatewindow.go) unless immediate: one a person asked for,
// or a security release.
func maybeUpdate(client *api.Client, latest, baseURL string, immediate bool, report updater.EventReporter) {
	if latest == "" || latest == version || standaloneMode.Load() {
		return // standalone: updates come from offline bundles only
	}
	if !autoUpdate.Load() {
		if _, seen := notifiedUpdate.LoadOrStore(latest, struct{}{}); !seen {
			log.Printf("[updater] v%s available — automatic updates are not turned on (notify only)", latest)
			report("update_available", "info", map[string]string{"current": version, "latest": latest})
		}
		return
	}
	if !immediate {
		if w, wait := outsideUpdateWindow(time.Now()); wait {
			if !updater.IsNewer(version, latest) {
				return
			}
			if _, seen := waitingUpdate.LoadOrStore(latest, struct{}{}); !seen {
				log.Printf("[updater] v%s available — installed in the update window %s", latest, w)
			}
			return
		}
	}
	installUpdate(version, latest, baseURL, report)
}

// installUpdate installs an agent version (replaced in tests).
var installUpdate = updater.CheckAndUpdate

// agentUpdateImmediate: the sync offers an update a person asked for or a
// security release, installed outside the update window.
func agentUpdateImmediate(u *api.AgentUpdateInfo) bool {
	return u != nil && (u.InstallNow || u.Security)
}

// runPreflightScan scans the host, keeps the result for policy decisions and
// reports it to the dashboard; repeated daily.
func runPreflightScan(client *api.Client) {
	for {
		time.Sleep(24 * time.Hour)
		r := preflight.Scan()
		hostReport.Store(&r)
		logReport(r)
		if client != nil {
			if err := client.ReportEvents([]api.EventRequest{{
				Type:       "host_preflight",
				Severity:   "info",
				Details:    reportDetails(r),
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
			}}); err != nil {
				log.Printf("[preflight] failed to report: %v", err)
			}
		}
	}
}

// startupPreflight scans before the first sync so policy decisions exist
// from the start, and reports the result.
func startupPreflight(client *api.Client) {
	r := preflight.Scan()
	hostReport.Store(&r)
	logReport(r)
	if err := client.ReportEvents([]api.EventRequest{{
		Type:       "host_preflight",
		Severity:   "info",
		Details:    reportDetails(r),
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
	}}); err != nil {
		log.Printf("[preflight] failed to report: %v", err)
	}
	go runPreflightScan(client)
}

func logReport(r preflight.Report) {
	for _, f := range r.Findings {
		if f.Level != preflight.OK {
			log.Printf("[preflight] %s: %s", f.Level, f.Title)
		}
	}
	d := r.Decisions
	log.Printf("[preflight] firewall=%v ipset=%v docker=%v webserver_edits_safe=%v managers=%q",
		d.FirewallEnforcement, d.Ipset, d.Docker, d.WebserverChangesSafe, r.Facts["firewall_managers"])
}

// reportDetails flattens a report into event details (string map).
func reportDetails(r preflight.Report) map[string]string {
	det := map[string]string{"worst": string(r.Worst())}
	for k, v := range r.Facts {
		if v != "" {
			det["fact."+k] = v
		}
	}
	d := r.Decisions
	det["decision.firewall_enforcement"] = fmt.Sprint(d.FirewallEnforcement)
	det["decision.ipset"] = fmt.Sprint(d.Ipset)
	det["decision.docker"] = fmt.Sprint(d.Docker)
	det["decision.webserver_changes_safe"] = fmt.Sprint(d.WebserverChangesSafe)
	if d.WebserverChangesReason != "" {
		det["decision.webserver_changes_reason"] = d.WebserverChangesReason
	}
	for _, f := range r.Findings {
		if f.Level != preflight.OK {
			det["finding."+f.ID] = string(f.Level) + ": " + f.Title
		}
	}
	return det
}

// ── Subcommands ─────────────────────────────────────────────────────────────

func cmdPreflight(args []string) {
	r := preflight.Scan()
	if len(args) > 0 && args[0] == "--json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return
	}
	fmt.Println("InfraFence preflight (read-only — nothing was changed)")
	keys := make([]string, 0, len(r.Facts))
	for k := range r.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if r.Facts[k] != "" {
			fmt.Printf("  %-20s %s\n", k, r.Facts[k])
		}
	}
	fmt.Println()
	for _, f := range r.Findings {
		fmt.Printf("  [%-5s] %s\n", strings.ToUpper(string(f.Level)), f.Title)
		if f.Detail != "" {
			fmt.Printf("          %s\n", f.Detail)
		}
	}
	if r.Worst() == preflight.Block {
		os.Exit(2)
	}
}

// cmdUninstall removes what the agent changed on the host: firewall chains,
// jumps and ipsets, web-server UA blocking and ModSecurity includes. Each
// step restores its files if the web server's config test fails.
func cmdUninstall(args []string) {
	if len(args) == 0 || args[0] != "--clean" {
		fmt.Fprintln(os.Stderr, "usage: infrafence-agent uninstall --clean")
		os.Exit(1)
	}
	failed := false
	// A running agent would put its chains back, and at its next start the
	// boot unit (bootsets.go).
	for _, s := range stopAgentService() {
		fmt.Println(s)
	}
	for _, s := range firewall.RemoveAll() {
		fmt.Println("removed", s)
	}
	// Nothing creates the agent's sets at boot any more (bootsets.go): a
	// saved ruleset that still holds its chains must be saved again.
	for _, p := range removeBootSets() {
		fmt.Println("removed", p)
	}
	for _, w := range savedRulesetWarnings() {
		fmt.Fprintln(os.Stderr, w)
	}
	// Saved closed ports and egress blocks: a reinstall starts with none.
	if err := os.Remove(fwStatePath); err == nil {
		fmt.Println("removed", fwStatePath)
	}
	// The destinations this server connects to (egress detector) and the
	// recurring SSH automation logins (session tracker).
	for _, p := range []string{egressDestPath, sshAutomationPath} {
		if err := os.Remove(p); err == nil {
			fmt.Println("removed", p)
		}
	}
	// Bans lifted and addresses allowed from a hosting panel.
	if err := os.Remove(panelStatePath); err == nil {
		fmt.Println("removed", panelStatePath)
	}
	// The last sync, the events not delivered and the local status: a
	// reinstall, maybe for another dashboard, starts with none of them.
	removedState, stateErr := clearAgentState()
	for _, p := range removedState {
		fmt.Println("removed", p)
	}
	if stateErr != nil {
		fmt.Fprintf(os.Stderr, "could not remove the agent's saved state: %v\n", stateErr)
		failed = true
	}
	// Trust badge verification files (trust.go), then their state.
	removed, err := removeTrustFiles()
	for _, p := range removed {
		fmt.Println("removed", p)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "could not remove trust badge verification files: %v\n", err)
		failed = true
	}
	for name, fn := range map[string]func() error{
		"nginx UA blocking":  webserver.RemoveNginxUABlock,
		"apache UA blocking": webserver.RemoveApacheUABlock,
	} {
		if err := fn(); err != nil {
			fmt.Fprintf(os.Stderr, "could not remove %s: %v\n", name, err)
			failed = true
		}
	}
	if err := modsecurityRemove(); err != nil {
		fmt.Fprintf(os.Stderr, "could not remove ModSecurity rules: %v\n", err)
		failed = true
	}
	// Hardening fixes applied from the dashboard live in files of their own.
	removed, err = remediation.RemoveAll(remediation.System)
	for _, p := range removed {
		fmt.Println("removed", p)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "hardening fixes removed, but reload them by hand: %v\n", err)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println("InfraFence changes removed from this host.")
}
