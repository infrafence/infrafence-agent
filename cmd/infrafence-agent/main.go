package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/dnswatch"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/geoip"
	"github.com/infrafence/infrafence-agent/internal/intel"
	"github.com/infrafence/infrafence-agent/internal/kubernetes"
	"github.com/infrafence/infrafence-agent/internal/malware"
	"github.com/infrafence/infrafence-agent/internal/modsecurity"
	"github.com/infrafence/infrafence-agent/internal/monitor"
	"github.com/infrafence/infrafence-agent/internal/netstate"
	"github.com/infrafence/infrafence-agent/internal/preflight"
	"github.com/infrafence/infrafence-agent/internal/session"
	"github.com/infrafence/infrafence-agent/internal/updater"
	"github.com/infrafence/infrafence-agent/internal/watcher"
	"github.com/infrafence/infrafence-agent/internal/webserver"
	"github.com/infrafence/infrafence-agent/internal/ws"
)

var version = "1.0.23"

// Global malware scanner state (initialized in runAgent, used in syncAndApply + runMalwareScan)
var malwareScanRunning atomic.Bool
var malwareScanCancel atomic.Bool
var malwareScheduler *malware.Scheduler
var malwareAllowList *malware.AllowList
var malwareScanner *malware.Scanner
var malwareRTWatcher *malware.RealtimeWatcher
var yaraScanner *malware.YaraScanner
var malwareCustomPaths []string
var modsecEngine *modsecurity.Engine
var sessionTracker *session.SessionTracker

// sshAutomationPath keeps the recurring SSH automation logins (session
// package), 0600.
var sshAutomationPath = "/var/lib/infrafence/ssh-automation.json"
var threatFeedIndex = monitor.NewThreatFeedIndex()

// dnsInspector inspects DNS packets (internal/dnswatch); started by the
// first sync unless the dashboard turned it off.
var dnsInspector = dnswatch.NewInspector(
	func(ev []api.EventRequest) {
		if apiClient := currentAPIClient.Load(); apiClient != nil {
			if err := apiClient.ReportEvents(ev); err != nil {
				log.Printf("[dns-inspect] failed to report: %v", err)
			}
		}
	},
	threatFeedIndex.Lookup,
	monitor.ConfiguredResolvers,
)

// currentAPIClient lets package-level components report events.
var currentAPIClient atomic.Pointer[api.Client]

// geoLookup is the country database once loaded (events get a country).
var geoLookup atomic.Pointer[geoip.Lookup]

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "register":
		serverURL, name, token, mode, err := parseRegisterArgs(os.Args[2:], os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\nusage: infrafence-agent register [--token-stdin] [--mode protect|monitor] <server_url> <agent_name> [<install_token>]\n", err)
			os.Exit(1)
		}
		runRegister(serverURL, name, token, mode)

	case "start":
		hardenProcessEnv()
		if runtime.GOOS == "freebsd" {
			// OPNsense: the appliance run loop (appliance.go), none of the
			// server agent's Linux components.
			runAppliance()
			return
		}
		runAgent()

	case "appliance":
		cmdAppliance(os.Args[2:])

	case "preflight":
		cmdPreflight(os.Args[2:])

	case "audit":
		cmdAudit(os.Args[2:])

	case "uninstall":
		cmdUninstall(os.Args[2:])

	case "boot-sets":
		cmdBootSets(os.Args[2:])

	case "panel":
		cmdPanel(os.Args[2:])

	case "status":
		cmdStatus(os.Args[2:])

	case "bundle":
		cmdBundle(os.Args[2:])

	case "license", "licence":
		cmdLicense(os.Args[2:])

	case "policy":
		cmdPolicy(os.Args[2:])

	case "mesh":
		cmdMesh(os.Args[2:])

	case "version", "--version", "-v":
		fmt.Printf("infrafence-agent v%s\n", version)

	case "check":
		// Pre-flight self-test used by the auto-updater to verify the binary
		// works before restarting the service. Exits 0 on success.
		fmt.Printf("infrafence-agent v%s OK\n", version)
		os.Exit(0)

	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Usage:")
	fmt.Println("  infrafence-agent register [--token-stdin] [--mode protect|monitor] <server_url> <agent_name> [<install_token>]")
	fmt.Println("  infrafence-agent start")
	fmt.Println("  infrafence-agent version              print the installed version")
	fmt.Println("  infrafence-agent check")
	fmt.Println("  infrafence-agent status [--json]       local status: dashboard reachability, bans, lists in use")
	fmt.Println("                                        (exit 0 healthy, 1 offline/degraded, 2 no status)")
	fmt.Println("  infrafence-agent bundle import|verify <file> | build ... | keygen ...")
	fmt.Println("  infrafence-agent policy check [file]")
	fmt.Println("                                        signed offline update bundles (air-gapped servers)")
	fmt.Println("  infrafence-agent license install <file> | show [--json]")
	fmt.Println("                                        offline licence of an air-gapped Enterprise install")
	fmt.Println("  infrafence-agent mesh status [--json] | mesh keygen --out <file>")
	fmt.Println("                                        bans shared with peer agents, no dashboard (docs/mesh.md)")
	fmt.Println("  infrafence-agent preflight [--json]   read-only host compatibility scan")
	fmt.Println("  infrafence-agent audit [--upload URL | --no-upload] [--json]")
	fmt.Println("                                        free read-only security audit of this server")
	fmt.Println("  infrafence-agent uninstall --clean    remove every change InfraFence made to this host")
	fmt.Println("  infrafence-agent boot-sets [--install] create the ipsets saved iptables rulesets reference (run at boot)")
	fmt.Println("  infrafence-agent panel <command> [args] --json   for the WHM and Plesk plugins (root only):")
	fmt.Println("      status | bans | unban <ip> | allow <ip> | allowlist | disallow <ip> | findings | events |")
	fmt.Println("      coexistence | sites | scan <path> | map [--hours 24|168] | score")
	fmt.Println("      (changes need --actor <panel user>)")
	if runtime.GOOS == "freebsd" {
		fmt.Println("  infrafence-agent appliance status|bans|findings | mode <protect|monitor> | flush   (OPNsense plugin)")
	}
}

// runRegister performs first-boot registration and saves the config.
func runRegister(serverURL, name, installToken, mode string) {
	hostname, _ := os.Hostname()
	osInfo := detectOS()

	client := api.New(serverURL, "")

	log.Printf("Registering agent '%s' at %s...", name, serverURL)

	req := api.RegisterRequest{
		InstallToken: installToken,
		Name:         name,
		Hostname:     hostname,
		IPAddress:    detectOutboundIP(),
		OS:           osInfo.name,
		OSVersion:    osInfo.version,
		Version:      version,
	}
	// The appliance build says what it is (appliance.go); the server agent
	// sends the request as before.
	kind := applianceRegister(&req, mode)
	resp, err := client.Register(req)
	if err != nil {
		log.Fatalf("Registration failed: %v", err)
	}

	cfg := &config.Config{
		ServerURL:    serverURL,
		AgentToken:   resp.Token,
		AgentID:      resp.Agent.ID,
		ReverbURL:    resp.Reverb.URL,
		ReverbAppKey: resp.Reverb.AppKey,
		AuthEndpoint: resp.Reverb.AuthEndpoint,
		Kind:         kind,
	}

	if err := config.Save(cfg); err != nil {
		log.Fatalf("Failed to save config: %v", err)
	}
	// A new agent starts clean: nothing of an earlier registration (cached
	// sync, undelivered events, status) is used or sent (agentstate.go).
	if removed, err := clearAgentState(); err != nil {
		log.Printf("State of the earlier registration not fully removed: %v", err)
	} else if len(removed) > 0 {
		log.Printf("State of the earlier registration removed: %v", removed)
	}

	log.Printf("Agent registered successfully (id=%d)", resp.Agent.ID)
	log.Printf("Config saved to %s", config.Path())
	log.Println("Run 'infrafence-agent start' to begin monitoring.")
}

// runAgent is the main loop.
func runAgent() {
	startTime := time.Now()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v\nRun 'infrafence-agent register' first.", err)
	}
	// No dashboard: nothing leaves the server (standalone.go).
	standalone := cfg.Standalone
	standaloneMode.Store(standalone)

	apiClient := api.New(cfg.ServerURL, cfg.AgentToken)
	if standalone {
		apiClient.SetStandalone()
		malware.NoNetwork.Store(true)
		fetchSync = func(*api.Client) (*api.SyncResponse, error) { return standaloneSync() }
	}
	currentAPIClient.Store(apiClient)
	apiClient.SetEventEnricher(func(e *api.EventRequest) {
		var country func(string) string
		if g := geoLookup.Load(); g != nil {
			country = g.Country
		}
		enrichEvent(e, country)
	})
	apiClient.SetVersion(version)
	// Urgent events not delivered at the last shutdown are sent again.
	apiClient.SetEventSpool(unsentEventsPath, cfg.AgentID)
	// Events still queued are sent before a restart and on shutdown.
	updater.BeforeRestart = func() {
		ctx, cancel := context.WithTimeout(context.Background(), eventFlushTimeout)
		defer cancel()
		if err := apiClient.FlushEvents(ctx); err != nil {
			log.Printf("[updater] events not delivered before the restart: %v", err)
		}
	}

	// Callback for the updater to report update outcomes to the server
	reportUpdateEvent := func(eventType, severity string, details map[string]string) {
		if err := apiClient.ReportEvents([]api.EventRequest{{
			Type:       eventType,
			Severity:   severity,
			Details:    details,
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[updater] failed to report %s: %v", eventType, err)
		}
	}

	log.Printf("Starting InfraFence agent v%s (agent_id=%d)", version, cfg.AgentID)
	log.Printf("[fips] %s", fipsStatus())
	var events *standaloneEvents
	if standalone {
		log.Printf("[standalone] standalone mode: no dashboard; settings from the policy in %s, lists and updates from signed offline bundles", config.Path())
		events = newStandaloneEvents(cfg)
	}

	// Dashboard reachability and the local offline warning (offline.go).
	// Standalone: no dashboard to miss, no offline alert.
	linkCfg := cfg
	if standalone {
		c := *cfg
		c.OfflineAlertCommand = ""
		linkCfg = &c
	}
	link := startLinkMonitor(linkCfg, apiClient.EventQueueStats)

	// Deploy recovery script for systemd ExecStartPre (self-heals corrupted binaries)
	updater.DeployRecoveryScript()
	// Units installed before the memory ceiling get it (after the line above:
	// both edit the unit)
	updater.EnsureMemoryLimits()

	// Saved iptables rulesets restore at boot although they reference the agent's ipsets (bootsets.go);
	// in the background: a wedged systemctl never holds up the start
	go deployBootSets()

	// Check if the recovery script restored the binary before we started
	updater.CheckRecoveryMarker(version, reportUpdateEvent)

	// Self-recovery: detect crash loops after a bad update and auto-rollback
	updater.CheckStartupHealth(version, reportUpdateEvent)

	// Protect the API server IP from being banned (would cut off agent comms)
	if u, err := url.Parse(cfg.ServerURL); err == nil && !standalone {
		host := u.Hostname()
		if ips, err := net.LookupHost(host); err == nil {
			firewall.AddProtectedIPs(ips...)
		} else {
			log.Printf("[main] warning: could not resolve API host %s: %v", host, err)
		}
	}

	// Protect this server's own public IP. collectLocalIPs() (self-protection
	// in internal/firewall) only sees IPs bound to local interfaces, which on
	// most cloud providers is the private IP — the public IP is NAT'd. A
	// connection that loops out through the provider's NAT and back in (e.g.
	// an operator SSHing into the server's own public IP from a shell already
	// on that server) gets logged by sshd with the public IP as the source,
	// so without this the agent can end up banning itself.
	if selfIP := detectOutboundIP(); selfIP != "" && selfIP != "0.0.0.0" {
		firewall.AddProtectedIPs(selfIP)
	}

	// Ban changes are saved (protstate.go); evictions at capacity warn. Set
	// before anything that can ban runs.
	firewall.OnBansChanged = scheduleProtectionSave
	evictions := &evictionReporter{report: apiClient.ReportEvents, now: time.Now}
	firewall.OnBansEvicted = evictions.evicted

	// Read-only host scan first: decides what the agent may change here.
	startupPreflight(apiClient)
	// The WHM and Plesk plugins (panel.go): only on cPanel/WHM or Plesk, or
	// with "panel": true in the config. On any other host none of it runs.
	panelEnabled := panelEnable(preflight.DetectPanel().ID, cfg.Panel, apiClient.DeliverEvents)
	if !standalone {
		// Their results are for the dashboard.
		go runDailyAudits(currentAPIClient.Load)
	}

	// Ports closed and egress blocked before the restart, re-checked, so the
	// first setup below applies them (also when the dashboard is down).
	if !standalone {
		go watchDashboardAddrs(cfg.ServerURL)
	}
	loadFirewallState()
	egressDestinations.Store(monitor.NewDestinationLog(egressDestPath))
	loadSSHLoginHistory()
	loadCustomerLogins()
	// Regular clients of the database/admin ports, before any close request
	// is checked (dbclients.go).
	startDBClients(currentAPIClient.Load, version)

	// Bans and allow list as last known (protstate.go), so the first setup
	// keeps them while the dashboard is unreachable or refuses the agent.
	saved := loadProtectionState()
	restoreBeforeFirewall(saved)
	// Switched off after 24 hours of refusal (refusal.go): stays off across
	// a restart until the dashboard accepts the agent. Standalone: there is
	// no dashboard to refuse it, so no switch-off either.
	if !standalone {
		restoreRefusal(saved, apiClient.Gate())
	}

	// Initialize firewall backend (detects ipset, falls back to iptables)
	firewall.Init()
	// The dashboard's firewall rules and the rest of the last sync
	// (synccache.go): the rules now, the rest before the watchers run.
	syncCacheOwner = apiClient.Owner(cfg.AgentID)
	cachedSync := loadSyncCache()
	restoreSyncRules(cachedSync)
	// Bans expire on time on this server, with or without the dashboard.
	go runBanExpiry(30*time.Second, modsecDropBans)

	// ModSecurity is only detected here; its rules are installed from the
	// sync, and only if web server changes are allowed (see hostpolicy.go).
	modsecEngine = modsecurity.New()

	// Shared dedup: ModSecurity audit log events suppress duplicate WAF log-based events
	modsecDedup := modsecurity.NewDedup(30 * time.Second)

	// Start ModSecurity audit log watcher (auto-detects audit log path)
	if auditWatcher := modsecurity.NewAuditLogWatcher(func(entry modsecurity.AuditEntry) {
		ev := modsecEvent(entry)
		blocked := entry.Blocked()
		unproven := watcher.WebClientUnproven(entry.SourceIP)
		if unproven {
			ev.Details["unauthenticated_source"], ev.Details["not_banned"] = "true", "unverified_source"
		}
		log.Printf("[modsec-audit] %s from %s: %s (rules: %s, blocked: %t)", ev.Type, entry.SourceIP, ev.Details["attack_type"], ev.Details["rule_ids"], blocked)

		// Record IP in dedup so the web log watcher skips this IP for 30s.
		// Not for a request let through: it must not hide what the log rules find.
		if blocked && !unproven {
			modsecDedup.Record(entry.SourceIP)
		}

		if err := apiClient.ReportEvents([]api.EventRequest{ev}); err != nil {
			log.Printf("[modsec-audit] failed to report %s: %v", ev.Type, err)
		}
	}); auditWatcher != nil {
		go auditWatcher.Run()
		log.Printf("[modsec-audit] watcher started on %s", auditWatcher.Path())
	}

	// Initialize GeoIP lookup
	geoDBPath := os.Getenv("GEOIP_DB_PATH")
	geo := geoip.New(geoDBPath)
	geoLookup.Store(geo)
	defer func() {
		geoLookup.Store(nil)
		geo.Close()
	}()

	// Initialize proactive country geoblocker (ipset hash:net)
	// Panel URL is protected so geoblocking never cuts off agent ↔ panel communication.
	// IPv4 and IPv6 networks: the IPv4 ones are blocked even when the
	// IPv6 ones cannot be read.
	geoBlocker := firewall.NewGeoBlocker(func(cc string) ([]string, error) {
		v4, err := geo.ExtractCIDRs(cc)
		if err != nil {
			return nil, err
		}
		v6, err := geo.ExtractCIDRs6(cc)
		if err != nil {
			log.Printf("[geoblock] %s: IPv6 networks not blocked: %v", cc, err)
		}
		return slices.Concat(v4, v6), nil
	}, geoProtectURL(cfg))
	// Left out of every country set: the SSH sessions open now and the
	// addresses with an SSH login in the last 30 days (sshlogins.go).
	geoBlocker.SetExempt(func() []string { return append(sshSessionAddrs(), sshLoginExempt()...) })
	// The same addresses are spared over IPv6 by a dashboard rule that
	// blocks everyone (it was made thinking of IPv4).
	firewall.SetRuleExempt(func() []string { return append(sshSessionAddrs(), sshLoginExempt()...) })
	rebuild := func() {
		if active := geoBlocker.ActiveCountries(); len(active) > 0 {
			geoBlocker.Reload()
			geoBlocker.ApplyCountryBlocks(active)
		}
		applyThreatIntel()
	}
	onSSHLoginsAdded.Store(&rebuild)

	// Initialize Kubernetes client (nil if not running in K8s)
	k8sClient := kubernetes.NewClient()
	if k8sClient != nil {
		log.Printf("[main] Kubernetes mode enabled, node: %s", k8sClient.NodeName())

		// Register K8s ingress-level firewall (ConfigMap with nginx deny rules)
		if k8sFw := kubernetes.NewK8sFirewall(k8sClient); k8sFw != nil {
			firewall.SetK8sHook(k8sFw)
		}

		go k8sClient.WatchEvents(func(event kubernetes.K8sEvent) {
			log.Printf("[kubernetes] event: %s (%s)", event.Type, event.Severity)
			if err := apiClient.ReportEvents([]api.EventRequest{{
				Type:       event.Type,
				Severity:   event.Severity,
				Details:    event.Details,
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
			}}); err != nil {
				log.Printf("[kubernetes] failed to report %s: %v", event.Type, err)
			}
		})
	}

	// Start auth.log watcher
	w := watcher.New(func(ip, reason string, count int) {
		banAndReport(apiClient, "watcher", ip, reason, count)
	})
	// Successful logins feed the login history; an address with one in the
	// last 30 days is not banned (sshlogins.go).
	w.SetLoginGuard(noteLoginLine, guardReason)
	guessedLogin = w.GuessedLogin
	// One with a recent customer login is not banned at the first suspicion
	// (customerlogins.go).
	w.SetSpare(customerSpare)
	// The SSH logins of the last 30 days, before the first sync and the
	// detectors start (on the first run; later runs read the saved list).
	startSSHLoginHistory(apiClient)

	// Detections: in monitor mode instead of a ban, otherwise alongside it
	w.SetOnEvent(func(ip, eventType, severity string, details map[string]string) {
		log.Printf("[watcher] detected %s from %s (action=%s)", eventType, ip, details["action"])
		apiClient.ReportEvents([]api.EventRequest{{
			Type:       eventType,
			Severity:   severity,
			SourceIP:   ip,
			Details:    details,
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}})
	})

	// Set geoblocking check on watcher
	w.SetCheckIP(func(ip string) string {
		cc, blocked := geo.IsBlocked(ip)
		if blocked {
			return fmt.Sprintf("geoblock_%s", strings.ToLower(cc))
		}
		return ""
	})

	// Start web log watcher (if web server access logs found)
	var webW *watcher.WebWatcher
	var monitoredDomains []string
	var monitoredLogPaths []string

	// In K8s: auto-discover ingress controller log paths
	if k8sClient != nil {
		if ingressPaths := k8sClient.FindIngressLogPaths(); len(ingressPaths) > 0 {
			log.Printf("[main] K8s ingress logs discovered: %v", ingressPaths)
			// Set WEB_LOG_PATH so the web watcher picks them up
			existing := os.Getenv("WEB_LOG_PATH")
			combined := strings.Join(ingressPaths, ",")
			if existing != "" {
				combined = existing + "," + combined
			}
			os.Setenv("WEB_LOG_PATH", combined)
		}
	}

	// The web watcher runs even without a log: one that appears later (a
	// proxy's access log turned on) is picked up by its hot reload, and the
	// heartbeat says why detection is off meanwhile.
	webLogInfos, domainMap := watcher.DetectWebLogInfo()
	webLogPaths := make([]string, len(webLogInfos))
	for i, info := range webLogInfos {
		webLogPaths[i] = info.Path
	}
	if len(webLogInfos) > 0 {
		monitoredLogPaths = webLogPaths
		// Collect unique domains from all log files + web server configs
		domainSet := make(map[string]bool)
		for _, domains := range domainMap {
			for _, d := range domains {
				domainSet[d] = true
			}
		}
		// Also collect domains from nginx/apache server_name directives
		// (catches Plesk aliases that share a parent vhost's log file)
		configured := watcher.CollectAllWebServerDomains()
		var logged []string
		for d := range domainSet {
			logged = append(logged, d)
		}
		for _, d := range configured {
			domainSet[d] = true
		}
		for d := range domainSet {
			monitoredDomains = append(monitoredDomains, d)
		}
		sort.Strings(monitoredDomains)
		domains := chooseVerifyDomains(configured, logged)
		verifyDomains.Store(&domains)
		log.Printf("[webwatcher] detected %d access log(s)", len(webLogPaths))
	} else {
		log.Printf("[webwatcher] no access logs found — web attack detection disabled until one appears (checked every 5 minutes; set WEB_LOG_PATH to override)")
	}
	{
		webW = watcher.NewWebWatcher(
			webLogPaths,
			domainMap,
			func(ip, reason string, count int) {
				banAndReport(apiClient, "webwatcher", ip, reason, count)
			},
			func(ip, eventType, severity string, details map[string]string) {
				if err := apiClient.ReportEvents([]api.EventRequest{{
					Type:       eventType,
					Severity:   severity,
					SourceIP:   ip,
					Details:    details,
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}}); err != nil {
					log.Printf("[webwatcher] failed to report %s event for %s: %v", eventType, ip, err)
				}
			},
		)
		webW.SetOnBotBlock(blockBotOnWeb)
		webW.SetCheckIP(func(ip string) string {
			cc, blocked := geo.IsBlocked(ip)
			if blocked {
				return fmt.Sprintf("geoblock_%s", strings.ToLower(cc))
			}
			return ""
		})
		webW.SetOnScoredBan(func(ip, reason string, score int, duration time.Duration) {
			log.Printf("[webwatcher] scored ban %s: %s (score=%d, duration=%s)", ip, reason, score, duration)
			// No ExpiresAt: the backend applies escalation
			// (1st=24h, 2nd=7d, 3rd=30d, 4th+=permanent).
			banAndReport(apiClient, "webwatcher", ip, reason, 1)
		})
		// http_flood bans carry their own duration (30 min, 6 h, 24 h).
		webW.SetOnTimedBan(func(ip, reason string, d time.Duration) {
			banAndReportFor(apiClient, "webwatcher", ip, reason, 1, d)
		})
		// What banAndReport would refuse anyway (the server's own and the
		// protected addresses, the panel's allow list, a recent SSH login):
		// an http_flood from them is logged, not reported as a ban.
		webW.SetNeverBan(func(ip string) bool {
			p := net.ParseIP(ip)
			if p == nil || firewall.IsSafeIP(p) || panelAllowed(ip) {
				return true
			}
			_, sshLogin := sshLoginGuard(ip)
			return sshLogin
		})
		webW.SetSpare(customerSpare)
		// Periodically clean up expired IP scores (every 5 minutes)
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for range ticker.C {
				webW.CleanExpiredScores()
			}
		}()
		webW.SetModsecDedup(modsecDedup)
		webW.SetSources(webLogInfos)
		webW.LoadBotFingerprintsCache()
		webW.LoadWafRulesCache()
	}

	// Detect web server once at startup (lightweight — runs nginx -v or apache2 -v once)
	wsName, wsVersion := detectWebServerInfo()
	if wsName != "" {
		log.Printf("[webserver] detected %s %s", wsName, wsVersion)

	}

	cpID, cpName, cpVersion := detectControlPanel()
	panelDomains := collectPanelDomains(cpID)
	// The panel plugin's version goes with every heartbeat (read again at
	// most hourly).
	if p := panelPlugin(cpID); p != nil {
		log.Printf("[panel] InfraFence %s plugin %s installed", p.Panel, p.Version)
	}

	// Web-server UA blocking is set up from the sync, only when allowed
	// (dashboard setting + preflight), see applyWebserverChanges.

	// Start mail log watcher (if Postfix/Dovecot/Exim detected)
	var mailW *watcher.MailWatcher
	if watcher.HasMailService() {
		mailW = watcher.NewMailWatcher(func(ip, reason string, count int) {
			banAndReport(apiClient, "mailwatcher", ip, reason, count)
		})
		if mailW != nil {
			mailW.SetOnEvent(func(ip, eventType, severity string, details map[string]string) {
				apiClient.ReportEvents([]api.EventRequest{{
					Type:       eventType,
					Severity:   severity,
					SourceIP:   ip,
					Details:    details,
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}})
			})
			mailW.SetCheckIP(func(ip string) string {
				cc, blocked := geo.IsBlocked(ip)
				if blocked {
					return fmt.Sprintf("geoblock_%s", strings.ToLower(cc))
				}
				return ""
			})
			mailW.SetLoginHooks(customerLoginHooks())
			log.Printf("[mailwatcher] mail service detected")
		}
	} else {
		log.Printf("[mailwatcher] no mail service found — mail attack detection disabled")
	}

	// Start database log watcher (if MySQL/PostgreSQL/MongoDB detected)
	var dbW *watcher.DBWatcher
	if watcher.HasDBService() {
		dbW = watcher.NewDBWatcher(func(ip, reason string, count int) {
			banAndReport(apiClient, "dbwatcher", ip, reason, count)
		})
		if dbW != nil {
			dbW.SetOnEvent(func(ip, eventType, severity string, details map[string]string) {
				apiClient.ReportEvents([]api.EventRequest{{
					Type:       eventType,
					Severity:   severity,
					SourceIP:   ip,
					Details:    details,
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}})
			})
			dbW.SetCheckIP(func(ip string) string {
				cc, blocked := geo.IsBlocked(ip)
				if blocked {
					return fmt.Sprintf("geoblock_%s", strings.ToLower(cc))
				}
				return ""
			})
			// Regular and declared clients are never banned (dbclients.go).
			dbW.SetKnownClient(knownDBClient)
			dbW.SetSpare(customerSpare)
			log.Printf("[dbwatcher] database service detected")
		}
	} else {
		log.Printf("[dbwatcher] no database service found — DB auth detection disabled")
	}

	// Start FTP log watcher (if vsftpd/ProFTPD/Pure-FTPd detected)
	var ftpW *watcher.FTPWatcher
	if watcher.HasFTPService() {
		ftpW = watcher.NewFTPWatcher(func(ip, reason string, count int) {
			banAndReport(apiClient, "ftpwatcher", ip, reason, count)
		})
		if ftpW != nil {
			ftpW.SetOnEvent(func(ip, eventType, severity string, details map[string]string) {
				apiClient.ReportEvents([]api.EventRequest{{
					Type:       eventType,
					Severity:   severity,
					SourceIP:   ip,
					Details:    details,
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}})
			})
			ftpW.SetCheckIP(func(ip string) string {
				cc, blocked := geo.IsBlocked(ip)
				if blocked {
					return fmt.Sprintf("geoblock_%s", strings.ToLower(cc))
				}
				return ""
			})
			ftpW.SetLoginHooks(customerLoginHooks())
			log.Printf("[ftpwatcher] FTP service detected")
		}
	} else {
		log.Printf("[ftpwatcher] no FTP service found — FTP brute force detection disabled")
	}

	// Initialize malware scanner globals
	malwareScanner = malware.New()
	yaraScanner = malware.NewYaraScanner()
	if yaraScanner.IsAvailable() {
		// Load cached YARA rules if available
		if cached := yaraScanner.LoadRulesCache(); cached != nil {
			yaraScanner.UpdateRules(cached.Rules)
		}
		if at, ok := yaraScanner.RulesUpdatedAt(); ok {
			touchList("yara_rules", 0, at, yaraRulesStaleAfter)
		}
	}

	if !standalone {
		// Standalone: YARA rules come from bundles only.
		go runYaraRulesUpdater(apiClient)
	}

	// Realtime watcher: polls upload directories for new PHP files
	malwareRTWatcher = malware.NewRealtimeWatcher(func(path, domain string) {
		// Scan the single file immediately
		findings := malwareScanner.ScanSingleFile(path, domain)
		if len(findings) == 0 {
			return
		}
		// Report as security events
		var events []api.EventRequest
		for _, f := range findings {
			events = append(events, api.EventRequest{
				Type:     "malware_realtime",
				Severity: f.Severity,
				Details: map[string]string{
					"file_path":    f.FilePath,
					"signature_id": f.SignatureID,
					"name":         f.Name,
					"type":         f.Type,
					"domain":       f.Domain,
				},
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
			})
		}
		if err := apiClient.ReportEvents(events); err != nil {
			log.Printf("[malware-rt] failed to report: %v", err)
		}
		log.Printf("[malware-rt] detected %d findings in %s", len(findings), path)
	})
	malwareScanner.HashLookup = nil
	if !standalone {
		malwareScanner.HashLookup = malwareHashLookup(apiClient)
	}
	malwareAllowList = malware.NewAllowList()
	malwareScheduler = malware.NewScheduler(func(intensity string) {
		go runMalwareScan(apiClient, intensity)
	})

	// Initialize SSH session tracker (monitor-only — never bans)
	sessionTracker = session.New(func(eventType, severity string, details map[string]string) {
		if err := apiClient.ReportEvents([]api.EventRequest{{
			Type:       eventType,
			Severity:   severity,
			Details:    details,
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[session] failed to report event: %v", err)
		}
	})
	sessionTracker.SetStatePath(sshAutomationPath)
	log.Printf("[session] tracker initialized (waiting for panel activation)")

	// Sigma correlation: any security event reported anywhere in the agent
	// (WAF, integrity, malware, port scan, egress, DNS...) is also fed to the
	// session tracker, which credits open SSH sessions with a correlated hit.
	apiClient.SetEventObserver(func(e api.EventRequest) {
		sessionTracker.NotifySigmaEvent(e.Type, e.Severity)
		// Addresses flagged as threats and SSH login addresses (fwstate.go).
		noteEgressEvent(e)
		// Recent events and findings for the panel plugins (panel.go).
		if panelEnabled {
			panelNoteEvent(e)
		}
		// Standalone: to the log and alert_command (standalone.go).
		events.note(e)
	})

	// Check for exposed database ports at startup (once the observer above
	// sees the events: the panel lists them), then every 10 minutes,
	// reporting a port again only when what it listens on changes
	// (dbexposed.go).
	go watchExposedDBPorts(apiClient, 10*time.Minute)

	// The allow list, monitor mode and country blocks of the last successful
	// sync, before any watcher runs: the first sync may fail.
	watchers := banWatchers{auth: w, web: webW, mail: mailW, db: dbW, ftp: ftpW}
	protCtl.Lock()
	protCtl.watchers = watchers
	protCtl.Unlock()
	restoreSettings(watchers, geo.SetBlocked, geoBlocker.ApplyCountryBlocks)
	restoreSyncCache(cachedSync, watchers)
	if standalone {
		// No dashboard to refuse the agent: no refusal
		// watch, and no policy yet means detection only.
		holdUntilPolicy(watchers)
	} else {
		go watchRefusal(apiClient.Gate(), refusalLimitFor(version), apiClient.ReportEvents)
	}

	// Every sync goes through one runner: never two at once, and bursts of
	// requests (pushes, heartbeat config version, periodic) are merged.
	syncs := newSyncRunner(func() error {
		err := syncAndApply(apiClient, w, webW, mailW, dbW, ftpW, geo, geoBlocker, reportUpdateEvent, wsName)
		// Standalone: the last local sync, never a dashboard outage.
		if !standalone || err == nil {
			link.note("sync", err)
		}
		return err
	})
	// The local status file (localstatus.go), every 30 s and when the
	// dashboard's reachability changes.
	status := &statusWriter{path: statusFilePath(), collect: func() localStatus {
		return collectServerStatus(serverStatusDeps{
			agentID:  cfg.AgentID,
			link:     link,
			queue:    apiClient.EventQueueInfo,
			geoPath:  geo.Path,
			feedPath: threatFeedCache,
		})
	}}
	link.onChange = func() { go status.write() }
	go status.run(link)
	if !standalone {
		// Standalone: the country database comes from bundles only.
		startGeoUpdater(apiClient, geo, geoBlocker, syncs.Request)
	}
	go syncs.Loop(context.Background())
	// While switched off the agent only asks every 30 minutes; the first
	// accepted request asks for a sync, which switches protection back on.
	apiClient.Gate().OnAccepted(func() {
		if protectionDisabled() {
			syncs.Request("dashboard accepts the agent again")
		}
	})
	onBanSchedule = func(t time.Time) { syncs.ScheduleAt(t, "ban expiry") }
	push := &pushListener{runner: syncs}

	// Initial sync (applies config, whitelists, rules, bans)
	_ = syncs.Now("initial")

	// Bans shared with peer agents, when the config enables it (mesh.go).
	closeMesh := startMesh(cfg, apiClient, webW)

	// Local socket for the WHM and Plesk plugins (panel.go).
	closePanel := func() {}
	if panelEnabled {
		closePanel = startPanelSocket(apiClient, cfg, cpID, syncs.Request)
	}

	intel.SetVersion(version)
	go runIntelUpdater(webW)
	go runFirewallGuard(apiClient)

	// NOTE: Realtime malware watcher is NOT started here.
	// It only starts when malware scanning is enabled via dashboard config.
	// The scheduler's UpdateConfig in syncAndApply handles starting/stopping it.

	// Import existing iptables rules on first startup (into the dashboard)
	if !standalone {
		go importExistingRules(apiClient)
	}

	startCustomerLogins(mailW != nil || ftpW != nil)
	go w.Run()
	if webW != nil {
		go webW.Run()
	}
	if mailW != nil {
		go mailW.Run()
	}
	if dbW != nil {
		go dbW.Run()
	}
	if ftpW != nil {
		go ftpW.Run()
	}

	// Reverb WebSocket listener. Handlers are built once and reused so a
	// client that started without a reverb URL (see reverbEnabled below) can
	// be started later, once the server reports one, without duplicating
	// this block.
	reverbHandlers := ws.Handlers{
		OnBanCreated: func(p ws.BanCreatedPayload) {
			log.Printf("[reverb] ban.created: %s", p.IPAddress)
			if guarded(p.IPAddress, "applying the dashboard's ban of") {
				return
			}
			var expires time.Time
			if p.ExpiresAt != nil {
				expires, _ = parseBanExpiry(*p.ExpiresAt)
			}
			if err := firewall.BanIPUntil(p.IPAddress, expires); err != nil {
				log.Printf("[firewall] error: %v", err)
			}
			meshForget(p.IPAddress) // the dashboard's now: a peer can't lift it
		},
		OnBanRemoved: func(p ws.BanRemovedPayload) {
			log.Printf("[reverb] ban.removed: %s", p.IPAddress)
			if err := firewall.UnbanIP(p.IPAddress); err != nil {
				log.Printf("[firewall] error: %v", err)
			}
			meshForwardUnban(p.IPAddress) // peers lift it too, if it came from here
		},
		OnRuleCreated: func(p ws.RuleCreatedPayload) {
			log.Printf("[reverb] rule.created: id=%d type=%s", p.ID, p.Type)
			r := api.Rule{
				ID:        p.ID,
				Type:      p.Type,
				Protocol:  p.Protocol,
				IPAddress: p.IPAddress,
				IPRange:   p.IPRange,
				Port:      p.Port,
				Status:    p.Status,
			}
			// Kept for a restart before the next sync (synccache.go).
			if applyAndAckRule(apiClient, r) {
				cacheDashboardRule(r)
			}
		},
		OnRuleRemoved: func(p ws.RuleRemovedPayload) {
			log.Printf("[reverb] rule.removed: id=%d", p.ID)
			removeDashboardRule(p.ID)
		},
		OnScanRequested: func(p ws.ScanRequestedPayload) {
			log.Printf("[reverb] scan.requested: scan_id=%d", p.ScanID)
			go runScan(apiClient, p.ScanID)
		},
		OnImportRequested: func(p ws.ImportRequestedPayload) {
			log.Printf("[reverb] import.requested: agent_id=%d", p.AgentID)
			go importExistingRules(apiClient)
		},
		OnSyncRequested: func(p ws.SyncRequestedPayload) {
			log.Printf("[reverb] sync.requested: agent_id=%d", p.AgentID)
			syncs.Request("reverb")
		},
		OnAuditRequested: func(p ws.AuditRequestedPayload) {
			log.Printf("[reverb] audit.requested: audit_id=%d", p.AuditID)
			go runSoftwareAudit(apiClient, p.AuditID)
		},
		OnUpdateRequested: func(p ws.UpdateRequestedPayload) {
			log.Printf("[reverb] update.requested: checking for updates...")
			resp, err := apiClient.Heartbeat(api.HeartbeatRequest{
				Status:    "online",
				Version:   version,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				IPAddress: detectOutboundIP(),
			})
			if err != nil {
				log.Printf("[updater] heartbeat failed: %v", err)
				return
			}
			// Asked for from the dashboard: not held back by the update window.
			if resp.LatestAgentVersion != nil && resp.AgentDownloadBaseURL != nil {
				maybeUpdate(apiClient, *resp.LatestAgentVersion, *resp.AgentDownloadBaseURL, true, reportUpdateEvent)
			}
		},
		OnMalwareScanRequested: func(p ws.MalwareScanRequestedPayload) {
			log.Printf("[reverb] malware_scan.requested: intensity=%s", p.Intensity)
			go runMalwareScan(apiClient, p.Intensity)
		},
		OnMalwareScanCancelled: func() {
			log.Printf("[reverb] malware_scan.cancelled")
			malwareScanCancel.Store(true)
		},
		OnYaraInstallRequested: func(p ws.YaraInstallRequestedPayload) {
			log.Printf("[reverb] yara_install.requested")
			go func() {
				if err := malware.InstallYara(); err != nil {
					if reportErr := apiClient.ReportEvents([]api.EventRequest{{
						Type:       "yara_install_failed",
						Severity:   "warning",
						Details:    map[string]string{"error": err.Error()},
						OccurredAt: time.Now().UTC().Format(time.RFC3339),
					}}); reportErr != nil {
						log.Printf("[yara] failed to report yara_install_failed: %v", reportErr)
					}
					return
				}
				// Re-initialize YARA scanner after install
				yaraScanner = malware.NewYaraScanner()
				if err := apiClient.ReportEvents([]api.EventRequest{{
					Type:       "yara_installed",
					Severity:   "info",
					Details:    map[string]string{"status": "ok"},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}}); err != nil {
					log.Printf("[yara] failed to report yara_installed: %v", err)
				}
			}()
		},
	}

	startReverb := func() {
		if err := checkAuthEndpoint(cfg.ServerURL, cfg.AuthEndpoint); err != nil {
			log.Printf("[reverb] real-time push not started: %v", err)
			return
		}
		wsClient := ws.New(cfg.ReverbURL, cfg.ReverbAppKey, cfg.AuthEndpoint, cfg.AgentToken, cfg.AgentID, reverbHandlers)
		wsClient.SetGate(apiClient.Gate())
		go wsClient.Run()
	}

	reverbEnabled := cfg.ReverbURL != ""
	if standalone {
		reverbEnabled = true // never started: no dashboard
	} else if reverbEnabled {
		startReverb()
	} else {
		log.Println("[reverb] no websocket URL from server — real-time push disabled, relying on heartbeat/sync only (will retry via heartbeat)")
	}

	// Metrics collector
	metricsCollector := monitor.NewMetricsCollector()

	// Container domains behind a reverse proxy (proxysites.go).
	go proxyDomains.Run(context.Background())

	// Heartbeat ticker (includes zombie count + web server info + system metrics)
	// Standalone: none (no dashboard).
	go func() {
		if standalone {
			return
		}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()

		for range ticker.C {
			zReport := monitor.ScanZombies()
			sysMetrics := metricsCollector.Collect()

			var reqAnalyzed uint64
			if webW != nil {
				reqAnalyzed = webW.RequestsAnalyzed()
			}

			var memStats runtime.MemStats
			runtime.ReadMemStats(&memStats)
			eventQueueLen, eventDropped := apiClient.EventQueueStats()
			eventQueue := apiClient.EventQueueInfo()

			listeningRaw := monitor.DetectListeningServices()
			listening := make([]api.ListeningService, len(listeningRaw))
			for i, s := range listeningRaw {
				listening[i] = api.ListeningService{Port: s.Port, Process: s.Process, Proto: s.Proto}
			}

			fwStatus := firewall.FirewallStatus()
			hbReq := api.HeartbeatRequest{
				Status:            "online",
				Version:           version,
				Timestamp:         time.Now().UTC().Format(time.RFC3339),
				IPAddress:         detectOutboundIP(),
				ZombieCount:       zReport.Count,
				WebServer:         wsName,
				WebServerVersion:  wsVersion,
				MonitoredDomains:  heartbeatDomains(monitoredDomains, proxyDomains.Domains()),
				MonitoredLogPaths: logPathsNow(webW, monitoredLogPaths),
				FirewallMode:      fwStatus.Mode,
				BanCapacity:       fwStatus.Capacity,
				ActiveBans:        fwStatus.ActiveBans,
				IPv6Enforced:      firewall.IPv6InForce(),
				KubernetesInfo:    collectK8sInfo(k8sClient),
				YaraInstalled: func() bool {
					if yaraScanner != nil {
						yaraScanner.Recheck()
					}
					return yaraScanner != nil && yaraScanner.IsAvailable()
				}(),
				ModsecActive:        modsecEngine != nil && modsecEngine.IsAvailable(),
				RequestsAnalyzed:    reqAnalyzed,
				WebDetection:        webDetection(webW),
				CSFInstalled:        fwStatus.CSF.Installed,
				CSFVersion:          fwStatus.CSF.Version,
				CSFPortsIn:          fwStatus.CSF.PortsIn,
				CSFPortsOut:         fwStatus.CSF.PortsOut,
				CSFDenyCount:        fwStatus.CSF.DenyCount,
				CSFAllowCount:       fwStatus.CSF.AllowCount,
				ControlPanel:        cpName,
				ControlPanelVersion: cpVersion,
				PanelDomains:        panelDomains,
				PanelPlugin:         panelPlugin(cpID),
				ListeningServices:   listening,
				SSHPorts:            netstate.SSHPorts(),
				WebPorts:            netstate.WebPortsFrom(listeningRaw),
				Runtime: &api.RuntimeStats{
					GoroutineCount: runtime.NumGoroutine(),
					HeapAllocBytes: memStats.HeapAlloc,
					HeapSysBytes:   memStats.HeapSys,
					RSSBytes:       readSelfRSS(),
					UptimeSeconds:  readSystemUptime(startTime),
					EventQueueLen:  eventQueueLen,
					EventDropped:   eventDropped,

					EventSpooled:      eventQueue.OnDisk,
					FIPS:              fipsEnabled(),
					EventSpooledBytes: eventQueue.DiskBytes,
				},
				Metrics: &api.SystemMetrics{
					CPUPercent:    sysMetrics.CPUPercent,
					MemoryTotal:   sysMetrics.MemoryTotal,
					MemoryUsed:    sysMetrics.MemoryUsed,
					MemoryPercent: sysMetrics.MemoryPercent,
					DiskTotal:     sysMetrics.DiskTotal,
					DiskUsed:      sysMetrics.DiskUsed,
					DiskPercent:   sysMetrics.DiskPercent,
					LoadAvg1:      sysMetrics.LoadAvg1,
					LoadAvg5:      sysMetrics.LoadAvg5,
					LoadAvg15:     sysMetrics.LoadAvg15,
					NetBytesIn:    sysMetrics.NetBytesIn,
					NetBytesOut:   sysMetrics.NetBytesOut,
				},
			}

			resp, err := apiClient.Heartbeat(hbReq)
			link.note("heartbeat", err)
			if err != nil {
				// Held back while the dashboard refuses the agent: the
				// refusal was logged once, the backoff decides the next try.
				if !api.IsHeld(err) {
					log.Printf("[heartbeat] error: %v", err)
				}
				continue
			}
			panelLastHeartbeat.Store(time.Now().Unix())

			// Dashboard changes: sync at once when the config version moved,
			// and keep the push channel matching what the dashboard reports.
			syncs.ObserveVersion(resp.ConfigVersion)
			push.Apply(resp.Realtime)

			// Check for agent update
			if resp.LatestAgentVersion != nil && resp.AgentDownloadBaseURL != nil {
				go maybeUpdate(apiClient, *resp.LatestAgentVersion, *resp.AgentDownloadBaseURL, false, reportUpdateEvent)
			}

			// Pick up real-time push once the server reports it, without
			// requiring a manual --force-register on already-registered agents.
			if !reverbEnabled && resp.Reverb != nil && resp.Reverb.URL != "" {
				cfg.ReverbURL = resp.Reverb.URL
				cfg.ReverbAppKey = resp.Reverb.AppKey
				cfg.AuthEndpoint = resp.Reverb.AuthEndpoint
				if err := config.Save(cfg); err != nil {
					log.Printf("[reverb] failed to persist websocket config: %v", err)
				}
				startReverb()
				reverbEnabled = true
				log.Println("[reverb] websocket URL received from server — real-time push enabled")
			}
		}
	}()

	// Zombie process monitor (check every 60s, report events when threshold exceeded)
	go runZombieMonitor(apiClient)

	// Background security monitors (port scan, flood, file integrity)
	go runSecurityMonitors(apiClient)

	// PHP configuration files: dangerous values and changed drop-ins.
	go runPHPWatcher(apiClient)

	// Fallback sync every 5 minutes: the safety net if a push and the
	// heartbeat's config version are both missed.
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		for range ticker.C {
			_ = syncs.Now("periodic")
		}
	}()

	log.Println("Agent running. Press Ctrl+C to stop.")

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down...")
	closePanel()
	closeMesh()
	saveProtectionState()
	dbClientLog.Load().Save()
	ctx, cancel := context.WithTimeout(context.Background(), eventFlushTimeout)
	defer cancel()
	if err := apiClient.CloseEvents(ctx); err != nil {
		depth, _ := apiClient.EventQueueStats()
		log.Printf("[api] shutdown: %d events not delivered: %v", depth, err)
	}
}

// malwareHashLookup asks the dashboard which file hashes are known malware.
func malwareHashLookup(client *api.Client) func([]string) map[string]string {
	return func(hashes []string) map[string]string {
		resp, err := client.LookupMalwareHashes(hashes)
		if err != nil {
			log.Printf("[malware] hash lookup failed: %v", err)
			return nil
		}
		result := make(map[string]string, resp.Found)
		for sha, match := range resp.Matches {
			name := match.Name
			if name == "" {
				name = match.Type
			}
			result[sha] = name
		}
		if resp.Found > 0 {
			log.Printf("[malware] hash lookup: %d/%d matches found", resp.Found, resp.Checked)
		}
		return result
	}
}

// eventFlushTimeout bounds the delivery of the queued events before a restart
// or on shutdown, within the 10 s a container runtime waits by default
// before killing the agent.
const eventFlushTimeout = 5 * time.Second

// onBanSchedule receives the next ban expiry after each sync (zero: none).
var onBanSchedule func(time.Time)

// fetchSync gets the sync: the dashboard's, or the standalone agent's
// local one (standalone.go).
var fetchSync = func(c *api.Client) (*api.SyncResponse, error) { return c.Sync() }

func syncAndApply(client *api.Client, w *watcher.Watcher, webW *watcher.WebWatcher, mailW *watcher.MailWatcher, dbW *watcher.DBWatcher, ftpW *watcher.FTPWatcher, geo *geoip.Lookup, geoBlocker *firewall.GeoBlocker, reportUpdateEvent updater.EventReporter, wsType string) error {
	// Before the request: rules applied or removed meanwhile are newer than
	// what it returns (firewall.ReconcileRules).
	rulesGen := firewall.RulesGeneration()
	sync, err := fetchSync(client)
	if err != nil {
		return err
	}
	// The dashboard answers again: the bans made meanwhile first, so this
	// sync's cleanup spares them (localBansToKeep) and the next one lists
	// them. Standalone: the local sync lists them itself.
	if !standaloneMode.Load() {
		flushLocalBans(client)
	}
	// Switched off after a long refusal: back on before this sync applies.
	enableProtection(client.ReportEvents)

	// Handle suspension: when suspended, stop all active protection but keep heartbeat alive.
	// The agent stays installed — upgrading the plan automatically lifts the suspension.
	panelNoteSync(sync)
	// The panel plugins' entitlement; kept for a restart while the
	// dashboard can't be reached (protstate.go).
	noteSyncedPlan(sync.Config.Plan)
	if sync.Config.Suspended {
		log.Printf("[sync] agent is SUSPENDED (plan server limit exceeded) — disabling all watchers")
		w.SetMonitorMode(true)
		if mailW != nil {
			mailW.SetMonitorMode(true)
		}
		if dbW != nil {
			dbW.SetMonitorMode(true)
		}
		if ftpW != nil {
			ftpW.SetMonitorMode(true)
		}
		if webW != nil {
			webW.SetMonitorMode(true)
		}
		firewall.ClearWebBlocks()
		noteSuspendedSync()
		// Nothing new is dropped while suspended: no raw-table early drop.
		firewall.SetEarlyDrop(false)
		// Still check for agent updates so the agent can be updated while
		// suspended (host settings aren't applied in this state, so read the
		// customer's update choice here).
		// The window first: a heartbeat in between must not see automatic
		// updates on without it.
		applyUpdateWindow(sync.Config.UpdateWindow)
		autoUpdate.Store(autoUpdateChosen(sync.Config.MonitorConfig))
		if sync.AgentUpdate != nil && sync.AgentUpdate.LatestVersion != "" {
			go maybeUpdate(client, sync.AgentUpdate.LatestVersion, sync.AgentUpdate.DownloadBaseURL, agentUpdateImmediate(sync.AgentUpdate), reportUpdateEvent)
		}
		return nil
	}

	// Apply brute force config to watcher
	w.UpdateConfig(watcher.Config{
		Threshold: sync.Config.BFThreshold,
		Window:    time.Duration(sync.Config.BFWindow) * time.Second,
	})

	// Apply monitor mode. The raw-table early drop of bans only while
	// protecting (firewall/raw.go): Learning adds no rule there.
	w.SetMonitorMode(sync.Config.MonitorMode)
	firewall.SetEarlyDrop(!sync.Config.MonitorMode)
	if mailW != nil {
		mailW.SetMonitorMode(sync.Config.MonitorMode)
	}
	if dbW != nil {
		dbW.SetMonitorMode(sync.Config.MonitorMode)
	}
	if ftpW != nil {
		ftpW.SetMonitorMode(sync.Config.MonitorMode)
	}
	// Apply custom log paths for WAF monitoring
	if sync.Config.MonitorConfig != nil && len(sync.Config.MonitorConfig.CustomLogPaths) > 0 {
		watcher.SetCustomLogPaths(sync.Config.MonitorConfig.CustomLogPaths)
	}

	if webW != nil {
		webW.SetMonitorMode(sync.Config.MonitorMode)

		// Apply WAF config from panel
		if sync.Config.WAFConfig != nil {
			log.Printf("[sync] applying WAF config: %d enabled types, %d score weights", len(sync.Config.WAFConfig.EnabledTypes), len(sync.Config.WAFConfig.ScorePoints))
		} else {
			log.Println("[sync] no WAF config — all types enabled by default")
		}
		applyWAFConfig(webW, sync.Config.WAFConfig)
	}

	// SSH patterns defined in the dashboard for this server, checked in
	// addition to the built-in ones (an empty list removes them).
	applyDetectionRules(w, sync.DetectionRules)

	// Apply whitelists
	var wlIPs, wlCIDRs []string
	for _, wl := range sync.Whitelists {
		if wl.IPAddress != nil && *wl.IPAddress != "" {
			wlIPs = append(wlIPs, *wl.IPAddress)
		}
		if wl.IPRange != nil && *wl.IPRange != "" {
			wlCIDRs = append(wlCIDRs, *wl.IPRange)
		}
	}
	dashboardIPs := append([]string{}, wlIPs...)
	// Addresses allowed from a hosting panel (panel.go).
	wlIPs = append(wlIPs, panelAllowedIPs()...)
	w.UpdateWhitelist(wlIPs, wlCIDRs)
	if mailW != nil {
		mailW.UpdateWhitelist(wlIPs, wlCIDRs)
	}
	if dbW != nil {
		dbW.UpdateWhitelist(wlIPs, wlCIDRs)
	}
	if ftpW != nil {
		ftpW.UpdateWhitelist(wlIPs, wlCIDRs)
	}
	if webW != nil {
		webW.UpdateWhitelist(wlIPs, wlCIDRs)
	}

	// Apply geoblocking from config (blocked_countries field)
	blockedCountries := sync.Config.BlockedCountries
	// Fallback: also check rules with country_code for backward compatibility
	for _, r := range sync.Rules {
		if r.CountryCode != nil && *r.CountryCode != "" && r.Type == "block" {
			blockedCountries = append(blockedCountries, *r.CountryCode)
		}
	}
	geo.SetBlocked(blockedCountries)
	// The country database is downloaded only while a country is blocked.
	if geoUpdater != nil {
		geoUpdater.Want(len(blockedCountries) > 0)
	}

	// Whitelisted IPs/CIDRs are exempted from every InfraFence block (bans,
	// threat feeds, geo). This does not open anything in the host firewall.
	firewall.SetAllowList(append(append([]string{}, wlIPs...), wlCIDRs...))

	// Apply proactive country blocks via ipset hash:net (kernel-level, all CIDRs)
	if !sync.Config.MonitorMode {
		geoBlocker.ApplyCountryBlocks(blockedCountries)
		geoMonitorLogged = false
	} else if len(blockedCountries) > 0 && !geoMonitorLogged {
		log.Printf("[geoblock] monitor mode — country blocks not applied at kernel level")
		geoMonitorLogged = true
	}
	// Kept for a restart while the dashboard can't be reached (protstate.go).
	noteSyncedSettings(dashboardIPs, wlCIDRs, blockedCountries, sync.Config.MonitorMode, sync.Config.BFThreshold, sync.Config.BFWindow)

	if sync.Config.MonitorMode {
		firewall.ClearWebBlocks()
		if webW != nil {
			webW.ForgetBotBlocks()
		}
	}

	// Apply bans. Bans lifted from a hosting panel
	// are left out on this server only, for at most 30 days (panelstate.go).
	sync.Bans = panelFilterBans(sync.Bans)
	// Bans already expired here are not applied again (they were lifted
	// locally, see runBanExpiry).
	sync.Bans = unexpiredBans(sync.Bans, time.Now())
	// Never an address with an SSH login in the last 30 days (sshlogins.go),
	// the dashboard's SSH service users' logins excepted.
	applySSHServiceUsers(sync.Config.SSHServiceUsers)
	sync.Bans = guardBans(sync.Bans)
	// Learning suspends the automatic bans: the cleanup below lifts them,
	// and the first sync back in Protection applies those still active.
	manualOnly := false
	if sync.Config.MonitorMode {
		sync.Bans, manualOnly = learningBans(sync.Bans)
	}
	activeBanIPs := make(map[string]bool, len(sync.Bans))
	banIPs := make([]string, 0, len(sync.Bans))
	for _, b := range sync.Bans {
		activeBanIPs[b.IPAddress] = true
		banIPs = append(banIPs, b.IPAddress)
	}
	if !sync.Config.MonitorMode || manualOnly {
		firewall.ApplyBans(banExpiries(sync.Bans))
	}
	// Refused by ModSecurity too (visitors behind a proxy/CDN).
	if modsecEngine != nil {
		modsecIPs := banIPs
		if sync.Config.MonitorMode && !manualOnly {
			modsecIPs = nil
		}
		modsecSetBans(modsecIPs)
	}
	// Lift the next expiring ban on time rather than at the next periodic sync.
	if onBanSchedule != nil {
		next, _ := nextBanExpiry(sync.Bans, time.Now())
		onBanSchedule(next)
	}

	// Threat intel: lists the agent downloads itself (internal/intel) plus any
	// the dashboard sends. Re-applied only when one of its inputs changes.
	applyUpdateWindow(sync.Config.UpdateWindow) // before applyHostSettings turns automatic updates on
	applyHostSettings(sync.Config.MonitorConfig)
	intelState.Lock()
	intelState.monitorMode = sync.Config.MonitorMode
	intelState.whitelist = append(append([]string{}, wlIPs...), wlCIDRs...)
	if len(sync.ThreatFeed) > 0 {
		intelState.dashboardFeed = sync.ThreatFeed
		saveThreatFeedCache(sync.ThreatFeed)
	}
	intelState.Unlock()
	go applyThreatIntel()

	// Build set of IPs managed by user firewall rules (so cleanup doesn't remove them)
	activeRuleIPs := make(map[string]bool)
	for _, r := range sync.Rules {
		if r.IPAddress != nil && *r.IPAddress != "" && r.Type == "block" {
			activeRuleIPs[*r.IPAddress] = true
		}
	}
	// Local bans the dashboard has not listed yet stay (protstate.go).
	for ip := range localBansToKeep(activeBanIPs) {
		activeRuleIPs[ip] = true
	}

	// Remove iptables DROP rules for bans that expired or were removed server-side
	cleaned := firewall.CleanupStaleBans(activeBanIPs, activeRuleIPs)

	// Apply firewall rules that are pending or synced (skip country-only rules)
	rulesApplied := 0
	var rulesInForce []int64
	for _, r := range sync.Rules {
		// Country rules are handled by the geoip check, not iptables
		if r.CountryCode != nil && *r.CountryCode != "" {
			continue
		}
		if r.Status == "pending" || r.Status == "synced" {
			if firewall.RuleRemovedSince(r.ID, rulesGen) {
				continue // deleted from the dashboard since this sync's request
			}
			applyAndAckRule(client, r)
			rulesInForce = append(rulesInForce, r.ID)
			rulesApplied++
		}
	}
	// Rules deleted from the dashboard go even if their rule.removed message
	// was missed: the chain holds exactly the rules listed. Not on a sync
	// that lists no rule at all, which could be a dashboard fault rather
	// than every rule deleted (rule.removed still removes them one by one).
	// Standalone: the local sync lists the policy's blocklist, and an empty
	// one means every entry was removed (keepRulesOnEmptySync).
	if len(sync.Rules) == 0 && keepRulesOnEmptySync() {
		log.Printf("[firewall] sync lists no rules: rules in force kept")
	} else if err := firewall.ReconcileRules(rulesGen, rulesInForce); err != nil {
		log.Printf("[firewall] reconcile rules: %v", err)
	}

	// Apply bot fingerprints to web watcher. When the dashboard supplies none,
	// the list downloaded by runIntelUpdater is used instead.
	dashboardBots.Store(len(sync.BotFingerprints) > 0)
	setBotPolicy(webW, sync.BotPolicy)
	if webW != nil && len(sync.BotFingerprints) > 0 {
		fps := make([]watcher.BotFingerprintInput, len(sync.BotFingerprints))
		for i, fp := range sync.BotFingerprints {
			fps[i] = watcher.BotFingerprintInput{
				Slug:     fp.Slug,
				Name:     fp.Name,
				Pattern:  fp.Pattern,
				IsRegex:  fp.IsRegex,
				Category: fp.Category,
				Action:   fp.Action,
			}
		}
		webW.UpdateBotFingerprints(fps)
	}

	// Apply dynamic WAF rules (virtual patches from panel). Standalone: the
	// rules come from bundles only, and a local sync without any keeps the
	// ones in force (a bundle need not carry them).
	if webW != nil && (len(sync.WafRules) > 0 || !standaloneMode.Load()) {
		rules := make([]watcher.WafRuleInput, len(sync.WafRules))
		for i, r := range sync.WafRules {
			rules[i] = watcher.WafRuleInput{
				ID:       r.ID,
				Category: r.Category,
				Pattern:  r.Pattern,
				Target:   r.Target,
				IsRegex:  r.IsRegex,
				CVE:      r.CVE,
			}
		}
		webW.UpdateWafRules(rules)
	}

	// Web server changes (ModSecurity rules, UA blocking for bots with a
	// "block" action) happen only when allowed — see hostpolicy.go.
	if wsType != "" {
		uaFps := blockedBotUAs()
		for _, fp := range sync.BotFingerprints {
			if fp.Action == "block" {
				uaFps = append(uaFps, webserver.UAFingerprint{Pattern: fp.Pattern, IsRegex: fp.IsRegex})
			}
		}
		// Virtual patches right after: they need the ModSecurity setup.
		go func(vps []api.VirtualPatchRequest, monitorMode bool) {
			refused := applyWebserverChanges(client, wsType, uaFps)
			if webW != nil {
				webW.SetBotsRefusedByWebServer(refused)
			}
			if len(vps) > 0 {
				applyVirtualPatches(client, wsType, monitorMode, vps)
			}
		}(sync.VirtualPatches, sync.Config.MonitorMode)
	} else if len(sync.VirtualPatches) > 0 {
		go applyVirtualPatches(client, wsType, sync.Config.MonitorMode, sync.VirtualPatches)
	}
	// Quarantined files to put back — see vpatch.go.
	if len(sync.QuarantineRestores) > 0 {
		go restoreQuarantinedFiles(client, append([]string(nil), malwareCustomPaths...), sync.QuarantineRestores)
	}
	// Trust badge verification files — see trust.go.
	applyTrustTokens(client, sync.TrustTokens)

	// Apply dynamic malware signatures from backend
	applyMalwareSignatures(sync.MalwareSignatures)

	// Install YARA if requested via dashboard (sync-based, no WebSocket needed)
	if sync.YaraInstallRequested && (yaraScanner == nil || !yaraScanner.IsAvailable()) {
		log.Printf("[yara] install requested via sync — installing...")
		go func() {
			if err := malware.InstallYara(); err != nil {
				log.Printf("[yara] install failed: %v", err)
				if reportErr := client.ReportEvents([]api.EventRequest{{
					Type:       "yara_install_failed",
					Severity:   "warning",
					Details:    map[string]string{"error": err.Error()},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}}); reportErr != nil {
					log.Printf("[yara] failed to report yara_install_failed: %v", reportErr)
				}
				return
			}
			yaraScanner = malware.NewYaraScanner()
			log.Printf("[yara] installed successfully")
			if err := client.ReportEvents([]api.EventRequest{{
				Type:       "yara_installed",
				Severity:   "info",
				Details:    map[string]string{"status": "ok"},
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
			}}); err != nil {
				log.Printf("[yara] failed to report yara_installed: %v", err)
			}
		}()
	} else if sync.YaraInstallRequested {
		// Already installed: still acknowledge, or the dashboard's request
		// flag (cleared on yara_installed) stays set forever.
		log.Printf("[yara] install requested but already available — acknowledging")
		if err := client.ReportEvents([]api.EventRequest{{
			Type:       "yara_installed",
			Severity:   "info",
			Details:    map[string]string{"status": "already_installed"},
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[yara] failed to report yara_installed: %v", err)
		}
	}

	// Apply YARA rules from backend
	if sync.YaraRules != nil && yaraScanner != nil && yaraScanner.IsAvailable() {
		if err := yaraScanner.UpdateRules(sync.YaraRules.Rules); err != nil {
			log.Printf("[yara] failed to update rules: %v", err)
		} else {
			yaraScanner.SaveRulesCache(malware.YaraRulesSync{
				Rules:   sync.YaraRules.Rules,
				Version: sync.YaraRules.Version,
			})
		}
	}

	// Process quarantine requests from dashboard
	if len(sync.QuarantinePending) > 0 {
		webRoots := malware.DetectWebRoots(malwareCustomPaths)
		for _, filePath := range sync.QuarantinePending {
			log.Printf("[quarantine] processing request: %s", filePath)
			target, err := malware.ValidateQuarantinePath(filePath, webRoots)
			if err != nil {
				err = fmt.Errorf("refused: %w", err)
			} else {
				_, err = malware.QuarantineFile(target)
			}
			if err != nil {
				log.Printf("[quarantine] failed to quarantine %s: %v", filePath, err)
				if reportErr := client.ReportEvents([]api.EventRequest{{
					Type:       "quarantine_failed",
					Severity:   "warning",
					Details:    map[string]string{"file": filePath, "error": err.Error()},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}}); reportErr != nil {
					log.Printf("[quarantine] failed to report quarantine_failed for %s: %v", filePath, reportErr)
				}
			} else {
				log.Printf("[quarantine] moved %s to quarantine", filePath)
				if err := client.ReportEvents([]api.EventRequest{{
					Type:       "quarantine_completed",
					Severity:   "info",
					Details:    map[string]string{"file": filePath},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}}); err != nil {
					log.Printf("[quarantine] failed to report quarantine_completed for %s: %v", filePath, err)
				}
			}
		}
	}

	// Apply malware scan schedule config + realtime watcher
	if sync.Config.MalwareScanConfig != nil {
		applyMalwareScanConfig(sync.Config.MalwareScanConfig)
	}

	// Apply malware allowlist (user-ignored findings)
	applyMalwareAllowlist(sync.MalwareAllowlist)

	// What a restart while the dashboard can't be reached needs and
	// protstate.go doesn't keep (synccache.go).
	saveSyncCache(sync)

	log.Printf("[sync] applied %d bans, cleaned %d expired, %d/%d rules, %d whitelists, %d geoblock countries, %d bot fingerprints",
		len(sync.Bans), cleaned, rulesApplied, len(sync.Rules), len(sync.Whitelists), len(blockedCountries), len(sync.BotFingerprints))

	// Run malware scan if requested via dashboard (sync-based fallback for when WebSocket is unreachable)
	if sync.MalwareScanRequested {
		log.Printf("[malware] scan requested via sync — starting...")
		go runMalwareScan(client, "medium")
	}
	if sync.HardeningScanRequested {
		go runScan(client, 0)
	}
	if sync.SoftwareAuditRequested {
		go runSoftwareAudit(client, 0)
	}
	if len(sync.HardeningFixes) > 0 {
		go applyHardeningFixes(client, sync.HardeningFixes)
	}
	if len(sync.PackageUpdates) > 0 {
		go applyPackageUpdates(client, sync.PackageUpdates)
	}
	// Ports closed and egress blocked from the dashboard (fwactions.go).
	// Problems the dashboard resolved, for the panel plugins (resolution.go).
	panelNoteResolutions(sync.SyncResolutions())
	applyFirewallState(sync.FirewallState, sync.FirewallActions, sync.Config.MonitorMode)
	if len(sync.FirewallActions) > 0 {
		go applyFirewallActions(client, sync.FirewallActions)
	}

	// Apply CSF port actions if requested from dashboard
	if len(sync.CSFPortActions) > 0 && firewall.HasCSF() {
		for _, action := range sync.CSFPortActions {
			log.Printf("[csf] port action: %s port %d %s", action.Action, action.Port, action.Direction)
			err := firewall.CSFPortAction(action.Port, action.Direction, action.Action, sync.Config.MonitorMode)
			if errors.Is(err, firewall.ErrCSFMonitorMode) {
				// Report only: what would have changed.
				log.Printf("[csf] monitor mode: port action not applied")
				client.ReportEvents([]api.EventRequest{{
					Type:       "csf_port_skipped",
					Severity:   "info",
					Details:    map[string]string{"port": fmt.Sprintf("%d", action.Port), "direction": action.Direction, "action": action.Action, "reason": "monitor_mode"},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}})
			} else if err != nil {
				log.Printf("[csf] port action failed: %v", err)
				client.ReportEvents([]api.EventRequest{{
					Type:       "csf_port_error",
					Severity:   "warning",
					Details:    map[string]string{"port": fmt.Sprintf("%d", action.Port), "direction": action.Direction, "action": action.Action, "error": err.Error()},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}})
			} else {
				client.ReportEvents([]api.EventRequest{{
					Type:       "csf_port_changed",
					Severity:   "info",
					Details:    map[string]string{"port": fmt.Sprintf("%d", action.Port), "direction": action.Direction, "action": action.Action},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}})
			}
		}
	}

	// Session tracking — activate/deactivate per panel config or env override
	sigmaEnabled, sigmaMinLevel := false, ""
	if sync.Config.SigmaConfig != nil {
		sigmaEnabled = sync.Config.SigmaConfig.Enabled
		sigmaMinLevel = sync.Config.SigmaConfig.MinLevel
	}

	if os.Getenv("SESSION_ENABLED") == "true" && sessionTracker != nil {
		sessionTracker.UpdateConfig(session.Config{Enabled: true, SigmaEnabled: sigmaEnabled, SigmaMinLevel: sigmaMinLevel})
		if !sessionTracker.IsRunning() {
			go sessionTracker.Run()
			log.Printf("[session] tracker started via SESSION_ENABLED env (monitor-only)")
		}
	} else if sessionTracker != nil {
		if sync.Config.SessionConfig != nil && sync.Config.SessionConfig.Enabled {
			sessionTracker.UpdateConfig(session.Config{Enabled: true, SigmaEnabled: sigmaEnabled, SigmaMinLevel: sigmaMinLevel})
			if !sessionTracker.IsRunning() {
				go sessionTracker.Run()
				log.Printf("[session] tracker started (monitor-only, per-server activation)")
			}
		} else {
			sessionTracker.UpdateConfig(session.Config{Enabled: false, SigmaEnabled: sigmaEnabled, SigmaMinLevel: sigmaMinLevel})
		}
	}

	// Check for agent update from sync response
	if sync.AgentUpdate != nil && sync.AgentUpdate.LatestVersion != "" {
		go maybeUpdate(client, sync.AgentUpdate.LatestVersion, sync.AgentUpdate.DownloadBaseURL, agentUpdateImmediate(sync.AgentUpdate), reportUpdateEvent)
	}

	// Panel changes the dashboard could not be told about yet.
	if panelOutboxLen() > 0 {
		go panelFlushOutbox()
	}

	return nil
}

// importExistingRules reads current iptables INPUT rules and sends them to the server.
func importExistingRules(client *api.Client) {
	rules, err := firewall.ListRules()
	if err != nil {
		log.Printf("[import] failed to list iptables rules: %v", err)
		return
	}

	if len(rules) == 0 {
		log.Printf("[import] no manageable iptables rules found")
		return
	}

	imported := make([]api.ImportedRule, len(rules))
	for i, r := range rules {
		imported[i] = api.ImportedRule{
			RawRule:  r.RawRule,
			Type:     r.Type,
			Protocol: r.Protocol,
			Source:   r.Source,
			Port:     r.Port,
		}
	}

	resp, err := client.ImportRules(api.ImportRulesRequest{Rules: imported})
	if err != nil {
		log.Printf("[import] failed to send rules to server: %v", err)
		return
	}

	log.Printf("[import] complete — imported=%d, skipped=%d, total=%d", resp.Imported, resp.Skipped, resp.Total)
}

// applyAndAckRule applies a single firewall rule and sends the ack back to
// the server; true when the rule was applied.
func applyAndAckRule(client *api.Client, r api.Rule) bool {
	spec := firewall.RuleSpec{
		Type:      r.Type,
		Protocol:  r.Protocol,
		IPAddress: r.IPAddress,
		IPRange:   r.IPRange,
		Port:      r.Port,
	}

	if err := firewall.ApplyRuleID(r.ID, spec); err != nil {
		log.Printf("[firewall] failed to apply rule %d: %v", r.ID, err)
		if standaloneMode.Load() {
			return false // no dashboard to tell
		}
		errMsg := err.Error()
		if ackErr := client.AckRule(r.ID, api.RuleAckRequest{
			Status:       "failed",
			ErrorMessage: &errMsg,
		}); ackErr != nil {
			log.Printf("[api] failed to ack rule %d: %v", r.ID, ackErr)
		}
		return false
	}

	if standaloneMode.Load() {
		return true
	}
	if err := client.AckRule(r.ID, api.RuleAckRequest{Status: "applied"}); err != nil {
		log.Printf("[api] failed to ack rule %d: %v", r.ID, err)
	}
	return true
}

// removeDashboardRule removes a rule deleted from the dashboard from the
// firewall at once, and from the sync cache so a restart does not bring it
// back.
func removeDashboardRule(id int64) {
	uncacheDashboardRule(id)
	had, err := firewall.RemoveRuleID(id)
	switch {
	case err != nil:
		log.Printf("[firewall] failed to remove rule %d: %v", id, err)
	case !had:
		log.Printf("[firewall] rule %d was not applied here: nothing to remove", id)
	}
}

// osInfo holds OS detection result.
type osInfo struct {
	name    string
	version string
}

func detectOS() osInfo {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return osInfo{name: "linux", version: "unknown"}
	}

	info := osInfo{}
	for _, line := range splitLines(string(data)) {
		if len(line) < 3 {
			continue
		}
		parts := splitKeyValue(line)
		if len(parts) != 2 {
			continue
		}
		val := trimQuotes(parts[1])
		switch parts[0] {
		case "ID":
			info.name = val
		case "VERSION_ID":
			info.version = val
		}
	}

	if info.name == "" {
		info.name = "linux"
	}

	return info
}

func collectK8sInfo(c *kubernetes.Client) interface{} {
	if c == nil {
		return nil
	}
	return c.CollectInfo()
}

func detectOutboundIP() string {
	if ip := os.Getenv("AGENT_IP"); ip != "" {
		return ip
	}

	// Try UDP dial to detect the preferred outbound IP (no actual traffic sent)
	conn, err := net.DialTimeout("udp", "1.1.1.1:80", 2*time.Second)
	if err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && !addr.IP.IsUnspecified() {
			return addr.IP.String()
		}
	}

	// Fallback: iterate network interfaces
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
					return ipNet.IP.String()
				}
			}
		}
	}

	return "0.0.0.0"
}

// readSelfRSS returns the agent's own resident set size in bytes, parsed
// from /proc/self/status. Returns 0 (omitted from the heartbeat) if unreadable.
func readSelfRSS() uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

// readSystemUptime returns how long this server (not the agent process) has
// been up, in seconds, parsed from /proc/uptime. Deliberately independent of
// the agent's own process lifetime — an agent restart (routine, happens on
// every update) must not reset what the dashboard shows as server uptime.
// Falls back to the agent's own process uptime (via startTime) if unreadable.
func readSystemUptime(startTime time.Time) int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return int64(time.Since(startTime).Seconds())
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return int64(time.Since(startTime).Seconds())
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return int64(time.Since(startTime).Seconds())
	}
	return int64(seconds)
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i, c := range s {
		if c == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func splitKeyValue(s string) []string {
	for i, c := range s {
		if c == '=' {
			return []string{s[:i], s[i+1:]}
		}
	}
	return []string{s}
}

func trimQuotes(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// detectWebServerInfo detects the installed web server and its version.
// Runs once at startup — executes "nginx -v" or "apache2 -v" a single time.
func detectWebServerInfo() (name, version string) {
	// LiteSpeed first: the Enterprise edition keeps Apache's httpd binary for
	// its configuration, so finding httpd doesn't mean Apache serves the sites.
	if ls := preflight.DetectLiteSpeed(); ls.Running {
		return ls.Name(), ls.Version
	}

	// Try Nginx
	if path, err := exec.LookPath("nginx"); err == nil && path != "" {
		out, err := exec.Command("nginx", "-v").CombinedOutput()
		if err == nil {
			// nginx -v outputs to stderr: "nginx version: nginx/1.24.0"
			s := strings.TrimSpace(string(out))
			if idx := strings.Index(s, "nginx/"); idx >= 0 {
				version = strings.Fields(s[idx+6:])[0]
			}
			return "nginx", version
		}
	}

	// Try Apache (Debian/Ubuntu)
	if path, err := exec.LookPath("apache2"); err == nil && path != "" {
		out, err := exec.Command("apache2", "-v").CombinedOutput()
		if err == nil {
			return "apache", parseApacheVersion(string(out))
		}
	}

	// Try Apache (RHEL/CentOS)
	if path, err := exec.LookPath("httpd"); err == nil && path != "" {
		out, err := exec.Command("httpd", "-v").CombinedOutput()
		if err == nil {
			return "apache", parseApacheVersion(string(out))
		}
	}

	return "", ""
}

// parseApacheVersion extracts version from "Server version: Apache/2.4.57 (Debian)"
func parseApacheVersion(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if idx := strings.Index(line, "Apache/"); idx >= 0 {
			rest := line[idx+7:]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				return strings.TrimRight(fields[0], " ")
			}
		}
	}
	return ""
}

// detectControlPanel returns the hosting panel's id (for panel-specific
// logic such as collectPanelDomains), its display name and version. Same
// detection as the preflight scan, so the dashboard and the host policy
// always agree.
func detectControlPanel() (id, name, version string) {
	p := preflight.DetectPanel()
	if p.Found() {
		log.Printf("[panel] %s %s detected", p.Name, p.Version)
	}
	return p.ID, p.Name, p.Version
}

// collectPanelDomains lists all domains managed by the hosting panel.
// Used to detect domains not covered by WAF monitoring.
func collectPanelDomains(panel string) []string {
	var domains []string

	switch panel {
	case "plesk":
		out, err := exec.Command("plesk", "bin", "domain", "--list").Output()
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			d := strings.TrimSpace(line)
			if d != "" {
				domains = append(domains, d)
			}
		}
	case "cpanel":
		// Fallback: read /etc/trueuserdomains
		data, err := os.ReadFile("/etc/trueuserdomains")
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) >= 1 {
				d := strings.TrimSpace(parts[0])
				if d != "" {
					domains = append(domains, d)
				}
			}
		}
	case "directadmin":
		entries, err := os.ReadDir("/usr/local/directadmin/data/users")
		if err != nil {
			return nil
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			data, err := os.ReadFile(fmt.Sprintf("/usr/local/directadmin/data/users/%s/domains.list", e.Name()))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				d := strings.TrimSpace(line)
				if d != "" {
					domains = append(domains, d)
				}
			}
		}
	}

	if len(domains) > 0 {
		sort.Strings(domains)
		log.Printf("[panel] found %d domains from %s", len(domains), panel)
	}
	return domains
}

// runZombieMonitor periodically scans for zombie processes and reports events when threshold is exceeded.
func runZombieMonitor(client *api.Client) {
	const threshold = 5 // report event when zombies exceed this
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	lastReported := 0

	for range ticker.C {
		report := monitor.ScanZombies()

		if report.Count <= threshold {
			lastReported = 0
			continue
		}

		// Avoid spamming: only report again if count changed significantly (>= 5 more)
		if lastReported > 0 && report.Count-lastReported < 5 {
			continue
		}

		severity := report.Severity()
		parents := strings.Join(report.TopParents(3), "; ")

		log.Printf("[monitor] zombie processes detected: %d (severity=%s, parents: %s)", report.Count, severity, parents)

		events := []api.EventRequest{{
			Type:       "zombie_processes",
			Severity:   severity,
			Details:    map[string]string{"count": fmt.Sprintf("%d", report.Count), "parents": parents},
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}

		if err := client.ReportEvents(events); err != nil {
			log.Printf("[monitor] failed to report zombie event: %v", err)
		}

		lastReported = report.Count
	}
}

// ── Security Monitors (port scan, flood, file integrity, egress, DNS) ────────
//
// Execution frequency:
//   Port scan + Flood + Egress + DNS: every 60s (time-sensitive, lightweight kernel reads)
//   File integrity:                   every 30 min (changes are persistent, no rush)
//
// Reporting strategy (reduce API noise):
//   Detections > 0 → report immediately (events + monitor run)
//   Health check    → every 5 min, one combined report for all 5 monitors
//   No "0 detections" spam — only report when something happens or on health tick

func runSecurityMonitors(client *api.Client) {
	portScan := monitor.NewPortScanDetector()
	flood := monitor.NewFloodDetector()
	integrity := monitor.NewIntegrityDetector()
	egress := monitor.NewEgressDetector(threatFeedIndex)
	egress.Destinations = egressDestinations.Load()
	dns := monitor.NewDNSDetector(threatFeedIndex)
	dns.SkipResolverChecks = dnsInspector.Running

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	// Each monitor runs in its own goroutine with a deadline (see
	// boundedMonitor): one stuck on a read (a hung mount, a file a user
	// controls) never holds up the others.
	// A scan that returns after its deadline still has its events
	// reported (the integrity monitor has already taken the changes into
	// its baseline).
	late := func(monitorType string) func(monitor.ScanResult) {
		return func(r monitor.ScanResult) {
			if len(r.Events) > 0 {
				reportScanResult(client, monitorType, r)
			}
		}
	}
	psRun := newBoundedMonitor("port_scan", 30*time.Second, late("port_scan"))
	flRun := newBoundedMonitor("flood", 30*time.Second, late("flood"))
	egRun := newBoundedMonitor("egress", 30*time.Second, late("egress_threat_match"))
	dnsRun := newBoundedMonitor("dns", 30*time.Second, late("dns_watch"))
	fiRun := newBoundedMonitor("integrity", 5*time.Minute, late("integrity_change"))

	// Establish file integrity baseline immediately
	if _, ok := fiRun.run(integrity.Scan); ok {
		log.Println("[monitor] file integrity baseline established")
	}

	// Track latest results for health check reporting
	var lastPS, lastFL, lastFI, lastEG, lastDNS monitor.ScanResult
	tick := 0

	for range ticker.C {
		tick++

		// Port scan + flood + egress + DNS: every 60s
		// The packet-level watcher replaces the connection-table check
		// where it runs (it sees attempts on closed ports too).
		if !portScanWatcher.Running() {
			if r, ok := psRun.run(portScan.Scan); ok {
				lastPS = r
				if len(lastPS.Events) > 0 {
					reportScanResult(client, "port_scan", lastPS)
				}
			}
		}

		if r, ok := flRun.run(flood.Scan); ok {
			lastFL = r
			if len(lastFL.Events) > 0 {
				reportScanResult(client, "flood", lastFL)
			}
		}

		if r, ok := egRun.run(egress.Scan); ok {
			lastEG = r
			if len(lastEG.Events) > 0 {
				reportScanResult(client, "egress_threat_match", lastEG)
			}
		}

		if r, ok := dnsRun.run(dns.Scan); ok {
			lastDNS = r
			if len(lastDNS.Events) > 0 {
				reportScanResult(client, "dns_watch", lastDNS)
			}
		}

		// File integrity: every 30 min (tick 1800 at 60s interval)
		if tick%30 == 0 {
			if r, ok := fiRun.run(integrity.Scan); ok {
				lastFI = r
				if len(lastFI.Events) > 0 {
					reportScanResult(client, "integrity_change", lastFI)
				}
			}
		}

		// Health check: every 5 min — report latest summary for all 5 monitors
		// so the panel knows monitors are active (no "no scan runs" message)
		if tick%5 == 0 {
			reportHealthCheck(client, "port_scan", lastPS)
			reportHealthCheck(client, "flood", lastFL)
			reportHealthCheck(client, "integrity_change", lastFI)
			reportHealthCheck(client, "egress_threat_match", lastEG)
			reportHealthCheck(client, "dns_watch", lastDNS)
		}
	}
}

// boundedMonitor runs one monitor's scans, one at a time, each in its own
// goroutine with a deadline. A scan past its deadline is left to finish
// (or to stay stuck) on its own: the loop goes on with the other monitors,
// and this one is skipped until the scan returns. A panic in a scan is
// logged, not fatal.
type boundedMonitor struct {
	name    string
	timeout time.Duration
	late    func(monitor.ScanResult) // the result of a scan past its deadline
	busy    atomic.Bool
	// mu hands a result over either to run's caller or, once timedOut is
	// set, to late: never lost between the two.
	mu       sync.Mutex
	timedOut bool
}

func newBoundedMonitor(name string, timeout time.Duration, late func(monitor.ScanResult)) *boundedMonitor {
	return &boundedMonitor{name: name, timeout: timeout, late: late}
}

func (m *boundedMonitor) run(scan func() monitor.ScanResult) (monitor.ScanResult, bool) {
	if !m.busy.CompareAndSwap(false, true) {
		return monitor.ScanResult{}, false
	}
	done := make(chan monitor.ScanResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[monitor] %s scan failed: %v", m.name, r)
				m.mu.Lock()
				m.timedOut = false
				m.mu.Unlock()
			}
			m.busy.Store(false)
			close(done)
		}()
		r := scan()
		m.mu.Lock()
		if m.timedOut {
			m.timedOut = false
			m.mu.Unlock()
			log.Printf("[monitor] %s scan finished, back on schedule", m.name)
			if m.late != nil {
				m.late(r)
			}
			return
		}
		done <- r
		m.mu.Unlock()
	}()
	timer := time.NewTimer(m.timeout)
	defer timer.Stop()
	select {
	case r, ok := <-done:
		return r, ok
	case <-timer.C:
		m.mu.Lock()
		select {
		case r, ok := <-done: // finished just as the deadline passed
			m.mu.Unlock()
			return r, ok
		default:
			m.timedOut = true
		}
		m.mu.Unlock()
		log.Printf("[monitor] %s scan still running after %s: skipped until it returns, the other monitors go on", m.name, m.timeout)
		return monitor.ScanResult{}, false
	}
}

// reportScanResult sends events + monitor run when detections occur.
func reportScanResult(client *api.Client, monitorType string, result monitor.ScanResult) {
	if len(result.Events) > 0 {
		if err := client.ReportEvents(result.Events); err != nil {
			log.Printf("[monitor] failed to report %s events: %v", monitorType, err)
		}
	}

	if standaloneMode.Load() {
		return // monitor runs are for the dashboard
	}
	req := api.MonitorRunRequest{
		Monitor:    monitorType,
		Detections: len(result.Events),
		Summary:    result.Summary,
		RanAt:      time.Now().UTC().Format(time.RFC3339),
	}
	if err := client.ReportMonitorRun(req); err != nil {
		log.Printf("[monitor] failed to report %s run: %v", monitorType, err)
	}
}

// reportHealthCheck sends a summary monitor run (0 detections) so the panel
// knows the monitor is active. Called every 5 min, much less noisy than every 60s.
func reportHealthCheck(client *api.Client, monitorType string, result monitor.ScanResult) {
	if standaloneMode.Load() {
		return
	}
	req := api.MonitorRunRequest{
		Monitor:    monitorType,
		Detections: 0,
		Summary:    result.Summary,
		RanAt:      time.Now().UTC().Format(time.RFC3339),
	}
	if err := client.ReportMonitorRun(req); err != nil {
		log.Printf("[monitor] failed to report %s health: %v", monitorType, err)
	}
}

// ── Threat Feed ──────────────────────────────────────────────────────────────

// threatFeedCache keeps the dashboard's threat feed (0600, replaced
// atomically); its modification time is the list's age.
var threatFeedCache = "/etc/infrafence/threat_feed.json"

func saveThreatFeedCache(entries []api.ThreatEntry) {
	if len(entries) == 0 {
		return // never an empty list over a good copy
	}
	if err := writeFileAtomic(threatFeedCache, entries); err != nil {
		log.Printf("[threat-feed] failed to save cache: %v", err)
	}
}

func loadThreatFeedCache() []api.ThreatEntry {
	data, err := os.ReadFile(threatFeedCache)
	if err != nil {
		return nil
	}
	var entries []api.ThreatEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		log.Printf("[threat-feed] failed to parse cache: %v", err)
		return nil
	}
	return entries
}

var intelState struct {
	sync.Mutex
	monitorMode   bool
	blockInbound  bool // dashboard setting; off = threat feeds are detection-only
	whitelist     []string
	dashboardFeed []api.ThreatEntry
	downloaded    []api.ThreatEntry
	appliedKey    string
}

var dashboardBots atomic.Bool

// applyThreatIntel updates the egress/DNS lookup index and the inbound
// blocklist from the downloaded and dashboard feeds. Inbound blocking needs
// ipset (thousands of entries don't fit as individual iptables rules) and is
// off in monitor mode; detection works either way.
func applyThreatIntel() {
	intelState.Lock()
	defer intelState.Unlock()

	all := append(append([]api.ThreatEntry{}, intelState.downloaded...), intelState.dashboardFeed...)
	key := fmt.Sprintf("%d|%d|%v|%v|%s|%d", len(intelState.downloaded), len(intelState.dashboardFeed),
		intelState.monitorMode, intelState.blockInbound, strings.Join(intelState.whitelist, ","), sshLoginGen.Load())
	if key == intelState.appliedKey {
		return
	}
	intelState.appliedKey = key

	threatFeedIndex.Update(all)
	if intelState.monitorMode || !intelState.blockInbound {
		firewall.ClearThreatSet()
		why := "inbound blocking is off in dashboard settings"
		if intelState.monitorMode {
			why = "monitor mode"
		}
		log.Printf("[threat-feed] %d entries loaded for egress/DNS detection (%s)", len(all), why)
		return
	}
	var nets []string
	for _, e := range all {
		if e.IP != nil && *e.IP != "" {
			nets = append(nets, *e.IP)
		} else if e.CIDR != nil && *e.CIDR != "" {
			nets = append(nets, *e.CIDR)
		}
	}
	// Entries covering an address with an SSH login are left out too.
	keep := append(append([]string{}, intelState.whitelist...), sshLoginExempt()...)
	applied, skipped, err := firewall.ApplyThreatSet(nets, keep)
	switch {
	case errors.Is(err, firewall.ErrDisabled):
		log.Printf("[threat-feed] %d entries loaded for egress/DNS detection; protection is switched off", len(all))
	case errors.Is(err, firewall.ErrNoIpset):
		log.Printf("[threat-feed] %d entries loaded for egress/DNS detection; inbound blocking needs ipset (not installed)", len(all))
	case err != nil:
		log.Printf("[threat-feed] inbound blocklist update failed: %v", err)
	default:
		log.Printf("[threat-feed] %d entries: %d blocked inbound, %d skipped (protected/whitelisted/too broad)", len(all), applied, skipped)
	}
}

// The downloaded lists are refreshed daily; past these ages the status
// shows them stale and the log says so daily (they stay in use).
const (
	threatFeedsStaleAfter = 3 * 24 * time.Hour
	botListStaleAfter     = 7 * 24 * time.Hour
	yaraRulesStaleAfter   = 30 * 24 * time.Hour
)

// runIntelUpdater keeps the downloaded threat feeds and bot fingerprints
// current: loaded from cache at startup, re-downloaded once a day.
func runIntelUpdater(webW *watcher.WebWatcher) {
	if cached := loadThreatFeedCache(); len(cached) > 0 {
		log.Printf("[threat-feed] %d entries of the dashboard's feed loaded from %s", len(cached), threatFeedCache)
		intelState.Lock()
		if len(intelState.dashboardFeed) == 0 {
			intelState.dashboardFeed = cached
		}
		intelState.Unlock()
	}
	feeds, feedsAt := intel.LoadCache[api.ThreatEntry]("threat_feeds.json")
	bots, botsAt := intel.LoadCache[watcher.BotFingerprintInput]("bot_fingerprints.json")
	// Ages for the status file and the stale warnings: a list only ever
	// leaves use for a newer one, never for its age (localstatus.go).
	noteList("threat_feeds", len(feeds), feedsAt, threatFeedsStaleAfter)
	noteList("bot_fingerprints", len(bots), botsAt, botListStaleAfter)
	if len(feeds) > 0 {
		log.Printf("[threat-feed] %d downloaded entries loaded from the cache (fetched %s)", len(feeds), feedsAt.UTC().Format(time.RFC3339))
	}
	intelState.Lock()
	intelState.downloaded = feeds
	intelState.Unlock()
	applyThreatIntel()
	setDownloadedBots(webW, bots)
	if !slices.ContainsFunc(bots, func(b watcher.BotFingerprintInput) bool { return b.Category == intel.AIAssistant }) {
		botsAt = time.Time{} // cached by an agent older than 1.0.48: download it now
	}
	if standaloneMode.Load() {
		// Standalone: the lists come from bundles only (loaded above at
		// start; an import restarts the agent).
		return
	}
	// The last list refused only for its change, and how many days in a row.
	refusedKey, refusedDays := "", 0

	for {
		if time.Since(feedsAt) >= intel.RefreshInterval {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			entries, errs := intel.FetchThreatFeeds(ctx)
			cancel()
			for _, err := range errs {
				log.Printf("[threat-feed] download: %v", err)
			}
			if len(entries) > 0 {
				feedsAt = time.Now()
				if err := intel.SaveCache("threat_feeds.json", entries); err != nil {
					log.Printf("[threat-feed] cache: %v", err)
				}
				noteList("threat_feeds", len(entries), feedsAt, threatFeedsStaleAfter)
				intelState.Lock()
				intelState.downloaded = entries
				intelState.Unlock()
				applyThreatIntel()
			} else if len(errs) > 0 {
				// The cached entries stay in use, however old.
				noteListFailure("threat_feeds", "threat-feed", errs[0])
			}
		}
		if time.Since(botsAt) >= intel.RefreshInterval {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			fps, err := intel.FetchBotFingerprints(ctx)
			cancel()
			if err == nil {
				err = intel.CheckBotUpdate(bots, fps)
				if errors.Is(err, intel.ErrBotChange) {
					if key := intel.BotListKey(fps); key == refusedKey {
						refusedDays++
					} else {
						refusedKey, refusedDays = key, 1
					}
					if refusedDays >= intel.BotRefusalsToAccept {
						log.Printf("[bots] the same bot list was downloaded %d days in a row: taken despite its change (%v)", refusedDays, err)
						err = nil
					}
				}
			}
			if err == nil {
				refusedKey, refusedDays = "", 0
			}
			if errors.Is(err, intel.ErrListRefused) {
				// The list in use stays; the next attempt is a day later.
				botsAt = time.Now()
			}
			if err != nil {
				log.Printf("[bots] download: %v (the list in use is kept)", err)
				noteListFailure("bot_fingerprints", "bots", err)
			} else {
				bots = fps
				botsAt = time.Now()
				noteList("bot_fingerprints", len(fps), botsAt, botListStaleAfter)
				if err := intel.SaveCache("bot_fingerprints.json", fps); err != nil {
					log.Printf("[bots] cache: %v", err)
				}
				setDownloadedBots(webW, fps)
			}
		}
		time.Sleep(time.Hour)
	}
}

// runMalwareScan detects web roots, runs malware signature scanning and framework checks.
func runMalwareScan(client *api.Client, intensityStr string) {
	runMalwareScanOf(client, intensityStr, nil)
}

// runMalwareScanOf scans the given web roots, or every detected one when
// roots is nil (a scan of one document root comes from the panel).
func runMalwareScanOf(client *api.Client, intensityStr string, roots []malware.WebRoot) {
	if !malwareScanRunning.CompareAndSwap(false, true) {
		log.Printf("[malware] scan already running, skipping duplicate request")
		return
	}
	defer malwareScanRunning.Store(false)
	malwareScan(client, intensityStr, roots)
}

// malwareScan runs the scan; the caller holds the malwareScanRunning slot.
func malwareScan(client *api.Client, intensityStr string, roots []malware.WebRoot) {
	malwareScanCancel.Store(false)
	log.Printf("[malware] starting scan (intensity=%s)", intensityStr)

	// One id for every event, chunk and the completion of this scan: the
	// dashboard keeps it as one row, and can tell an abandoned one by its
	// last update.
	scanID := newMalwareScanID()
	startDetails := map[string]string{"intensity": intensityStr, "scan_id": scanID}
	if roots != nil {
		// One document root, asked from the hosting panel: not the whole
		// server's scan.
		startDetails["scope"] = "panel"
	}
	if err := client.ReportEvents([]api.EventRequest{{
		Type:       "malware_scan_started",
		Severity:   "info",
		Details:    startDetails,
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
	}}); err != nil {
		log.Printf("[malware] failed to report malware_scan_started: %v", err)
	}

	intensity := malware.IntensityMedium
	switch intensityStr {
	case "low":
		intensity = malware.IntensityLow
	case "high":
		intensity = malware.IntensityHigh
	}

	webRoots := roots
	if webRoots == nil {
		webRoots = malware.DetectWebRoots(malwareCustomPaths)
	}

	// Report discovered web roots so the dashboard can show scan progress
	if len(webRoots) > 0 {
		rootPaths := make([]string, len(webRoots))
		for i, r := range webRoots {
			rootPaths[i] = r.Path
		}
		if err := client.ReportEvents([]api.EventRequest{{
			Type:     "malware_scan_progress",
			Severity: "info",
			Details: map[string]string{
				"stage":      "detecting_roots",
				"roots":      fmt.Sprintf("%d", len(webRoots)),
				"root_paths": strings.Join(rootPaths, ", "),
				"scan_id":    scanID,
			},
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[malware] failed to report malware_scan_progress (detecting_roots): %v", err)
		}
	}

	if len(webRoots) == 0 {
		log.Printf("[malware] no web roots found — skipping scan")
		if err := client.ReportEvents([]api.EventRequest{{
			Type:       "malware_scan_completed",
			Severity:   "info",
			Details:    map[string]string{"result": "no_web_roots", "scan_id": scanID},
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[malware] failed to report malware_scan_completed (no_web_roots): %v", err)
		}
		return
	}

	scanner := malwareScanner
	if scanner == nil {
		scanner = malware.New()
	}
	if malwareAllowList != nil {
		scanner.AllowList = malwareAllowList
	}

	scanStart := time.Now()
	deadline := scanStart.Add(malwareScanMaxDuration())
	status := "completed"
	stopWatch := watchMalwareScan(client, scanner, scanID, deadline)
	defer stopWatch()
	if _, err := client.SubmitMalwareScanChunk(api.MalwareScanChunkRequest{
		ScanID: scanID, Stage: "started", RootsTotal: len(webRoots),
	}); err != nil {
		log.Printf("[malware] failed to announce scan %s: %v", scanID, err)
	}
	rootsScanned, cutShort := 0, false
	var totalFiles, totalSkipped int64
	var allFindings []malware.Finding
	var allFwFindings []malware.FrameworkFinding
	var wpInventories []api.WpSite

	// Scan each root individually and submit results incrementally
	for i, root := range webRoots {
		if !malwareScanCancel.Load() && time.Now().After(deadline) {
			status = "timed_out"
			log.Printf("[malware] scan %s reached its time limit (%s) after %d/%d roots", scanID, malwareScanMaxDuration(), i, len(webRoots))
			break
		}
		if malwareScanCancel.Load() {
			log.Printf("[malware] scan cancelled by user after %d/%d roots", i, len(webRoots))
			stopWatch()
			if err := client.CompleteMalwareScan(api.MalwareScanCompleteRequest{
				ScanID: scanID, Status: "cancelled", DurationSeconds: time.Since(scanStart).Seconds(),
				FilesScanned: totalFiles, RootsScanned: i, RootsTotal: len(webRoots),
			}); err != nil {
				log.Printf("[malware] failed to complete cancelled scan: %v", err)
			}
			if err := client.ReportEvents([]api.EventRequest{{
				Type: "malware_scan_completed", Severity: "info",
				Details: map[string]string{
					"result":        "cancelled",
					"files_scanned": fmt.Sprintf("%d", totalFiles),
					"web_roots":     fmt.Sprintf("%d/%d", i, len(webRoots)),
					"scan_id":       scanID,
				},
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
			}}); err != nil {
				log.Printf("[malware] failed to report malware_scan_completed (cancelled): %v", err)
			}
			return
		}
		log.Printf("[malware] scanning root %d/%d: %s", i+1, len(webRoots), root.Path)

		// Scan this single root
		rootResult, err := scanner.ScanWebRoots([]malware.WebRoot{root}, intensity)
		if err != nil {
			log.Printf("[malware] error scanning %s: %v", root.Path, err)
			continue
		}
		if malwareScanCancel.Load() || time.Now().After(deadline) {
			// Stopped in the middle of this root: what it found so far is
			// still sent, then the scan ends.
			log.Printf("[malware] %s stopped before its end", root.Path)
			cutShort = true
		}
		for _, why := range rootResult.RootsSkipped {
			reportEvent(client, "malware_root_skipped", "warning", map[string]string{"web_root": root.Path, "reason": why})
		}

		// YARA scan for this root
		if yaraScanner != nil && yaraScanner.IsAvailable() {
			for _, f := range yaraScanner.ScanDirectory(root.Path, root.Domain) {
				rootResult.Findings = append(rootResult.Findings, f)
			}
		}

		// A strict scan (from the hosting panel) reads nothing but the files
		// under the root: no database check, framework checks or inventory,
		// which read configuration files the account could point anywhere.
		var rootFwFindings []malware.FrameworkFinding
		if !root.Strict {
			// WordPress DB check for this root
			for _, f := range malware.CheckWordPressDatabase(root) {
				rootResult.Findings = append(rootResult.Findings, f)
			}

			// Framework checks for this root
			rootFwFindings = malware.CheckFramework(root)
			allFwFindings = append(allFwFindings, rootFwFindings...)
		}

		// CMS plugin/theme/extension inventory (a strict root has no
		// framework detected, so none)
		var inv *malware.WpInventory
		if root.Framework.Name == "wordpress" {
			inv = malware.ReadWpInventory(root.Path, root.Domain, root.Framework.Version)
		} else if root.Framework.Name == "joomla" {
			inv = malware.ReadJoomlaInventory(root.Path, root.Domain, root.Framework.Version)
		}
		if inv != nil {
			comps := make([]api.WpComponent, 0, len(inv.Components))
			for _, c := range inv.Components {
				comps = append(comps, api.WpComponent{Slug: c.Slug, Name: c.Name, Version: c.Version, Type: c.Type, IsActive: c.IsActive})
			}
			wpInventories = append(wpInventories, api.WpSite{WebRoot: inv.WebRoot, Domain: inv.Domain, WpVersion: inv.WpVersion, Components: comps})
		}

		// Filter findings (the dashboard's scan exclusions apply to YARA and
		// the framework checks too)
		rootResult.Findings = excludeFindings(scanner, rootResult.Findings)
		rootFwFindings = excludeFrameworkFindings(scanner, rootFwFindings)
		var chunkFindings []api.MalwareScanFinding
		for _, f := range rootResult.Findings {
			if f.SignatureID == "ROOTKIT_EXEC_IN_TMP" {
				continue
			}
			chunkFindings = append(chunkFindings, api.MalwareScanFinding{
				FilePath: f.FilePath, SignatureID: f.SignatureID, Name: f.Name,
				Severity: f.Severity, Type: f.Type, MatchLine: f.MatchLine,
				MatchText: f.MatchText, Domain: f.Domain, Framework: f.Framework,
				FileSHA256:      malware.FileSHA256(f.FilePath),
				RuleDescription: f.RuleDescription, RuleAuthor: f.RuleAuthor,
				RuleReference: f.RuleReference, RuleSource: f.RuleSource, RuleLicense: f.RuleLicense,
			})
		}
		allFindings = append(allFindings, rootResult.Findings...)

		var chunkFwFindings []api.MalwareFrameworkIssue
		for _, ff := range rootFwFindings {
			chunkFwFindings = append(chunkFwFindings, api.MalwareFrameworkIssue{
				CheckID: ff.CheckID, Title: ff.Title, Severity: ff.Severity,
				Description: ff.Description, FilePath: ff.FilePath, Domain: ff.Domain, Framework: ff.Framework,
			})
		}

		reportFindingsLocally(client, scanID, root.Path, chunkFindings, chunkFwFindings)

		// Submit this root's results as a chunk
		resp, err := client.SubmitMalwareScanChunk(api.MalwareScanChunkRequest{
			ScanID: scanID, RootsTotal: len(webRoots),
			WebRoot: api.MalwareScanWebRoot{
				Path: root.Path, Domain: root.Domain,
				FrameworkName: root.Framework.Name, FrameworkVersion: root.Framework.Version,
			},
			Findings:          chunkFindings,
			FrameworkFindings: chunkFwFindings,
			FilesScanned:      rootResult.FilesScanned,
			FilesSkipped:      rootResult.FilesSkipped,
		})
		if err != nil {
			log.Printf("[malware] failed to submit chunk for %s: %v", root.Path, err)
		} else {
			log.Printf("[malware] chunk %d/%d submitted (scan_id=%s, roots=%d)", i+1, len(webRoots), scanID, resp.RootsReceived)
		}

		rootsScanned = i + 1
		totalFiles += rootResult.FilesScanned
		totalSkipped += rootResult.FilesSkipped

		// Report progress
		pct := (i + 1) * 100 / len(webRoots)
		if err := client.ReportEvents([]api.EventRequest{{
			Type: "malware_scan_progress", Severity: "info",
			Details: map[string]string{
				"stage": "scanning_files", "percent": fmt.Sprintf("%d", pct),
				"current_root": root.Path, "files_scanned": fmt.Sprintf("%d", totalFiles),
				"scan_id": scanID,
			},
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		}}); err != nil {
			log.Printf("[malware] failed to report malware_scan_progress (scanning_files): %v", err)
		}
	}

	// System-wide checks (not per-root) and the server's security score:
	// not for a scan of one document root from the panel, whose partial
	// results must not replace the server's score.
	var score *api.MalwareSecurityScore
	if status == "completed" && cutShort {
		if malwareScanCancel.Load() {
			// Cancelled while the last root was scanned.
			stopWatch()
			if err := client.CompleteMalwareScan(api.MalwareScanCompleteRequest{
				ScanID: scanID, Status: "cancelled", DurationSeconds: time.Since(scanStart).Seconds(),
				FilesScanned: totalFiles, RootsScanned: rootsScanned, RootsTotal: len(webRoots),
			}); err != nil {
				log.Printf("[malware] failed to complete cancelled scan: %v", err)
			}
			reportEvent(client, "malware_scan_completed", "info", map[string]string{
				"result": "cancelled", "files_scanned": fmt.Sprintf("%d", totalFiles),
				"web_roots": fmt.Sprintf("%d/%d", rootsScanned, len(webRoots)), "scan_id": scanID,
			})
			return
		}
		status = "timed_out" // the time limit stopped the last root
	}
	if roots == nil && status == "completed" {
		procFindings := malware.CheckMaliciousProcesses()
		allFindings = append(allFindings, procFindings...)
		sysResult := malware.CheckSystemIntegrity()
		allFindings = append(allFindings, sysResult.ModifiedBinaries...)
		allFindings = append(allFindings, sysResult.RootkitIndicators...)
		if standaloneMode.Load() {
			var sysFindings []api.MalwareScanFinding
			for _, f := range append(append(append([]malware.Finding{}, procFindings...), sysResult.ModifiedBinaries...), sysResult.RootkitIndicators...) {
				sysFindings = append(sysFindings, api.MalwareScanFinding{FilePath: f.FilePath, SignatureID: f.SignatureID, Name: f.Name, Severity: f.Severity, Type: f.Type})
			}
			reportFindingsLocally(client, scanID, "", sysFindings, nil)
		}

		// Calculate final score
		secScore := malware.CalculateScore(allFindings, allFwFindings)
		log.Printf("[malware] security score: %d/100 (grade %s)", secScore.Score, secScore.Grade)
		score = &api.MalwareSecurityScore{
			Score: secScore.Score, Grade: secScore.Grade,
			MalwareDeductions: secScore.MalwareDeductions, FrameworkDeductions: secScore.FrameworkDeductions,
			CredentialDeductions: secScore.CredentialDeductions, IntegrityDeductions: secScore.IntegrityDeductions,
		}
	}

	// Complete the scan. Always sent: it carries the security score (only
	// for a whole scan that reached its end: a partial one must not replace
	// the server's score).
	duration := time.Since(scanStart)
	stopWatch()
	if err := client.CompleteMalwareScan(api.MalwareScanCompleteRequest{
		ScanID:          scanID,
		Status:          status,
		DurationSeconds: duration.Seconds(),
		FilesScanned:    totalFiles,
		RootsScanned:    rootsScanned,
		RootsTotal:      len(webRoots),
		SecurityScore:   score,
	}); err != nil {
		log.Printf("[malware] failed to complete scan: %v", err)
	}

	// Report WordPress inventory if collected
	if len(wpInventories) > 0 {
		if err := client.ReportWpInventory(api.WpInventoryRequest{WpSites: wpInventories}); err != nil {
			log.Printf("[malware] failed to report WP inventory: %v", err)
		} else {
			totalPlugins := 0
			for _, s := range wpInventories {
				for _, c := range s.Components {
					if c.Type == "plugin" {
						totalPlugins++
					}
				}
			}
			log.Printf("[malware] reported WP inventory: %d sites, %d plugins", len(wpInventories), totalPlugins)
		}
	}

	panelNoteScanFindings(allFindings)
	malwareCount := 0
	for _, f := range allFindings {
		if f.SignatureID != "ROOTKIT_EXEC_IN_TMP" {
			malwareCount++
		}
	}
	log.Printf("[malware] scan complete — %d files scanned, %d malware findings, %d framework issues in %s",
		totalFiles, malwareCount, len(allFwFindings), duration.Round(time.Second))

	completedDetails := map[string]string{
		"files_scanned": fmt.Sprintf("%d", totalFiles), "malware_findings": fmt.Sprintf("%d", malwareCount),
		"framework_findings": fmt.Sprintf("%d", len(allFwFindings)), "web_roots": fmt.Sprintf("%d", len(webRoots)),
		"duration_seconds": fmt.Sprintf("%.1f", duration.Seconds()), "scan_id": scanID,
	}
	if status == "timed_out" {
		completedDetails["result"] = "timed_out"
		completedDetails["web_roots"] = fmt.Sprintf("%d/%d", rootsScanned, len(webRoots))
	}
	if err := client.ReportEvents([]api.EventRequest{{
		Type: "malware_scan_completed", Severity: "info",
		Details:    completedDetails,
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
	}}); err != nil {
		log.Printf("[malware] failed to report malware_scan_completed: %v", err)
	}
}

// runYaraRulesUpdater keeps the YARA Forge rule set current: checked hourly
// while none is installed (e.g. right after YARA gets installed), otherwise
// once a day. YARA Forge publishes weekly, so most daily checks are no-ops.
func runYaraRulesUpdater(client *api.Client) {
	time.Sleep(2 * time.Minute)
	var lastCheck time.Time
	for {
		ys := yaraScanner
		if ys != nil && ys.IsAvailable() && (!ys.HasRules() || time.Since(lastCheck) >= 24*time.Hour) {
			lastCheck = time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			version, count, changed, err := ys.ForgeUpdate(ctx)
			cancel()
			if err == nil {
				touchList("yara_rules", count, time.Now(), yaraRulesStaleAfter)
			}
			switch {
			case err != nil:
				log.Printf("[yara] rules update failed: %v", err)
				noteListFailure("yara_rules", "yara", err)
			case changed:
				log.Printf("[yara] installed YARA Forge rules %s (%d web rules)", version, count)
				if err := client.ReportEvents([]api.EventRequest{{
					Type:       "yara_rules_updated",
					Severity:   "info",
					Details:    map[string]string{"version": version, "rules": fmt.Sprintf("%d", count), "source": "YARA Forge"},
					OccurredAt: time.Now().UTC().Format(time.RFC3339),
				}}); err != nil {
					log.Printf("[yara] failed to report yara_rules_updated: %v", err)
				}
			}
		}
		time.Sleep(time.Hour)
	}
}

func modsecurityRemove() error { return modsecurity.New().Remove() }

// banAndReport bans ip at the firewall and reports the ban to the dashboard
// once. Watchers forget their recent bans after a while, so an IP could be
// reported again and again while it was still banned, and every report adds
// a ban row. An IP the agent already bans (its own detection or an active
// dashboard ban) is no longer reported; once its ban expires and is cleaned
// up, a new detection is reported as a new ban (which drives escalation).
func banAndReport(client *api.Client, source, ip, reason string, count int) {
	banAndReportFor(client, source, ip, reason, count, 0)
}

// banAndReportFor is banAndReport with the ban's own duration (http_flood's
// escalation): the firewall ban and the reported ban end after d. With
// d = 0 the ban lasts localBanFor here and the dashboard picks its expiry.
// An exit many users share (Cloudflare WARP...) is banned for a short,
// slowly growing time, reported with its expiry (sharedexit.go).
func banAndReportFor(client *api.Client, source, ip, reason string, count int, d time.Duration) {
	if protectionDisabled() {
		return // switched off after a long refusal (refusal.go)
	}
	if panelAllowed(ip) {
		log.Printf("[%s] %s is allowed from the hosting panel — not banned (%s)", source, ip, reason)
		return
	}
	if guarded(ip, "banning") {
		return // an SSH login in the last 30 days (sshlogins.go)
	}
	// A peer's ban (mesh.go) was checked without side effects: its reason
	// must not strike or end a customer's protection here.
	if source != "mesh" && customerSpare(ip, reason) != nil {
		return // a recent customer login (customerlogins.go)
	}
	if cdn := watcher.CDNProvider(ip); cdn != "" && source == "webwatcher" {
		// A CDN edge relays many visitors' requests (internal/watcher):
		// banning it would cut every site off for them.
		log.Printf("[%s] %s is a %s edge address — not banned (%s)", source, ip, cdn, reason)
		return
	}
	capped, tookStep, shared := sharedExitBanFor(source, ip, reason, d, time.Now(), firewall.IsBanned)
	if shared {
		d = capped // reported with its expiry: the dashboard does not escalate it
	}
	until, expiresAt := time.Now().Add(localBanFor), (*string)(nil)
	if d > 0 {
		until = time.Now().Add(d)
		exp := until.UTC().Format(time.RFC3339)
		expiresAt = &exp
	}
	added, err := firewall.BanIPOnceUntil(ip, until)
	if !added && source != "mesh" {
		// Detected here too: no longer a peer's to lift (mesh.go).
		meshForget(ip)
	}
	if !added {
		if err != nil {
			log.Printf("[%s] not banning %s: %v", source, ip, err)
		} else {
			log.Printf("[%s] %s already banned (%s) — not reported again", source, ip, reason)
		}
		return
	}
	tookStep()
	log.Printf("[%s] banning %s: %s (count=%d)", source, ip, reason, count)
	meshForwardBan(source, ip, reason, until, shared) // to the peer agents (mesh.go)
	panelNoteLocalBan(ip, reason)
	if err != nil {
		log.Printf("[firewall] error: %v", err)
	}
	// Kept until the dashboard lists it: reported now or, when it can't be
	// reached or refuses the agent, at the next successful sync.
	noteLocalBanUntil(ip, reason, count, expiresAt)
	if err := reportBan(client, api.BanRequest{
		IPAddress: ip,
		Reason:    reason,
		BanCount:  count,
		ExpiresAt: expiresAt,
	}); err != nil {
		if !api.IsHeld(err) {
			log.Printf("[api] failed to report ban (reported at the next sync): %v", err)
		}
		return
	}
	noteBanReported(ip)
}

// webDetection is the heartbeat's web_detection: the access logs read, or
// why web attack detection is off.
func webDetection(webW *watcher.WebWatcher) any {
	if webW == nil {
		return nil
	}
	return webW.Detection()
}

// logPathsNow: the logs the web watcher reads now (a log found by its hot
// reload included), else those found at start.
func logPathsNow(webW *watcher.WebWatcher, atStart []string) []string {
	if webW != nil {
		if paths := webW.ActivePaths(); len(paths) > 0 {
			return paths
		}
	}
	return atStart
}
