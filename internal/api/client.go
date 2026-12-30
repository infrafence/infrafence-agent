package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/infrafence/infrafence-agent/internal/backoff"
)

type Client struct {
	baseURL    string
	token      string
	userAgent  string
	httpClient *http.Client
	// longClient has no overall timeout (large uploads); both share transport.
	longClient *http.Client
	transport  *http.Transport
	// lastRecycle (unix nanoseconds) is when idle connections were last
	// dropped; see recycleConns.
	lastRecycle atomic.Int64

	// events queues events and sends them in batches (events.go).
	events *eventSender

	// eventObserver, if set, is called for every event passed to ReportEvents,
	// when it is reported (not when it is delivered).
	// Used for local cross-detector correlation (e.g. Sigma session scoring)
	// without coupling every call site to that logic. Set once at startup,
	// before any producer goroutines are launched — not synchronized.
	eventObserver func(EventRequest)

	// eventEnricher, if set, may complete each event before it is sent
	// (source address, country). Set once at startup, like eventObserver.
	eventEnricher func(*EventRequest)

	// peers holds every address a connection to the dashboard reached (the
	// agent must never block its egress to them).
	peersMu sync.Mutex
	peers   map[string]bool

	// gate holds every request back after the dashboard refused the agent
	// (401, 403), with backoff; see internal/backoff.
	gate *backoff.Gate

	// standalone: no dashboard (SetStandalone); nothing is ever sent.
	standalone atomic.Bool
}

// ErrStandalone is why nothing reaches a dashboard from a standalone agent.
var ErrStandalone = errors.New("standalone agent: no dashboard")

// standaloneWait is the retry delay the standalone error asks for (the
// event queue waits it, at most eventRetryAfterMax, between local no-ops).
const standaloneWait = time.Hour

// SetStandalone makes the client refuse every request without touching the
// network (a standalone agent has no dashboard): each one fails at once
// with a held error (IsHeld, IsStandalone), so the callers that already
// stay quiet while the dashboard refuses the agent stay quiet, and the
// events stay in the queue and the journal (bounded as always). Call once
// at startup, before any request.
func (c *Client) SetStandalone() { c.standalone.Store(true) }

// IsStandalone reports an error of a standalone client (SetStandalone).
func IsStandalone(err error) bool {
	var se *statusError
	return errors.Is(err, ErrStandalone) || errors.As(err, &se) && se.standalone
}

func standaloneErr() *statusError {
	return &statusError{held: true, standalone: true, retryAfter: standaloneWait}
}

// Kept-alive connections pin the dashboard's address: with a request every
// few seconds a connection never goes idle, so the agent would keep talking to
// the old server after the dashboard moves (DNS change) — on 2026-10-09 the
// demo agent got "503 no available server" from the old proxy until it was
// restarted. Idle connections are therefore dropped every connMaxAge, after
// connIdleTimeout of inactivity, and right after a network error or a
// 502/503/504, so the next request dials again and re-resolves the name.
var (
	connMaxAge      = 5 * time.Minute
	connIdleTimeout = 30 * time.Second
)

func New(baseURL, token string) *Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.IdleConnTimeout = connIdleTimeout
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	var c *Client
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c.standalone.Load() {
			return nil, ErrStandalone // the last guard: no connection at all
		}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				c.notePeer(a.IP)
			}
		}
		return conn, err
	}
	c = &Client{
		baseURL:   baseURL,
		token:     token,
		userAgent: "InfraFenceAgent/1.0",
		httpClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: t,
		},
		longClient: &http.Client{Transport: t},
		transport:  t,
		gate:       backoff.New(),
	}
	c.events = newEventSender(c.sendEvents, realClock{})
	c.events.standalone = c.standalone.Load
	go c.events.run()
	c.lastRecycle.Store(time.Now().UnixNano())
	return c
}

// maxPeers bounds the remembered dashboard addresses.
const maxPeers = 256

func (c *Client) notePeer(ip net.IP) {
	c.peersMu.Lock()
	defer c.peersMu.Unlock()
	if c.peers == nil {
		c.peers = map[string]bool{}
	}
	if len(c.peers) < maxPeers {
		c.peers[ip.String()] = true
	}
}

// PeerIPs returns every address a connection to the dashboard (or the proxy
// in front of it) reached since the agent started.
func (c *Client) PeerIPs() []string {
	c.peersMu.Lock()
	defer c.peersMu.Unlock()
	out := make([]string, 0, len(c.peers))
	for ip := range c.peers {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// Gate is the refusal backoff shared by every request to the dashboard; the
// websocket client waits on it too.
func (c *Client) Gate() *backoff.Gate { return c.gate }

// do sends req, first dropping idle connections older than connMaxAge, and
// drops them again after a failure that may mean the server moved. While
// the dashboard refuses the agent (401, 403) nothing is sent until the
// backoff ends: the request fails at once with a held error (IsHeld).
func (c *Client) do(hc *http.Client, req *http.Request) (*http.Response, error) {
	if c.standalone.Load() {
		return nil, standaloneErr()
	}
	if wait := c.gate.Wait(); wait > 0 {
		code, _ := c.gate.State()
		return nil, &statusError{code: code, held: true, retryAfter: wait}
	}
	if now := time.Now().UnixNano(); now-c.lastRecycle.Load() >= int64(connMaxAge) {
		c.recycleConns(now)
	}
	resp, err := hc.Do(req)
	if err != nil {
		c.recycleConns(time.Now().UnixNano())
		if req.Context().Err() == nil {
			c.gate.Unreachable()
		}
		return nil, err
	}
	if resp.StatusCode >= 500 {
		c.gate.Unreachable() // the dashboard is down, not refusing
	}
	switch {
	case resp.StatusCode < 400:
		c.gate.OK()
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden && gatedPath(req.URL.Path):
		// The body says why (403 {"error":"suspended"}); it is put back for
		// the caller's error.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		c.gate.Refused(resp.StatusCode, body)
	case resp.StatusCode == http.StatusBadGateway, resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusGatewayTimeout:
		c.recycleConns(time.Now().UnixNano())
	}
	return resp, nil
}

// gatedPath: a 403 on these refuses the agent itself; on another endpoint
// it may only refuse that feature (plan limits) and starts no backoff. A
// 401 always does: the token is the same for every endpoint.
func gatedPath(p string) bool {
	switch p {
	case "/api/v1/agent/heartbeat", "/api/v1/agent/sync", "/api/v1/agent/events", "/api/v1/agent/bans":
		return true
	}
	return false
}

// IsRejected reports whether the dashboard answered err's request with a
// refusal of that request alone (4xx other than 401, 403, 408 and 429):
// sending it again would not change it.
func IsRejected(err error) bool {
	var se *statusError
	if !errors.As(err, &se) || se.held || se.code < 400 || se.code >= 500 {
		return false
	}
	switch se.code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return true
}

// statusErr is newStatusError plus, for a refusal, the backoff it started.
func (c *Client) statusErr(resp *http.Response) error {
	e := newStatusError(resp)
	if backoff.Refusal(e.code) && c.gate.Wait() > 0 {
		e.retryAfter = max(e.retryAfter, c.gate.Wait())
	}
	return e
}

// recycleConns closes the idle connections: the next request dials again,
// resolving the dashboard's name afresh. Requests in flight are not affected.
func (c *Client) recycleConns(now int64) {
	c.lastRecycle.Store(now)
	c.transport.CloseIdleConnections()
}

// EventQueueStats returns how many events wait for delivery in memory and
// how many were dropped (queue or journal full) since the start.
func (c *Client) EventQueueStats() (depth int, dropped uint64) {
	depth = c.events.depth()
	c.events.mu.Lock()
	defer c.events.mu.Unlock()
	return depth, c.events.droppedTotal
}

// EventQueueInfo describes the event queue, in memory and on disk.
type EventQueueInfo struct {
	Queued int // in memory, including the batch being sent
	// OnDisk and DiskBytes: the events in the journal and the bytes it
	// takes; DiskLimit the most it may take now (zero: no journal).
	OnDisk    int
	DiskBytes int64
	DiskLimit int64
	// Oldest is when the oldest event waiting was queued (zero: none).
	Oldest time.Time
	// Dropped and Merged count the events dropped and the attack events
	// merged into others since the start.
	Dropped uint64
	Merged  uint64
}

// EventQueueInfo returns the state of the event queue (for status and the
// heartbeat).
func (c *Client) EventQueueInfo() EventQueueInfo {
	s := c.events
	info := EventQueueInfo{Queued: s.depth()}
	s.mu.Lock()
	info.Dropped, info.Merged = s.droppedTotal, s.mergedTotal
	if len(s.queue) > 0 {
		info.Oldest = s.queue[0].at
	}
	j := s.journal
	s.mu.Unlock()
	if j != nil {
		st := j.stats()
		info.OnDisk, info.DiskBytes, info.DiskLimit = st.records, st.bytes, st.limit
		if !st.oldest.IsZero() && (info.Oldest.IsZero() || st.oldest.Before(info.Oldest)) {
			info.Oldest = st.oldest
		}
	}
	return info
}

// FlushEvents sends the queued events now and waits until they are
// delivered, a send fails or ctx ends (before a restart).
func (c *Client) FlushEvents(ctx context.Context) error {
	return c.events.Flush(ctx)
}

// CloseEvents flushes the queued events within ctx and stops delivery
// (shutdown).
func (c *Client) CloseEvents(ctx context.Context) error {
	return c.events.Close(ctx)
}

// SetEventSpool sets where the events not delivered are kept: the journal
// (journal.go) in the directory event-journal next to path, which keeps them
// across outages and restarts; path itself only when the journal is not
// available, for the urgent events at shutdown. The events a previous run
// kept are sent, path's once (an older agent wrote it too), unless another
// agent or dashboard left them (spoolowner.go: agentID is this agent's id).
// Call once at startup.
func (c *Client) SetEventSpool(path string, agentID int64) {
	dir := filepath.Join(filepath.Dir(path), eventJournalDir)
	owner := c.Owner(agentID)
	checkJournalOwner(dir, path, owner)
	j, err := openJournal(dir, eventJournalMaxBytes)
	if err != nil {
		log.Printf("[api] event journal %s not available, undelivered events wait in memory: %v", dir, err)
		j = nil
	} else if err := writeJournalOwner(dir, owner); err != nil {
		log.Printf("[api] event journal %s: owner not recorded: %v", dir, err)
	}
	c.events.mu.Lock()
	c.events.spoolPath = path
	c.events.journal = j
	c.events.mu.Unlock()
	if j != nil {
		if st := j.stats(); st.records > 0 {
			log.Printf("[api] %d events not delivered by an earlier run (%d MB in %s): sending them", st.records, (st.bytes+1<<20-1)>>20, dir)
			c.events.poke()
		}
	}
	events, err := readSpool(path)
	if err != nil {
		log.Printf("[api] %s ignored: %v", path, err)
		return
	}
	if len(events) > 0 {
		log.Printf("[api] %d events not delivered at the last shutdown: sending them now", len(events))
		_ = c.events.add(events)
	}
}

// SetVersion updates the User-Agent string with the actual agent version.
func (c *Client) SetVersion(version string) {
	c.userAgent = "InfraFenceAgent/" + version
}

// SetEventObserver registers a callback invoked for every event reported via
// ReportEvents, regardless of whether the HTTP send to the server succeeds.
// Call once at startup before any producer goroutines are launched.
func (c *Client) SetEventObserver(fn func(EventRequest)) {
	c.eventObserver = fn
}

// SetEventEnricher registers a callback that may complete every event
// before it is sent. Call once at startup, before any producer starts.
func (c *Client) SetEventEnricher(fn func(*EventRequest)) {
	c.eventEnricher = fn
}

// RegisterRequest holds the data sent during agent registration.
type RegisterRequest struct {
	InstallToken string `json:"install_token"`
	Name         string `json:"name"`
	Hostname     string `json:"hostname"`
	IPAddress    string `json:"ip_address"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	Version      string `json:"version"`
	// Set by the appliance (OPNsense) and router builds only; the server agent
	// leaves them empty, so its register body is unchanged. Kind: "opnsense" or
	// "router"; Mode: the mode picked at install ("protect" or "monitor"; an
	// older dashboard ignores it and the token's mode applies).
	Kind         string    `json:"kind,omitempty"`
	Mode         string    `json:"mode,omitempty"`
	Platform     *Platform `json:"platform,omitempty"`
	Board        string    `json:"board,omitempty"`
	Arch         string    `json:"arch,omitempty"`
	Capabilities []string  `json:"capabilities,omitempty"`
}

// Platform describes an appliance (register and heartbeat).
type Platform struct {
	Product string `json:"product,omitempty"` // "OPNsense"
	Version string `json:"version,omitempty"` // "26.7.1"
	Kernel  string `json:"kernel,omitempty"`  // "14.3-RELEASE-p4"
	Arch    string `json:"arch,omitempty"`    // amd64, arm64
	ABI     string `json:"abi,omitempty"`
}

// ReverbConfig holds the WebSocket connection details for real-time push.
// The server may not have this configured yet, in which case URL is empty
// and the agent falls back to heartbeat/sync polling.
type ReverbConfig struct {
	URL          string `json:"url"`
	AppKey       string `json:"app_key"`
	AuthEndpoint string `json:"auth_endpoint"`
}

// RegisterResponse is what the server returns after registration.
type RegisterResponse struct {
	Token string `json:"token"`
	Agent struct {
		ID int64 `json:"id"`
	} `json:"agent"`
	Reverb ReverbConfig `json:"reverb"`
}

// SystemMetrics holds server performance data.
type SystemMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryTotal   uint64  `json:"memory_total"`
	MemoryUsed    uint64  `json:"memory_used"`
	MemoryPercent float64 `json:"memory_percent"`
	DiskTotal     uint64  `json:"disk_total"`
	DiskUsed      uint64  `json:"disk_used"`
	DiskPercent   float64 `json:"disk_percent"`
	LoadAvg1      float64 `json:"load_avg_1"`
	LoadAvg5      float64 `json:"load_avg_5"`
	LoadAvg15     float64 `json:"load_avg_15"`
	NetBytesIn    uint64  `json:"net_bytes_in"`
	NetBytesOut   uint64  `json:"net_bytes_out"`
}

// HeartbeatRequest is sent every 60s.
type HeartbeatRequest struct {
	Status              string             `json:"status"`
	Version             string             `json:"version"`
	Timestamp           string             `json:"timestamp"`
	IPAddress           string             `json:"ip_address,omitempty"`
	ZombieCount         int                `json:"zombie_count"`
	WebServer           string             `json:"web_server,omitempty"`
	WebServerVersion    string             `json:"web_server_version,omitempty"`
	Metrics             *SystemMetrics     `json:"metrics,omitempty"`
	MonitoredDomains    []any              `json:"monitored_domains,omitempty"` // names, and ProxyDomain objects
	MonitoredLogPaths   []string           `json:"monitored_log_paths,omitempty"`
	FirewallMode        string             `json:"firewall_mode,omitempty"`
	BanCapacity         int                `json:"ban_capacity,omitempty"`
	ActiveBans          int                `json:"active_bans,omitempty"`
	IPv6Enforced        bool               `json:"ipv6_enforced"` // always sent: false is told apart from an agent before 1.0.49
	KubernetesInfo      interface{}        `json:"kubernetes_info,omitempty"`
	YaraInstalled       bool               `json:"yara_installed,omitempty"`
	ModsecActive        bool               `json:"modsec_active,omitempty"`
	RequestsAnalyzed    uint64             `json:"requests_analyzed,omitempty"`
	ListeningServices   []ListeningService `json:"listening_services,omitempty"`
	Runtime             *RuntimeStats      `json:"runtime,omitempty"`
	CSFInstalled        bool               `json:"csf_installed,omitempty"`
	CSFVersion          string             `json:"csf_version,omitempty"`
	CSFPortsIn          string             `json:"csf_ports_in,omitempty"`
	CSFPortsOut         string             `json:"csf_ports_out,omitempty"`
	CSFDenyCount        int                `json:"csf_deny_count,omitempty"`
	CSFAllowCount       int                `json:"csf_allow_count,omitempty"`
	ControlPanel        string             `json:"control_panel,omitempty"`
	ControlPanelVersion string             `json:"control_panel_version,omitempty"`
	PanelDomains        []string           `json:"panel_domains,omitempty"`
	// Ports sshd and the web servers listen on (the dashboard never asks to
	// close them).
	SSHPorts []int `json:"ssh_ports,omitempty"`
	WebPorts []int `json:"web_ports,omitempty"`
	// The installed panel plugin (WHM today); null when there is none.
	PanelPlugin *PanelPlugin `json:"panel_plugin"`
	// WebDetection: which access logs web attack detection reads, or why it
	// is off and what to change (watcher.WebDetection).
	WebDetection any `json:"web_detection,omitempty"`

	// Appliance and router builds only: the agent kind, what this agent can do
	// (the dashboard hides the rest) and its state. Absent from the server
	// agent's heartbeat.
	Kind         string      `json:"kind,omitempty"`
	Capabilities []string    `json:"capabilities,omitempty"`
	Appliance    any         `json:"appliance,omitempty"`
	RouterInfo   *RouterInfo `json:"router_info,omitempty"`
}

// VerifyDNS: the domain has no document root on the host, so its trust
// badge is verified with the DNS TXT record (the agent writes no file).
const VerifyDNS = "dns"

// ProxyDomain is a domain a container is served under behind a reverse
// proxy, from the proxy's labels: Source "traefik", "caddy" or "label"
// (infrafence.domain).
type ProxyDomain struct {
	Domain string `json:"domain"`
	Source string `json:"source"`
	Verify string `json:"verify"`
}

// PanelPlugin is the InfraFence plugin installed in the hosting panel:
// which one ("whm") and its version.
type PanelPlugin struct {
	Panel   string `json:"panel"`
	Version string `json:"version"`
}

// RuntimeStats reports the agent's own resource usage so we can detect leaks
// remotely instead of waiting for the host to OOM.
type RuntimeStats struct {
	GoroutineCount int    `json:"goroutine_count"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes   uint64 `json:"heap_sys_bytes"`
	RSSBytes       uint64 `json:"rss_bytes,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	EventQueueLen  int    `json:"event_queue_len,omitempty"`
	EventDropped   uint64 `json:"event_dropped,omitempty"`
	// EventSpooled and EventSpooledBytes: the events waiting in the journal
	// on disk and the bytes it takes (EventQueueInfo).
	EventSpooled      int   `json:"event_spooled,omitempty"`
	EventSpooledBytes int64 `json:"event_spooled_bytes,omitempty"`
	// FIPS: the agent runs in FIPS 140-3 mode (GODEBUG=fips140=on).
	FIPS bool `json:"fips,omitempty"`
}

// ListeningService represents a TCP port in LISTEN state with its process.
type ListeningService struct {
	Port    int    `json:"port"`
	Process string `json:"process"`
	Proto   string `json:"proto"` // "tcp" or "tcp6"
}

// HeartbeatResponse is the server's reply to a heartbeat.
type HeartbeatResponse struct {
	Status               string  `json:"status"`
	LastSeenAt           string  `json:"last_seen_at"`
	LatestAgentVersion   *string `json:"latest_agent_version,omitempty"`
	AgentDownloadBaseURL *string `json:"agent_download_base_url,omitempty"`
	K8sDomainLimit       int     `json:"k8s_domain_limit,omitempty"`
	// Reverb is only present once the server has real-time push configured.
	// Agents that registered before it existed (or before it was enabled)
	// pick it up here instead of needing --force-register.
	Reverb *ReverbConfig `json:"reverb,omitempty"`
	// ConfigVersion changes whenever the dashboard changes something this
	// agent syncs (settings, whitelist, bans, rules, requests).
	ConfigVersion string `json:"config_version,omitempty"`
	// Realtime is the push channel that signals those changes immediately.
	Realtime *RealtimeConfig `json:"realtime,omitempty"`
}

// BotPolicy is the organization's choice of what happens to known bots, on
// top of the defaults of the downloaded bot lists: an action per category
// ("ai-crawler", "seo", ...) and per bot (fingerprint slug). A bot's own
// entry wins over its category's. Actions: "allow", "log", "block".
type BotPolicy struct {
	Categories map[string]string `json:"categories"`
	Bots       map[string]string `json:"bots"`
}

// RealtimeConfig is a Supabase Realtime channel for "config changed" signals.
type RealtimeConfig struct {
	URL   string `json:"url"`
	Key   string `json:"key"`
	Topic string `json:"topic"`
}

// BanRequest reports a newly banned IP to the server.
type BanRequest struct {
	IPAddress string  `json:"ip_address"`
	Reason    string  `json:"reason"`
	BanCount  int     `json:"ban_count"`
	ExpiresAt *string `json:"expires_at,omitempty"`
}

// AgentUpdateInfo contains version information for auto-updates.
type AgentUpdateInfo struct {
	LatestVersion   string `json:"latest_version"`
	DownloadBaseURL string `json:"download_base_url"`
	// InstallNow marks an update a person asked for ("Install now" in the
	// dashboard) and Security a release that fixes a security problem in the
	// agent: both are installed at once, outside the update window.
	InstallNow bool `json:"install_now,omitempty"`
	Security   bool `json:"security,omitempty"`
}

// WafRule is a dynamic WAF detection pattern synced from the panel.
// Target: "uri" | "ua" | "referer" | "honeypot"
// Category maps to an existing eventType (sql_injection, rce_attempt, etc.)
type WafRule struct {
	ID       int64  `json:"id"`
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
	Target   string `json:"target"`
	IsRegex  bool   `json:"is_regex"`
	// CVE the rule is written against, if the dashboard knows it (optional).
	CVE string `json:"cve,omitempty"`
}

// BotFingerprint describes a known bot pattern synced from the panel.
type BotFingerprint struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Pattern  string `json:"ua_pattern"`
	IsRegex  bool   `json:"is_regex"`
	Category string `json:"category"`
	Action   string `json:"action"` // allow, log, block
}

// ThreatEntry is a blocked IP or CIDR from an external threat feed.
// Source identifies the feed slug (e.g. "spamhaus-drop", "feodo-tracker").
type ThreatEntry struct {
	IP     *string `json:"ip"`
	CIDR   *string `json:"cidr"`
	Source string  `json:"source"`
}

// DetectionRule is a log-based detection pattern synced from the panel.
type DetectionRule struct {
	ID      int64  `json:"id"`
	Service string `json:"service"`
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
}

// SyncResponse is the initial state fetched at startup.
type SyncResponse struct {
	Config               SyncConfig             `json:"config"`
	Rules                []Rule                 `json:"rules"`
	Bans                 []Ban                  `json:"bans"`
	Whitelists           []WhitelistEntry       `json:"whitelists"`
	AgentUpdate          *AgentUpdateInfo       `json:"agent_update,omitempty"`
	DetectionRules       []DetectionRule        `json:"detection_rules"`
	BotFingerprints      []BotFingerprint       `json:"bot_fingerprints"`
	BotPolicy            *BotPolicy             `json:"bot_policy,omitempty"`
	WafRules             []WafRule              `json:"waf_rules"`
	ThreatFeed           []ThreatEntry          `json:"threat_feed"`
	MalwareAllowlist     []MalwareIgnoreEntry   `json:"malware_allowlist"`
	MalwareSignatures    []MalwareSyncSignature `json:"malware_signatures"`
	YaraRules            *YaraRulesSync         `json:"yara_rules,omitempty"`
	YaraInstallRequested bool                   `json:"yara_install_requested"`
	MalwareScanRequested bool                   `json:"malware_scan_requested"`
	// Hardening check and software (CVE) audit requested from the dashboard.
	HardeningScanRequested bool `json:"hardening_scan_requested"`
	SoftwareAuditRequested bool `json:"software_audit_requested"`
	// Fixes an admin asked for; each is applied once and reported back.
	HardeningFixes []HardeningFix `json:"hardening_fixes"`
	// Security updates an admin asked for (source package names).
	PackageUpdates []PackageUpdate `json:"package_updates"`
	// Ports to close and addresses to block for egress: the requests (each
	// answered with a result event) and the full desired state.
	FirewallActions []FirewallAction `json:"firewall_actions"`
	FirewallState   *FirewallState   `json:"firewall_state,omitempty"`
	// Org-wide bans to enforce in ModSecurity (servers behind a proxy/CDN,
	// where the firewall only sees the proxy's address).
	ModsecBanIPs      []string        `json:"modsec_ban_ips"`
	QuarantinePending []string        `json:"quarantine_pending"`
	CSFPortActions    []CSFPortAction `json:"csf_port_actions"`
	// Virtual patches to apply or remove and quarantined files to put back;
	// each request is handled once and reported back.
	VirtualPatches     []VirtualPatchRequest `json:"virtual_patches"`
	QuarantineRestores []QuarantineRestore   `json:"quarantine_restores"`
	// Domains whose trust badge needs the verification file now; a domain
	// no longer listed has its token removed.
	TrustTokens []TrustToken `json:"trust_tokens"`
	// Problem events resolved in the dashboard (port closed, fix applied,
	// marked as resolved...), this agent's subjects only; shown by
	// "infrafence-agent panel events/findings". Absent from dashboards that
	// don't send them.
	Resolutions []Resolution `json:"resolutions,omitempty"`
	// Latest release of each panel plugin ({"whm":"1.0.3",
	// "directadmin":"1.0.0"}), shown by
	// "infrafence-agent panel status". Raw: a malformed value is ignored,
	// it never fails the sync (PluginLatest).
	PanelPluginLatest json.RawMessage `json:"panel_plugin_latest,omitempty"`
}

// PluginLatest is the latest version of each panel plugin the dashboard
// sent: only known plugins with a valid version, nil when there is none.
func (s *SyncResponse) PluginLatest() map[string]string {
	var raw map[string]any
	if len(s.PanelPluginLatest) == 0 || json.Unmarshal(s.PanelPluginLatest, &raw) != nil {
		return nil
	}
	var out map[string]string
	for _, p := range PanelPlugins {
		if v, ok := raw[p].(string); ok && ValidPluginVersion(v) {
			if out == nil {
				out = map[string]string{}
			}
			out[p] = v
		}
	}
	return out
}

// PanelPlugins are the plugins a version is reported and accepted for.
var PanelPlugins = []string{"whm", "directadmin", "plesk"}

var pluginVersionRe = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}([-+~][0-9A-Za-z.]{1,32})?$`)

// ValidPluginVersion: a release version such as 1.0.3 (an optional short
// suffix such as -1 or ~rc1), nothing else.
func ValidPluginVersion(v string) bool {
	return pluginVersionRe.MatchString(v)
}

// SyncResolutions are the sync's resolutions: the top-level list, or the
// one inside config when there is none.
func (s *SyncResponse) SyncResolutions() []Resolution {
	if s.Resolutions != nil {
		return s.Resolutions
	}
	return s.Config.Resolutions
}

// TrustToken is the verification token of one domain's trust badge, served
// at https://<domain>/.well-known/infrafence-verification.txt.
type TrustToken struct {
	Domain string `json:"domain"`
	Token  string `json:"token"`
}

// VirtualPatchRequest asks to apply or remove one catalog virtual patch.
type VirtualPatchRequest struct {
	ID     int64  `json:"id"`
	RuleID string `json:"rule_id"`
	Action string `json:"action"` // "apply" or "remove"
}

// QuarantineRestore asks to put a quarantined file back at its original path.
type QuarantineRestore struct {
	ID   int64  `json:"id"`
	File string `json:"file"`
}

// HardeningFix is one requested fix: apply or revert the automatic fix for
// a hardening check.
type HardeningFix struct {
	ID      int64  `json:"id"`
	CheckID string `json:"check_id"`
	Action  string `json:"action"` // "apply" (default) or "revert"
}

// PackageUpdate is one requested security update: upgrade the installed
// packages built from these source packages.
type PackageUpdate struct {
	ID       int64    `json:"id"`
	Packages []string `json:"packages"`
}

// FirewallAction is one requested firewall change: close_port / open_port
// (Port, Proto) or block_egress / unblock_egress (IP).
type FirewallAction struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`
	IP    string `json:"ip,omitempty"`
	// Approved: a person asked for or approved this request (the
	// dashboard's requested_by). Some blocks wait for one, such as egress
	// to a destination this server talks to regularly.
	Approved bool `json:"approved,omitempty"`
}

// FirewallState is every port the dashboard wants closed to the public and
// every address the host may not reach.
type FirewallState struct {
	ClosedPorts   []PortProto `json:"closed_ports"`
	EgressBlocked []string    `json:"egress_blocked"`
}

type PortProto struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

// CSFPortAction is a pending CSF port management command from the panel.
type CSFPortAction struct {
	Port      int    `json:"port"`
	Direction string `json:"direction"` // "in" or "out"
	Action    string `json:"action"`    // "add" or "remove"
}

// YaraRulesSync is the YARA rules content synced from the backend.
type YaraRulesSync struct {
	Rules   string `json:"rules"`
	Version string `json:"version"`
}

// MalwareSyncSignature is a dynamic malware signature synced from the backend.
type MalwareSyncSignature struct {
	SignatureID string `json:"signature_id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	IsRegex     bool   `json:"is_regex"`
	PHPOnly     bool   `json:"php_only"`
	// Priority: higher is more relevant to this server (absent from older
	// dashboards: the order sent is kept).
	Priority int `json:"priority,omitempty"`
}

// MalwareIgnoreEntry is a user-ignored malware finding synced from the backend.
type MalwareIgnoreEntry struct {
	FilePath    string `json:"file_path"`
	SignatureID string `json:"signature_id"`
}

type SyncConfig struct {
	Suspended         bool               `json:"suspended"`
	BFThreshold       int                `json:"bf_threshold"`
	BFWindow          int                `json:"bf_window"`
	BFBanDuration     *int               `json:"bf_ban_duration"`
	MonitorMode       bool               `json:"monitor_mode"`
	WAFConfig         *WAFConfig         `json:"waf_config"`
	BlockedCountries  []string           `json:"blocked_countries"`
	MonitorConfig     *MonitorConfig     `json:"monitor_config,omitempty"`
	MalwareScanConfig *MalwareScanConfig `json:"malware_scan_config,omitempty"`
	SigmaConfig       *SigmaConfig       `json:"sigma_config,omitempty"`
	SessionConfig     *SessionConfig     `json:"session_config,omitempty"`
	// The organization's plan and AutoMode state, shown read-only by
	// "infrafence-agent panel status". Absent from dashboards that don't
	// send them.
	Plan     string          `json:"plan,omitempty"`
	AutoMode json.RawMessage `json:"automode,omitempty"`
	// Resolutions inside config: read only when the sync response has none
	// at the top level (SyncResponse.Resolutions).
	Resolutions []Resolution `json:"resolutions,omitempty"`
	// SSH users whose logins never protect an address (Settings, SSH service
	// users). Absent from dashboards that don't send it: nil keeps the list.
	SSHServiceUsers *[]string `json:"ssh_service_users,omitempty"`
	// UpdateWindow is when automatic agent updates are installed. Absent
	// from dashboards that don't send it: updates are installed as soon as
	// they are offered.
	UpdateWindow *UpdateWindow `json:"update_window,omitempty"`
}

// UpdateWindow is the organization's update window (Settings): whole hours
// of local time in Timezone, from Start (included) to End (excluded); a
// window may cross midnight (22 to 4). An empty or unknown Timezone means
// the server's own time zone.
type UpdateWindow struct {
	Start    *int   `json:"start"`
	End      *int   `json:"end"`
	Timezone string `json:"timezone,omitempty"`
}

// Resolution says a problem event's subject ("port:tcp/3306",
// "file:/etc/passwd"...) was resolved: when, how (port_closed, fix_applied,
// quarantined, marked_resolved...) and by whom ("user", "AutoMode",
// "agent"; never an email address).
type Resolution struct {
	Subject    string `json:"subject"`
	ResolvedAt string `json:"resolved_at"`
	How        string `json:"how"`
	By         string `json:"by,omitempty"`
}

// MonitorConfig holds monitoring settings synced from the panel.
type MonitorConfig struct {
	CustomLogPaths []string `json:"custom_log_paths"` // additional access log paths to monitor
	// Host changes the agent may make (all conservative by default):
	WebserverChanges bool   `json:"webserver_changes"`  // edit nginx/Apache config (UA blocking, ModSecurity)
	BlockThreatFeeds bool   `json:"block_threat_feeds"` // block threat-feed networks inbound (else detection only)
	AutoUpdate       string `json:"auto_update"`        // "auto" (default) or "notify"
	// DNSInspection turns the packet-level DNS inspection off when false
	// (default on: it is read-only and changes nothing on the host).
	DNSInspection *bool `json:"dns_inspection,omitempty"`
	// PortScanDetection turns the packet-level port scan detection off when
	// false (default on: read-only). PortScanBan bans detected scanners
	// (default off: monitoring services and search engines scan too).
	PortScanDetection *bool `json:"port_scan_detection,omitempty"`
	PortScanBan       bool  `json:"port_scan_ban"`
}

// SigmaConfig controls Sigma rule-based detection.
type SigmaConfig struct {
	Enabled  bool   `json:"enabled"`
	MinLevel string `json:"min_level,omitempty"`
}

// SessionConfig controls SSH session timeline tracking.
type SessionConfig struct {
	Enabled bool `json:"enabled"`
}

// MalwareScanConfig controls scheduled malware scanning.
type MalwareScanConfig struct {
	Enabled         bool     `json:"enabled"`
	IntervalHours   int      `json:"interval_hours"`    // 3, 6, 12, or 24
	Intensity       string   `json:"intensity"`         // "low", "medium", "high"
	CustomScanPaths []string `json:"custom_scan_paths"` // additional paths to scan (e.g. "/home/*/public_html")
	// ExcludePaths are never scanned: absolute paths or glob patterns, a
	// directory with everything under it (absent from older dashboards).
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	// MaxScanHours bounds a whole scan; 0 = the agent's default (6).
	MaxScanHours int `json:"max_scan_hours,omitempty"`
}

type WAFConfig struct {
	EnabledTypes     []string       `json:"enabled_types"`
	DetectOnlyTypes  []string       `json:"detect_only_types"`
	Thresholds       map[string]int `json:"thresholds"`
	ScorePoints      map[string]int `json:"score_points"`
	DisabledPatterns []string       `json:"disabled_patterns"`
}

type Rule struct {
	ID          int64   `json:"id"`
	Type        string  `json:"type"`
	Protocol    string  `json:"protocol"`
	IPAddress   *string `json:"ip_address"`
	IPRange     *string `json:"ip_range"`
	CountryCode *string `json:"country_code"`
	Port        *int    `json:"port"`
	Status      string  `json:"status"`
	Reason      *string `json:"reason"`
	Priority    int     `json:"priority"`
}

type WhitelistEntry struct {
	ID        int64   `json:"id"`
	IPAddress *string `json:"ip_address"`
	IPRange   *string `json:"ip_range"`
}

// RuleAckRequest is sent by the agent after applying (or failing) a rule.
type RuleAckRequest struct {
	Status       string  `json:"status"`
	ErrorMessage *string `json:"error_message,omitempty"`
}

type Ban struct {
	ID        int64   `json:"id"`
	IPAddress string  `json:"ip_address"`
	ExpiresAt *string `json:"expires_at"`
	// Optional, shown by "infrafence-agent panel bans" when the dashboard
	// sends them: local, network, automode or manual.
	Reason    string `json:"reason,omitempty"`
	Source    string `json:"source,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	// Manual: a person added the ban. nil from a dashboard that does not say.
	Manual *bool `json:"manual,omitempty"`
}

func (c *Client) Register(req RegisterRequest) (*RegisterResponse, error) {
	var resp RegisterResponse
	if err := c.post("/api/v1/agents/register", "", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ModeRequest asks the dashboard to switch this agent's mode, from the
// appliance's own GUI. The dashboard stays the source of truth: the agent
// applies the mode from the next sync.
type ModeRequest struct {
	Mode   string `json:"mode"`   // "protect" or "monitor"
	Actor  string `json:"actor"`  // the GUI user, as the appliance reports it
	Source string `json:"source"` // "opnsense-gui"
}

// SetMode posts a mode change (POST /api/v1/agent/mode). An older
// dashboard answers 404: IsNotFound(err).
func (c *Client) SetMode(req ModeRequest) error {
	return c.post("/api/v1/agent/mode", c.token, req, nil)
}

func (c *Client) Heartbeat(req HeartbeatRequest) (*HeartbeatResponse, error) {
	var resp HeartbeatResponse
	if err := c.post("/api/v1/agent/heartbeat", c.token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Sync() (*SyncResponse, error) {
	var resp SyncResponse
	if err := c.get("/api/v1/agent/sync", &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) ReportBan(req BanRequest) error {
	return c.post("/api/v1/agent/bans", c.token, req, nil)
}

func (c *Client) AckRule(ruleID int64, req RuleAckRequest) error {
	path := fmt.Sprintf("/api/v1/agent/rules/%d/ack", ruleID)
	return c.post(path, c.token, req, nil)
}

// ScanResultRequest sends vulnerability scan findings to the server.
type ScanResultRequest struct {
	ScanID   int64         `json:"scan_id"`
	Findings []ScanFinding `json:"findings"`
}

type ScanFinding struct {
	Category       string            `json:"category"`
	Severity       string            `json:"severity"`
	CheckID        string            `json:"check_id"`
	Title          string            `json:"title"`
	Description    string            `json:"description"`
	Recommendation string            `json:"recommendation,omitempty"`
	Details        map[string]string `json:"details,omitempty"`
	Passed         bool              `json:"passed"`
	// Fixable: the dashboard may offer a one-click fix. Otherwise
	// FixBlockedReason says why not (see internal/remediation).
	Fixable          bool   `json:"fixable"`
	FixBlockedReason string `json:"fix_blocked_reason,omitempty"`
}

func (c *Client) SubmitScanResults(req ScanResultRequest) error {
	return c.post("/api/v1/agent/scan-results", c.token, req, nil)
}

// ImportedRule represents a single iptables rule to import.
type ImportedRule struct {
	RawRule  string `json:"raw_rule"`
	Type     string `json:"type"`
	Protocol string `json:"protocol"`
	Source   string `json:"source,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// ImportRulesRequest sends discovered iptables rules to the server.
type ImportRulesRequest struct {
	Rules []ImportedRule `json:"rules"`
}

// ImportRulesResponse is the server's reply after importing rules.
type ImportRulesResponse struct {
	Imported int `json:"imported"`
	Skipped  int `json:"skipped"`
	Total    int `json:"total"`
}

// ImportRules sends discovered iptables rules to the server for import.
func (c *Client) ImportRules(req ImportRulesRequest) (*ImportRulesResponse, error) {
	var resp ImportRulesResponse
	if err := c.post("/api/v1/agent/rules/import", c.token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// EventRequest represents a security event to report to the server.
type EventRequest struct {
	Type       string            `json:"type"`
	Severity   string            `json:"severity"`
	SourceIP   string            `json:"source_ip,omitempty"`
	SourcePort *int              `json:"source_port,omitempty"`
	TargetPort *int              `json:"target_port,omitempty"`
	Protocol   string            `json:"protocol,omitempty"`
	Details    map[string]string `json:"details,omitempty"`
	OccurredAt string            `json:"occurred_at"`
}

// ReportEvents queues security events for the server (see events.go): it
// does not wait for delivery, which is retried until it succeeds. The events
// are copied, callers may reuse them.
func (c *Client) ReportEvents(events []EventRequest) error {
	return c.events.add(c.prepareEvents(events))
}

// prepareEvents copies events, completes them, bounds their size
// (limitEvent) and passes them to the observer.
func (c *Client) prepareEvents(events []EventRequest) []EventRequest {
	events = append([]EventRequest(nil), events...)
	for i := range events {
		if d := events[i].Details; d != nil {
			events[i].Details = make(map[string]string, len(d))
			for k, v := range d {
				events[i].Details[k] = v
			}
		}
		if c.eventEnricher != nil {
			c.eventEnricher(&events[i])
		}
		limitEvent(&events[i])
	}
	if c.eventObserver != nil {
		for _, e := range events {
			c.eventObserver(e)
		}
	}
	return events
}

// DeliverEvents sends events at once, outside the queue, and returns the
// delivery error: for results the caller sends again itself when they were
// not delivered (firewall actions).
func (c *Client) DeliverEvents(events []EventRequest) error {
	return c.sendEvents(context.Background(), c.prepareEvents(events))
}

// sendEvents posts one batch of events. sent_at is this host's clock at the
// send, like each event's occurred_at: the dashboard tells a late event (sent
// long after it happened: queued or replayed from the journal after an
// outage) from these two times, so a host clock that is off does not matter.
func (c *Client) sendEvents(ctx context.Context, events []EventRequest) error {
	body := map[string]any{"events": events, "sent_at": time.Now().UTC().Format(time.RFC3339Nano)}
	return c.postContext(ctx, "/api/v1/agent/events", c.token, body, nil)
}

// SoftwareAuditRequest sends software audit results to the server.
type SoftwareAuditRequest struct {
	AuditID     int64       `json:"audit_id"`
	OSID        string      `json:"os_id,omitempty"`
	OSVersionID string      `json:"os_version_id,omitempty"`
	Summary     interface{} `json:"summary"`
	KeySoftware interface{} `json:"key_software"`
	Packages    interface{} `json:"packages,omitempty"`
	// PHPRuntimes: the PHP versions serving the sites (dashboards that
	// don't know the field ignore it).
	PHPRuntimes interface{} `json:"php_runtimes,omitempty"`
}

// SubmitSoftwareAudit sends software audit results to the server.
func (c *Client) SubmitSoftwareAudit(req SoftwareAuditRequest) error {
	return c.post("/api/v1/agent/software-audit-results", c.token, req, nil)
}

// MalwareScanResultRequest sends malware scan results to the server.
type MalwareScanResultRequest struct {
	WebRoots          []MalwareScanWebRoot    `json:"web_roots"`
	Findings          []MalwareScanFinding    `json:"findings"`
	FrameworkFindings []MalwareFrameworkIssue `json:"framework_findings"`
	FilesScanned      int64                   `json:"files_scanned"`
	FilesSkipped      int64                   `json:"files_skipped"`
	DurationSeconds   float64                 `json:"duration_seconds"`
	SecurityScore     *MalwareSecurityScore   `json:"security_score,omitempty"`
}

type MalwareSecurityScore struct {
	Score                int    `json:"score"`
	Grade                string `json:"grade"`
	MalwareDeductions    int    `json:"malware_deductions"`
	FrameworkDeductions  int    `json:"framework_deductions"`
	CredentialDeductions int    `json:"credential_deductions"`
	IntegrityDeductions  int    `json:"integrity_deductions"`
}

type MalwareScanWebRoot struct {
	Path             string `json:"path"`
	Domain           string `json:"domain,omitempty"`
	FrameworkName    string `json:"framework_name"`
	FrameworkVersion string `json:"framework_version,omitempty"`
}

type MalwareScanFinding struct {
	FilePath    string `json:"file_path"`
	SignatureID string `json:"signature_id"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	MatchLine   int    `json:"match_line"`
	MatchText   string `json:"match_text"`
	Domain      string `json:"domain,omitempty"`
	Framework   string `json:"framework,omitempty"`
	FileSHA256  string `json:"file_hash,omitempty"`

	RuleDescription string `json:"rule_description,omitempty"`
	RuleAuthor      string `json:"rule_author,omitempty"`
	RuleReference   string `json:"rule_reference,omitempty"`
	RuleSource      string `json:"rule_source,omitempty"`
	RuleLicense     string `json:"rule_license,omitempty"`
}

type MalwareFrameworkIssue struct {
	CheckID     string `json:"check_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	FilePath    string `json:"file_path"`
	Domain      string `json:"domain,omitempty"`
	Framework   string `json:"framework"`
}

// SubmitMalwareScanResults sends malware scan results to the server (legacy — full payload).
func (c *Client) SubmitMalwareScanResults(req MalwareScanResultRequest) error {
	return c.postLong("/api/v1/agent/malware-scan-results", c.token, req, nil)
}

// MalwareScanChunkRequest sends results for a single web root (incremental).
// ScanID, made by the agent, is the same in every chunk and in the
// completion of one scan, so the dashboard keeps it as one scan. A chunk
// with Stage "started" carries no web root: it announces the scan.
type MalwareScanChunkRequest struct {
	ScanID            string                  `json:"scan_id,omitempty"`
	Stage             string                  `json:"stage,omitempty"`
	RootsTotal        int                     `json:"roots_total,omitempty"`
	WebRoot           MalwareScanWebRoot      `json:"web_root"`
	Findings          []MalwareScanFinding    `json:"findings"`
	FrameworkFindings []MalwareFrameworkIssue `json:"framework_findings"`
	FilesScanned      int64                   `json:"files_scanned"`
	FilesSkipped      int64                   `json:"files_skipped"`
}

type MalwareScanChunkResponse struct {
	ScanID        int64 `json:"scan_id"`
	RootsReceived int   `json:"roots_received"`
}

// SubmitMalwareScanChunk sends results for one root directory.
func (c *Client) SubmitMalwareScanChunk(req MalwareScanChunkRequest) (*MalwareScanChunkResponse, error) {
	var resp MalwareScanChunkResponse
	if err := c.post("/api/v1/agent/malware-scan-results/chunk", c.token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// MalwareScanCompleteRequest finalizes an incremental scan. Status is
// "completed", "timed_out" (the scan's time limit was reached: the roots
// scanned so far are reported) or "cancelled".
type MalwareScanCompleteRequest struct {
	ScanID          string                `json:"scan_id"`
	Status          string                `json:"status,omitempty"`
	DurationSeconds float64               `json:"duration_seconds"`
	FilesScanned    int64                 `json:"files_scanned"`
	RootsScanned    int                   `json:"roots_scanned"`
	RootsTotal      int                   `json:"roots_total"`
	SecurityScore   *MalwareSecurityScore `json:"security_score,omitempty"`
}

// CompleteMalwareScan marks an incremental scan as completed.
func (c *Client) CompleteMalwareScan(req MalwareScanCompleteRequest) error {
	return c.post("/api/v1/agent/malware-scan-results/complete", c.token, req, nil)
}

// HashLookupRequest is a batch of SHA256 hashes to check against known malware.
type HashLookupRequest struct {
	Hashes []string `json:"hashes"`
}

// HashLookupResponse returns which hashes are known malware.
type HashLookupResponse struct {
	Matches map[string]HashMatch `json:"matches"`
	Checked int                  `json:"checked"`
	Found   int                  `json:"found"`
}

// HashMatch is a single known malware hash.
type HashMatch struct {
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Source string `json:"source"`
	Tags   string `json:"tags"`
}

// LookupMalwareHashes checks a batch of file hashes against the backend's malware DB.
func (c *Client) LookupMalwareHashes(hashes []string) (*HashLookupResponse, error) {
	var resp HashLookupResponse
	err := c.post("/api/v1/agent/malware-hash-lookup", c.token, HashLookupRequest{Hashes: hashes}, &resp)
	return &resp, err
}

// WpInventoryRequest is the payload for WordPress plugin/theme inventory.
type WpInventoryRequest struct {
	WpSites []WpSite `json:"wp_sites"`
}

// WpSite represents a WordPress installation.
type WpSite struct {
	WebRoot    string        `json:"web_root"`
	Domain     string        `json:"domain,omitempty"`
	WpVersion  string        `json:"wp_version,omitempty"`
	Components []WpComponent `json:"components"`
}

// WpComponent represents a plugin or theme.
type WpComponent struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Type     string `json:"type"`
	IsActive bool   `json:"is_active"`
}

// ReportWpInventory sends WordPress plugin/theme inventory to the panel.
func (c *Client) ReportWpInventory(req WpInventoryRequest) error {
	return c.post("/api/v1/agent/wp-inventory", c.token, req, nil)
}

// DBClient is one public address seen connected to a database, cache or
// admin service port on one day.
type DBClient struct {
	Port      int    `json:"port"`
	IP        string `json:"ip"`
	Day       string `json:"day"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Samples   int    `json:"samples"`
}

// DBDeclared is a client declared in the hosting panel (on cPanel/WHM the
// Additional MySQL Access Hosts): an address or a CIDR range.
type DBDeclared struct {
	Port   int    `json:"port"`
	Entry  string `json:"entry"`
	Host   string `json:"host"`
	Source string `json:"source"`
}

// DBClientsRequest is the body of /api/v1/agent/db-clients. DeclaredRead
// says Declared is the complete list (an empty one clears it).
type DBClientsRequest struct {
	Clients      []DBClient   `json:"clients"`
	Declared     []DBDeclared `json:"declared,omitempty"`
	DeclaredRead bool         `json:"declared_read,omitempty"`
}

// ReportDBClients sends the clients of the closable ports. A dashboard
// without the endpoint answers 404 (IsRejected).
func (c *Client) ReportDBClients(req DBClientsRequest) error {
	return c.post("/api/v1/agent/db-clients", c.token, req, nil)
}

// MonitorRunRequest is a single monitor scan result.
type MonitorRunRequest struct {
	Monitor    string            `json:"monitor"`
	Detections int               `json:"detections"`
	Summary    map[string]string `json:"summary"`
	RanAt      string            `json:"ran_at"`
}

// ReportMonitorRun sends a background monitor result to the panel.
func (c *Client) ReportMonitorRun(req MonitorRunRequest) error {
	return c.post("/api/v1/agent/monitor-runs", c.token, req, nil)
}

// SSHLogin is one address of the login history (cmd sshlogins.go).
type SSHLogin struct {
	IP       string   `json:"ip"`
	Users    []string `json:"users"`
	FirstAt  string   `json:"first_at"`
	LastAt   string   `json:"last_at"`
	Count    int      `json:"count"`
	Imported bool     `json:"imported"` // found in the logs read at startup / daily
	Live     bool     `json:"live"`     // seen by the agent as it happened
}

// SSHLoginsRequest is the history of the successful SSH logins of the last
// 30 days (at most 500 addresses, the most recent first; Total counts all).
type SSHLoginsRequest struct {
	Logins    []SSHLogin `json:"logins"`
	ScannedAt string     `json:"scanned_at,omitempty"`
	Total     int        `json:"total"`
}

// ReportSSHLogins sends the login history. Dashboards before it answer 404
// (IsNotFound).
func (c *Client) ReportSSHLogins(req SSHLoginsRequest) error {
	return c.post("/api/v1/agent/ssh-logins", c.token, req, nil)
}

func (c *Client) post(path, token string, body, out any) error {
	return c.postContext(context.Background(), path, token, body, out)
}

// postContext is post, abandoned when ctx ends.
func (c *Client) postContext(ctx context.Context, path, token string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.do(c.httpClient, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.statusErr(resp)
	}

	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}

	return nil
}

// postLong is like post but uses a 5-minute timeout for large payloads.
func (c *Client) postLong(path, token string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	log.Printf("[api] postLong %s: payload size %d bytes (%.1f MB)", path, len(data), float64(len(data))/1024/1024)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	// No 15s overall timeout here: the context above bounds it
	resp, err := c.do(c.longClient, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.statusErr(resp)
	}

	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	// Read what is left so the connection goes back to the pool: closing an
	// unread body makes the transport drop it and redial (and re-handshake)
	// for the next request.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	return nil
}

func (c *Client) get(path string, out any) error {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.do(c.httpClient, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.statusErr(resp)
	}

	return json.NewDecoder(resp.Body).Decode(out)
}
