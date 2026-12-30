package watcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/infrafence/infrafence-agent/internal/proxysites"
	"github.com/infrafence/infrafence-agent/internal/uapattern"
	"golang.org/x/sys/unix"
)

// EventFunc is called when a suspicious event is detected (may or may not result in a ban).
// Severity must be one of: "info", "warning", "critical" (matching the API validation).
type EventFunc func(ip, eventType, severity string, details map[string]string)

// LogPathInfo holds a log file path and its associated domain names.
type LogPathInfo struct {
	Path    string
	Domains []string
	// Server is the web server writing the log, when known ("nginx",
	// "apache", "litespeed", "caddy", "traefik", "haproxy").
	Server string
	// Container: the log is this container's (a file it writes, or its
	// output when Path starts with containerLogPrefix).
	Container string
	// Tty: the container has a TTY (its output is not framed).
	Tty bool
	// Proxies are the addresses of the reverse proxy containers in front
	// of the container: only their requests have the client taken from
	// X-Forwarded-For.
	Proxies []string
	// Untrusted: a log in a directory a site user controls (userLogGlobs),
	// so its lines may be forged: they raise events, never a ban
	// (processLine), and the file is opened without following a symlink.
	Untrusted bool
	// PeerCheck: a site user can put any client address in the log's lines
	// (webpeers.go): they ban only an address connected to the web server.
	PeerCheck bool
}

// parseFileStats tracks parse success/failure rates per log file.
type parseFileStats struct {
	totalLines  int
	failedLines int
	warned      bool
	parsed      uint64 // access log lines parsed
	format      string // the last one's format
}

// compiledBot holds a pre-compiled bot fingerprint for fast matching.
type compiledBot struct {
	Slug     string
	Name     string
	Category string
	Action   string // allow, log, block
	Pattern  string // original pattern (used for plain substring match)
	IsRegex  bool
	Re       *regexp.Regexp // non-nil only when IsRegex is true
	// lit is the pattern's lowercased literal prefix. With ~1,500 downloaded
	// fingerprints, a substring check on it skips the regex for almost every
	// request (≈70µs per browser UA instead of ≈3ms).
	lit string
}

// compiledWafRule is a dynamic WAF rule loaded from the panel (virtual patching).
type compiledWafRule struct {
	ID       int64
	Category string         // eventType to emit (sql_injection, rce_attempt, etc.)
	Target   string         // "uri" | "ua" | "referer"
	Pattern  string         // original pattern for substring match
	IsRegex  bool
	Re       *regexp.Regexp // non-nil only when IsRegex is true
	CVE      string         // CVE the rule targets, "" when not known
}

// ScoredBanFunc is called when an IP's score crosses a ban threshold.
// duration is the ban length (1h for block, 24h for blacklist).
type ScoredBanFunc func(ip, reason string, score int, duration time.Duration)

// defaultScorePoints are the fallback score weights when the panel hasn't configured them.
var defaultScorePoints = map[string]int{
	"rce_attempt":        50,
	"web_shell":          50,
	"shellshock":         50,
	"scanner_detected":   50,
	"sql_injection":      40,
	"ssrf_attempt":       40,
	"web_exploit":        40,
	"honeypot_triggered": 40,
	"bot_spoofed":        40, // claims a verifiable crawler, FCrDNS says otherwise
	"path_traversal":     30,
	"header_injection":   30,
	"wp_bruteforce":      30,
	"cms_bruteforce":     30,
	"xss_attempt":        25,
	"env_probe":          25,
	"xmlrpc_abuse":       25,
	"config_probe":       20,
	"404_flood":          15,
}

// WebWatcher tails web server access logs and bans IPs that match attack patterns.
type WebWatcher struct {
	logPaths  []string
	domainMap map[string][]string // logPath → domain names
	onBan     BanFunc
	// Blocked bots (botrefuse.go): what keeps one off the web ports, and
	// until when each address is.
	onBotBlock func(ip string) (whyNot string)
	botBlocked map[string]botBlock
	botsRefused bool
	onEvent   EventFunc
	onScoredBan ScoredBanFunc
	checkIP   CheckIPFunc

	mu        sync.Mutex
	banned    map[string]bool
	whitelist map[string]bool
	wlNets    []*net.IPNet

	// Per-rule attempt tracking: ruleKey:ip → timestamps
	attempts map[string][]time.Time

	// Per-IP WAF score tracking (cumulative scoring engine)
	scorer *BotScoreTracker
	// Track highest ban action per IP to avoid re-banning
	scoredActions map[string]string // ip → highest action taken ("block" or "blacklist")
	// Dedup: avoid scoring the same detection twice from multiple log files
	recentScores map[string]time.Time // "ip:eventType" → last scored time

	// Parse failure tracking per log file
	parseStats map[string]*parseFileStats

	// Counter: total requests analyzed since last heartbeat read
	requestsAnalyzed uint64

	// WAF config from panel sync (nil = use defaults)
	wafEnabled    map[string]bool
	wafDetectOnly map[string]bool
	wafThresholds map[string]int
	wafScorePoints map[string]int  // per-type score weights from panel
	wafDisabled    map[string]bool // built-in pattern IDs disabled from panel
	monitorMode   bool // when true, all event types are detect-only

	// Bot fingerprints from panel sync
	botFingerprints []compiledBot
	// botEventSeen rate-limits bot events to one per IP and bot per hour;
	// otherwise every request from a crawler becomes an event.
	botEventSeen map[string]time.Time

	// FCrDNS cache for bot verification
	fcrdns *fcrdnsCache

	// ModSecurity dedup: skip WAF log-based events for IPs already reported by ModSecurity
	modsecDedup interface{ ShouldSkip(ip string) bool }

	// Reverse port scan cache (opt-in)
	portScanResults *portScanCache
	portScanEnabled bool

	// WAF rules (virtual patches) from panel sync
	dynamicWafRules []compiledWafRule

	// Hot-reload: active goroutines with cancel functions
	activePaths map[string]context.CancelFunc

	// sources: where each log comes from (weblog_sources.go).
	sources map[string]LogPathInfo
	// cfWarned: logs already warned about Cloudflare requests without
	// CF-Connecting-IP.
	cfWarned map[string]bool
	// cdnWarned: logs already warned about requests from CDN edges.
	cdnWarned map[string]bool

	// http_flood (httpflood.go): request counts per address, ban history.
	flood *floodState
	// floodBacklog: logs whose lines being processed now are a backlog (a
	// replay, a large chunk read at once), not counted for http_flood.
	floodBacklog map[string]bool
	onTimedBan TimedBanFunc
	neverBan   func(ip string) bool
	spare      SpareFunc // customer logins
	// untrustedAttempts: checkThresholdOnly's counters for the lines of
	// Untrusted logs; untrustedBudget: their events per log and minute.
	untrustedAttempts map[string][]time.Time
	untrustedBudget   map[string]*eventBudget
	// knownDomains: the names of domainMap (ruleDomain); nil to rebuild.
	knownDomains map[string]bool
	// noBanLine: the line being processed is from an Untrusted log, or its
	// address is not proven (PeerCheck; noPeerLine is then set too); it
	// raises events and never a ban (mayBan). Set with w.mu held, for the
	// line (and the verdicts it waits for, withBotVerdict).
	noBanLine, noPeerLine bool
}

// mayBan: a rule may ban now (not Learning, not a line of an Untrusted
// log). Must be called with w.mu held.
func (w *WebWatcher) mayBan() bool { return !w.monitorMode && !w.noBanLine }

// ── Log path detection ──────────────────────────────────────────────

// customLogPaths holds additional log paths configured from the panel
// (set by the sync, read by the hot reload: under customLogMu).
var (
	customLogMu    sync.Mutex
	customLogPaths []string
)

// SetCustomLogPaths stores user-defined log paths from the panel sync.
// staticExtensions are file extensions that should never trigger WAF rules.
// Requests for these resources are normal browser behavior, not attacks.
var staticExtensions = []string{
	".js", ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
	".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp", ".avif",
	".mp4", ".webm", ".mp3", ".ogg",
	".pdf", ".zip", ".gz", ".tar",
	".map", ".min.js", ".min.css",
}

// isStaticResource returns true if the URI is for a static file (CSS, JS, image, font).
// These should be excluded from WAF scoring to prevent false positives.
// Only by the extension of the path (the query string, cache busters
// among them, is not looked at), and never a path with a script in it
// (/index.php/a.css runs index.php) or going up a directory: a directory
// alone (/wp-content/uploads/) does not make a request static, an
// uploaded web shell is requested there.
func isStaticResource(uriLower string) bool {
	path := uriLower
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	if hasScript(path) || strings.Contains(path, "..") {
		return false
	}
	for _, ext := range staticExtensions {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	// Documents and media uploaded to a site, not in staticExtensions
	// (http_flood counts them).
	for _, ext := range staticDocExtensions {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

// staticDocExtensions: more files served as they are, for isStaticResource.
var staticDocExtensions = []string{
	".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".csv", ".txt", ".rtf",
	".bmp", ".tif", ".tiff", ".heic", ".wav", ".mov", ".m4a", ".m4v", ".7z", ".rar", ".wasm",
}

// scriptExtensions: a path element ending with one of these runs code
// (".php" anywhere does, as ".php5" and ".php.jpg" may).
var scriptExtensions = []string{".phtml", ".pht", ".phar", ".cgi", ".pl", ".py", ".asp", ".aspx", ".jsp", ".sh"}

// hasScript reports whether the path (lower case, no query) names a
// script anywhere in it ("/x.phtml/a.css" runs x.phtml), or has a ";"
// path parameter.
func hasScript(path string) bool {
	if strings.Contains(path, ".php") || strings.Contains(path, ";") {
		return true
	}
	for _, ext := range scriptExtensions {
		for i := 0; i < len(path); {
			j := strings.Index(path[i:], ext)
			if j < 0 {
				break
			}
			if end := i + j + len(ext); end == len(path) || path[end] == '/' {
				return true
			}
			i += j + 1
		}
	}
	return false
}

// lenientUnescape decodes the %XX escapes of s and '+' as a space, as
// url.QueryUnescape does, but leaves an invalid escape as it is instead of
// giving up on the whole string: "%zz" added to a request must not keep
// the rest of it from being decoded.
func lenientUnescape(s string) string {
	if strings.IndexByte(s, '%') < 0 && strings.IndexByte(s, '+') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		case c == '+':
			b = append(b, ' ')
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

func SetCustomLogPaths(paths []string) {
	customLogMu.Lock()
	customLogPaths = append([]string(nil), paths...)
	customLogMu.Unlock()
}

// DetectWebLogInfo returns all web server access log paths with associated domains.
// Detection order: custom paths → env var → nginx config → apache config → well-known paths.
func DetectWebLogInfo() ([]LogPathInfo, map[string][]string) {
	seen := make(map[string]int) // path or file -> index in infos
	var infos []LogPathInfo
	domainMap := make(map[string][]string)
	plesk := pleskAdminUID() >= 0

	add := func(info LogPathInfo) {
		if info.Server == "" {
			info.Server = serverOfLogPath(info.Path)
		}
		// A log file anywhere (a path in a web server's configuration, a
		// custom path) that a login user can write to or swap is treated
		// like the user areas' logs.
		if !info.Untrusted && !strings.HasPrefix(info.Path, containerLogPrefix) && userControlled(info.Path) {
			// Read by its real path: an Untrusted log is opened without
			// following any symlink.
			if real, err := filepath.EvalSymlinks(info.Path); err == nil {
				info.Path = real
			}
			info.Untrusted = true
		}
		// On Plesk every log but nginx's own is Apache's.
		info.PeerCheck = plesk && info.Server != "nginx" && !strings.HasPrefix(info.Path, containerLogPrefix) &&
			!strings.HasPrefix(filepath.Base(info.Path), "proxy_access")
		// The same file under two names (a symlink, /usr/local/apache/logs
		// and /var/log/apache2 on cPanel; a hard link, a site's own logs
		// directory on Plesk) is read once: its requests would count twice
		// (http_flood).
		key := info.Path
		if !strings.HasPrefix(key, containerLogPrefix) {
			if r, err := filepath.EvalSymlinks(key); err == nil {
				key = r
			}
			if id := fileID(key); id != "" {
				key = id
			}
		}
		i, dup := seen[info.Path]
		if !dup {
			i, dup = seen[key]
		}
		if !dup {
			seen[info.Path], seen[key] = len(infos), len(infos)
			infos = append(infos, info)
			if len(info.Domains) > 0 {
				domainMap[info.Path] = info.Domains
			}
			return
		}
		// Found under another name too: the one out of the site users' reach
		// is read, and the domains are kept from whichever has them.
		kept := &infos[i]
		if len(kept.Domains) > 0 {
			info.Domains = kept.Domains
		}
		if kept.Untrusted && !info.Untrusted {
			delete(domainMap, kept.Path)
			seen[info.Path] = i
			*kept = info
		}
		kept.Domains = info.Domains
		if len(kept.Domains) > 0 {
			domainMap[kept.Path] = kept.Domains
		}
	}
	defer func() {
		for _, info := range infos {
			if info.Untrusted {
				logUntrustedOnce(info.Path)
			}
		}
	}()

	// 0. Custom user-defined log paths from the panel (glob patterns supported)
	customLogMu.Lock()
	custom := customLogPaths
	customLogMu.Unlock()
	for _, pattern := range custom {
		if matches, err := filepath.Glob(pattern); err == nil && len(matches) > 0 {
			for _, m := range matches {
				if info, err := os.Stat(m); err == nil && !info.IsDir() {
					add(LogPathInfo{Path: m})
				}
			}
		} else if _, err := os.Stat(pattern); err == nil {
			add(LogPathInfo{Path: pattern})
		}
	}

	// 1. Explicit env var always wins (supports comma-separated, no domain info)
	if env := os.Getenv("WEB_LOG_PATH"); env != "" {
		for _, p := range strings.Split(env, ",") {
			p = strings.TrimSpace(p)
			if _, err := os.Stat(p); err == nil {
				add(LogPathInfo{Path: p})
			} else {
				log.Printf("[webwatcher] WEB_LOG_PATH=%s but file not found", p)
			}
		}
		if len(infos) > 0 {
			return infos, domainMap
		}
	}

	// 2. Parse nginx config for access_log + server_name
	for _, info := range detectNginxLogInfo() {
		info.Server = "nginx"
		add(info)
	}

	// 3. Parse apache config for CustomLog + ServerName
	for _, info := range detectApacheLogInfo() {
		info.Server = "apache"
		add(info)
	}

	// 3a. Caddy installed on the host: its Caddyfile's log files (JSON).
	for _, info := range detectCaddyfileLogs() {
		add(info)
	}

	// 3b. OpenLiteSpeed server and vhost configs (accesslog + listener maps)
	for _, info := range detectOpenLiteSpeedLogInfo() {
		if _, err := os.Stat(info.Path); err == nil {
			info.Server = "litespeed"
			add(info)
		}
	}

	// 4. cPanel domlogs (per-domain access logs)
	for _, info := range detectCpanelDomlogs() {
		info.Server = "apache"
		add(info)
	}

	// 5. Docker containers running web servers (always checked — a host may run
	//    both a native web server and additional services inside Docker).
	dockerInfos, filesFor := detectDockerLogInfo()
	for _, info := range dockerInfos {
		add(info)
	}
	// 5b. Reverse proxies and web servers in containers whose logs are not
	//     files on the host: read through the Docker API (weblog_sources.go).
	for _, info := range detectDockerSources(filesFor) {
		add(info)
	}

	// 6. Per-domain logs: LiveConfig, Plesk, DirectAdmin, ISPConfig, and generic patterns.
	// Each glob pattern tries to extract the domain from the filename or path.
	// Those in directories a site user may control (userLogGlobs) are
	// checked by userLogInfos.
	for _, info := range pleskLogInfos() {
		add(info)
	}
	for _, info := range userLogInfos() {
		add(info)
	}
	perDomainGlobs := []string{
		// LiveConfig
		"/var/log/apache2/access-*.log",
		"/var/log/apache2/access_*.log",
		"/var/log/httpd/access-*.log",
		"/var/log/httpd/access_*.log",
		// ISPConfig
		"/var/log/ispconfig/httpd/*/access.log",
		// DirectAdmin
		"/var/log/httpd/domains/*.log",
		// Generic per-domain
		"/var/log/nginx/*/access.log",
	}
	for _, pattern := range perDomainGlobs {
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			// Extract domain from path or filename
			domain := extractDomainFromLogPath(m)
			if domain != "" {
				add(LogPathInfo{Path: m, Domains: []string{domain}})
			} else {
				add(LogPathInfo{Path: m})
			}
		}
	}

	// 7. Well-known static paths (always checked — add() deduplicates)
	knownPaths := []string{
		"/var/log/nginx/access.log",
		"/var/log/apache2/access.log",
		"/var/log/apache2/other_vhosts_access.log",
		"/var/log/httpd/access_log",
		"/usr/local/apache/logs/access_log",
		"/var/log/httpd/access.log",
		"/usr/local/lsws/logs/access.log",
		"/var/log/caddy/access.log",
		"/var/log/nginx-access.log",
		"/var/log/access.log",
		// HAProxy (option httplog) through rsyslog: Debian and Ubuntu's
		// package writes this file.
		"/var/log/haproxy.log",
		"/var/log/haproxy/haproxy.log",
	}
	for _, p := range knownPaths {
		if _, err := os.Stat(p); err == nil {
			add(LogPathInfo{Path: p})
		}
	}

	return infos, domainMap
}

// userLogGlobs are per-domain logs under directories that a site user may
// own (a Plesk subscription, a home directory, a vhost root): that user
// could write lines into them, or put a symlink to any file in their place.
var userLogGlobs = []string{
	// Plesk's are in vhosts/system/<domain>/logs (pleskLogInfos).
	"/var/www/vhosts/*/logs/access_log",
	"/var/www/vhosts/*/logs/access.log",
	// Generic per-domain
	"/var/www/*/logs/access.log",
	"/home/*/logs/access.log",
	// OpenLiteSpeed / CyberPanel vhost logs
	"/usr/local/lsws/*/logs/access.log",
	"/home/*/logs/*.access_log",
}

const (
	// maxUserLogs bounds the logs taken from userLogGlobs, and
	// maxUserLogsPerDir those from one directory: a user can create any
	// number of files matching a glob.
	maxUserLogs       = 4000
	maxUserLogsPerDir = 20
	// maxPleskSites bounds the Plesk sites whose logs are followed.
	maxPleskSites = 2000
)

// pleskSiteLogDirs finds the sites' log directories (a variable for the
// tests).
var pleskSiteLogDirs = "/var/www/vhosts/system/*/logs"

// pleskLogNames: each request is in one of the four. The ones nginx passes to
// Apache are in access_ssl_log (HTTPS) and access_log, the ones nginx answers
// itself in proxy_access_ssl_log and proxy_access_log.
var pleskLogNames = []string{"access_ssl_log", "access_log", "proxy_access_ssl_log", "proxy_access_log"}

var pleskSitesCapped sync.Once

// pleskLogInfos returns the Plesk sites' logs, all of a site's or none.
func pleskLogInfos() []LogPathInfo {
	dirs, _ := filepath.Glob(pleskSiteLogDirs)
	if len(dirs) > maxPleskSites {
		pleskSitesCapped.Do(func() {
			log.Printf("[webwatcher] %d Plesk sites: the logs of the first %d are followed", len(dirs), maxPleskSites)
		})
		dirs = dirs[:maxPleskSites]
	}
	var out []LogPathInfo
	for _, dir := range dirs {
		for _, name := range pleskLogNames {
			if info, ok := userLogInfo(filepath.Join(dir, name)); ok {
				out = append(out, info)
			}
		}
	}
	return out
}

// userLogInfo describes the log found as m by its real path; false when it is
// not a regular file.
func userLogInfo(m string) (LogPathInfo, bool) {
	real, err := filepath.EvalSymlinks(m)
	if err != nil {
		return LogPathInfo{}, false
	}
	fi, err := os.Lstat(real)
	if err != nil || !fi.Mode().IsRegular() {
		return LogPathInfo{}, false
	}
	info := LogPathInfo{Path: real, Untrusted: !trustedLogPath(real)}
	// The domain from the name found (vhosts/<domain>/...).
	if domain := extractDomainFromLogPath(m); domain != "" {
		info.Domains = []string{domain}
	} else if domain := extractDomainFromLogPath(real); domain != "" {
		info.Domains = []string{domain}
	}
	return info, true
}

// userLogInfos returns the logs found by userLogGlobs, each by its real
// path (symlinks resolved). One whose file or any directory on its real
// path a user other than the agent's (root) owns or can write to is
// Untrusted; a non-regular file is left out.
func userLogInfos() []LogPathInfo {
	var out []LogPathInfo
	perDir := map[string]int{}
	seen := map[string]bool{}
	for _, pattern := range userLogGlobs {
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			if len(out) >= maxUserLogs {
				return out
			}
			info, ok := userLogInfo(m)
			if !ok || seen[info.Path] {
				continue
			}
			dir := filepath.Dir(info.Path)
			if perDir[dir] >= maxUserLogsPerDir {
				continue
			}
			perDir[dir]++
			seen[info.Path] = true
			out = append(out, info)
		}
	}
	return out
}

// trustedLogPath: the regular file at path, a path without symlinks, and
// every directory above it are owned by the agent's user and not writable
// by group or others (Plesk's own log directories: pleskLogDir).
func trustedLogPath(path string) bool {
	if !trustedLogFile(path) {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if !rootOwnedDir(dir) && !pleskLogDir(dir) {
			return false
		}
		if dir == "/" {
			return true
		}
	}
}

// fileID identifies the file at path by device and inode; "" when it can't
// be read.
func fileID(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("inode:%d:%d", st.Dev, st.Ino)
}

// pleskVhostLogs: where Plesk keeps every site's logs, out of the sites' reach
// (a variable for the tests).
var pleskVhostLogs = regexp.MustCompile(`^/var/www/vhosts/system/[^/]+/logs$`)

// pleskAdminUID is the uid of psaadm, the system user Plesk's own panel runs
// as, or -1 (a variable for the tests).
var pleskAdminUID = func() int {
	if uid := pleskUID.Load(); uid > 0 {
		return int(uid)
	}
	u, err := user.Lookup("psaadm")
	if err != nil {
		return -1
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return -1
	}
	pleskUID.Store(int64(uid))
	return uid
}

// pleskUID is pleskAdminUID once found: it is asked for every log.
var pleskUID atomic.Int64

// pleskLogDir: a site's log directory as Plesk makes it, owned by psaadm
// (0700). Plesk itself administers the server; no site user can write there.
func pleskLogDir(path string) bool {
	if !pleskVhostLogs.MatchString(path) {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == pleskAdminUID()
}

var untrustedLogged sync.Map

// logUntrustedOnce says, once per log, that its lines will not ban.
func logUntrustedOnce(path string) {
	if _, seen := untrustedLogged.LoadOrStore(path, true); !seen {
		log.Printf("[webwatcher] %s: a site user can write to or replace this log; its requests raise events but never a ban", path)
	}
}

// userControlled reports whether a login user (UID_MIN and above, see
// /etc/login.defs) owns the file at path or a directory on its real path,
// or whether one of those directories can be written to by anyone (without
// the sticky bit). The web servers' own users (www-data, nginx, apache)
// are system users: their logs keep acting as before.
func userControlled(path string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false // not there (yet): checked again by the hot reload
	}
	minUID := loginUIDMin()
	for p := real; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return true
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return true
		}
		if int(st.Uid) >= minUID && int(st.Uid) != os.Geteuid() && !pleskLogDir(p) {
			return true
		}
		if fi.IsDir() && fi.Mode().Perm()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return true
		}
		if p == "/" || p == "." {
			return false
		}
	}
}

var (
	uidMinOnce sync.Once
	uidMin     = 1000
)

// loginUIDMin is UID_MIN of /etc/login.defs (1000 when not set; 500 on
// older RHEL).
func loginUIDMin() int {
	uidMinOnce.Do(func() {
		data, err := os.ReadFile("/etc/login.defs")
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "UID_MIN" {
				if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
					uidMin = n
				}
			}
		}
	})
	return uidMin
}

// DetectWebLogPaths returns just the paths (backward compat wrapper).
func DetectWebLogPaths() []string {
	infos, _ := DetectWebLogInfo()
	paths := make([]string, len(infos))
	for i, info := range infos {
		paths[i] = info.Path
	}
	return paths
}

// nginxBlock holds server_name, access_log and root directives from a single nginx server{} block.
type nginxBlock struct {
	serverNames []string
	logPaths    []string
	root        string // the server-level root ("" when unset or not a literal path)
}

// nginxDump runs nginx -T (a variable for the tests).
var nginxDump = func() ([]byte, error) {
	return exec.Command("nginx", "-T").CombinedOutput()
}

// nginxDumpFailure is the last nginx -T failure logged: the log paths are
// detected again every few minutes, and the same failure is logged once.
var nginxDumpFailure struct {
	sync.Mutex
	last string
}

// detectNginxLogInfo parses nginx config to find ALL access_log paths with their server_names.
// Without nginx on the host nothing is logged; a failure of nginx -T is
// logged once until it changes or nginx -T works again.
func detectNginxLogInfo() []LogPathInfo {
	out, err := nginxDump()
	nginxDumpFailure.Lock()
	defer nginxDumpFailure.Unlock()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil // nginx is not installed
		}
		msg := fmt.Sprintf("%v (output: %.200s)", err, string(out))
		if msg != nginxDumpFailure.last {
			nginxDumpFailure.last = msg
			log.Printf("[webwatcher] nginx -T failed: %s", msg)
		}
		return nil
	}
	if nginxDumpFailure.last != "" {
		nginxDumpFailure.last = ""
		log.Printf("[webwatcher] nginx -T works again")
	}
	return nginxBlocksToLogPathInfos(parseNginxBlocks(string(out)), nil)
}

// nginxLogPath is the path of an access_log directive. Plesk writes it
// between quotes.
func nginxLogPath(v string) string {
	return strings.Trim(strings.TrimSuffix(v, ";"), `"'`)
}

// parseNginxBlocks extracts server-block and http-level access_log entries from nginx -T output.
// It does NOT check whether paths exist on disk.
func parseNginxBlocks(output string) []nginxBlock {
	var blocks []nginxBlock
	var current *nginxBlock
	inServer := false
	braceDepth := 0
	serverStartDepth := 0
	globalDepth := 0

	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}

		openBraces := strings.Count(trimmed, "{")
		closeBraces := strings.Count(trimmed, "}")

		prevGlobalDepth := globalDepth
		globalDepth += openBraces - closeBraces

		if !inServer && strings.HasPrefix(trimmed, "server") {
			rest := strings.TrimPrefix(trimmed, "server")
			rest = strings.TrimSpace(rest)
			if rest == "{" || rest == "" || strings.HasPrefix(rest, "{") {
				inServer = true
				current = &nginxBlock{}
				serverStartDepth = prevGlobalDepth
				braceDepth = openBraces - closeBraces
				continue
			}
		}

		if inServer {
			braceDepth += openBraces - closeBraces

			if braceDepth <= 0 {
				if current != nil {
					blocks = append(blocks, *current)
				}
				current = nil
				inServer = false
				continue
			}

			if strings.HasPrefix(trimmed, "server_name ") {
				names := strings.TrimSuffix(strings.TrimPrefix(trimmed, "server_name "), ";")
				for _, n := range strings.Fields(names) {
					n = strings.TrimSpace(n)
					n = strings.Trim(n, "\"'") // Plesk wraps server_name values in quotes
					if n != "" && n != "_" {
						current.serverNames = append(current.serverNames, n)
					}
				}
			}

			if strings.HasPrefix(trimmed, "access_log ") {
				parts := strings.Fields(trimmed)
				if len(parts) >= 2 {
					path := nginxLogPath(parts[1])
					if path != "off" && !strings.HasPrefix(path, "syslog:") && !strings.HasPrefix(path, "|") {
						current.logPaths = append(current.logPaths, path)
					}
				}
			}

			// Only the server's own root: one inside a location serves that location only.
			if braceDepth == 1 && strings.HasPrefix(trimmed, "root ") {
				current.root = literalRoot(strings.TrimSuffix(strings.TrimPrefix(trimmed, "root "), ";"))
			}
		} else {
			if strings.HasPrefix(trimmed, "access_log ") && globalDepth >= 1 {
				parts := strings.Fields(trimmed)
				if len(parts) >= 2 {
					path := nginxLogPath(parts[1])
					if path != "off" && !strings.HasPrefix(path, "syslog:") && !strings.HasPrefix(path, "|") {
						blocks = append(blocks, nginxBlock{logPaths: []string{path}})
					}
				}
			}
		}

		_ = serverStartDepth
	}

	if current != nil && len(current.logPaths) > 0 {
		blocks = append(blocks, *current)
	}

	return blocks
}

var nginxPrefix string
var nginxPrefixOnce sync.Once

func getNginxPrefix() string {
	nginxPrefixOnce.Do(func() {
		out, err := exec.Command("nginx", "-V").CombinedOutput()
		if err != nil {
			return
		}
		re := regexp.MustCompile(`--prefix=(\S+)`)
		if m := re.FindSubmatch(out); len(m) > 1 {
			nginxPrefix = string(m[1])
		}
	})
	return nginxPrefix
}

func resolveNginxRelativePath(relPath string) string {
	var candidates []string
	if prefix := getNginxPrefix(); prefix != "" {
		candidates = append(candidates, filepath.Join(prefix, relPath))
	}
	candidates = append(candidates,
		filepath.Join("/etc/nginx", relPath),
		filepath.Join("/usr/local/nginx", relPath),
		filepath.Join("/opt/nginx", relPath),
		filepath.Join("/usr/share/nginx", relPath),
	)
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// nginxBlocksToLogPathInfos converts parsed nginx blocks to []LogPathInfo.
// If mountMap is non-nil, container-internal paths are first resolved to host paths via it.
// Only paths that exist on the host filesystem are included.
func nginxBlocksToLogPathInfos(blocks []nginxBlock, mountMap map[string]string) []LogPathInfo {
	pathDomains := make(map[string]map[string]bool)
	for _, block := range blocks {
		for _, lp := range block.logPaths {
			hostPath := lp
			if mountMap != nil {
				hostPath = hostPathInMount(lp, mountMap) // inside a mount, without a symlink out of it
				if hostPath == "" {
					continue
				}
			}
			if !filepath.IsAbs(hostPath) {
				resolved := resolveNginxRelativePath(hostPath)
				if resolved == "" {
					continue
				}
				hostPath = resolved
			}
			if _, err := os.Stat(hostPath); err != nil {
				continue
			}
			if pathDomains[hostPath] == nil {
				pathDomains[hostPath] = make(map[string]bool)
			}
			for _, name := range block.serverNames {
				pathDomains[hostPath][name] = true
			}
		}
	}

	var result []LogPathInfo
	for path, domainSet := range pathDomains {
		var domains []string
		for d := range domainSet {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		result = append(result, LogPathInfo{Path: path, Domains: domains})
	}

	return result
}

// CollectAllWebServerDomains returns every domain name found in nginx server_name
// and Apache ServerName/ServerAlias directives, regardless of whether those blocks
// have an access_log directive.  This catches Plesk/cPanel domain aliases that share
// the parent vhost's log file and would otherwise not appear in monitored_domains.
func CollectAllWebServerDomains() []string {
	domainSet := make(map[string]bool)

	// nginx: parse all server blocks for server_name values
	if out, err := exec.Command("nginx", "-T").CombinedOutput(); err == nil {
		for _, block := range parseNginxBlocks(string(out)) {
			for _, name := range block.serverNames {
				domainSet[name] = true
			}
		}
	}

	// Apache: parse all vhost configs for ServerName/ServerAlias
	for _, vhost := range allApacheVhosts() {
		for _, d := range vhost.serverNames {
			domainSet[d] = true
		}
	}

	// Filter out wildcard entries
	var domains []string
	for d := range domainSet {
		if d != "" && d != "_" && d != "*" && !strings.HasPrefix(d, "*.") {
			domains = append(domains, d)
		}
	}
	sort.Strings(domains)
	return domains
}

// allApacheVhosts parses the VirtualHost blocks of every Apache vhost
// config (none when Apache is not installed).
func allApacheVhosts() []apacheVhost {
	apacheInstalled := false
	for _, cmd := range []string{"apache2ctl", "apachectl", "httpd"} {
		if _, err := exec.LookPath(cmd); err == nil {
			apacheInstalled = true
			break
		}
	}
	if !apacheInstalled {
		return nil
	}
	configFiles := []string{
		"/etc/apache2/apache2.conf",
		"/etc/httpd/conf/httpd.conf",
		"/usr/local/apache/conf/httpd.conf",
	}
	for _, pattern := range []string{
		"/etc/apache2/sites-enabled/*.conf",
		"/etc/httpd/conf.d/*.conf",
		"/etc/apache2/conf-enabled/*.conf",
		"/etc/apache2/plesk.conf.d/vhosts/*.conf",
		"/var/www/vhosts/system/*/conf/*.conf",
	} {
		if matches, err := filepath.Glob(pattern); err == nil {
			configFiles = append(configFiles, matches...)
		}
	}
	var vhosts []apacheVhost
	for _, cf := range configFiles {
		data, err := os.ReadFile(cf)
		if err != nil {
			continue
		}
		vhosts = append(vhosts, parseApacheVhosts(string(data))...)
	}
	return vhosts
}

// SiteRoot is a server block or virtual host with its exact names and its
// document root.
type SiteRoot struct {
	Names []string
	Root  string
}

// DetectSiteRoots lists the nginx server blocks (nginx -T) and Apache
// virtual hosts that have both a name and a literal document root, nginx
// first, each in configuration order. Default servers without a name are
// left out; wildcard and regular expression names are kept as written (a
// caller matching exact names never matches them).
func DetectSiteRoots() []SiteRoot {
	var out []SiteRoot
	if _, err := exec.LookPath("nginx"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		dump, err := exec.CommandContext(ctx, "nginx", "-T").Output()
		cancel()
		if err == nil {
			out = append(out, nginxSiteRoots(parseNginxBlocks(string(dump)))...)
		}
	}
	for _, v := range allApacheVhosts() {
		if len(v.serverNames) > 0 && v.docRoot != "" {
			out = append(out, SiteRoot{Names: v.serverNames, Root: v.docRoot})
		}
	}
	return out
}

func nginxSiteRoots(blocks []nginxBlock) []SiteRoot {
	var out []SiteRoot
	for _, b := range blocks {
		if len(b.serverNames) > 0 && b.root != "" {
			out = append(out, SiteRoot{Names: b.serverNames, Root: b.root})
		}
	}
	return out
}

// literalRoot is a root or DocumentRoot value as an absolute path, quotes
// removed; "" for anything with a variable or not absolute.
func literalRoot(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if !filepath.IsAbs(v) || strings.ContainsAny(v, "$ \t") {
		return ""
	}
	return filepath.Clean(v)
}

// resolveApacheEnvVars expands ${APACHE_LOG_DIR} in a path by parsing /etc/apache2/envvars.
func resolveApacheEnvVars(path string) string {
	if !strings.Contains(path, "${") && !strings.Contains(path, "$APACHE") {
		return path
	}

	logDir := ""
	for _, envFile := range []string{"/etc/apache2/envvars", "/etc/sysconfig/httpd"} {
		data, err := os.ReadFile(envFile)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			line = strings.TrimPrefix(line, "export ")
			if strings.HasPrefix(line, "APACHE_LOG_DIR=") {
				val := strings.TrimPrefix(line, "APACHE_LOG_DIR=")
				val = strings.Trim(val, "\"'")
				// Handle ${var:-default} syntax
				if strings.Contains(val, ":-") {
					if idx := strings.Index(val, ":-"); idx >= 0 {
						end := strings.Index(val[idx:], "}")
						if end > 0 {
							val = val[idx+2 : idx+end]
						}
					}
				}
				if val != "" && !strings.Contains(val, "$") {
					logDir = val
				}
			}
		}
		if logDir != "" {
			break
		}
	}

	if logDir == "" {
		for _, candidate := range []string{"/var/log/apache2", "/var/log/httpd"} {
			if fi, err := os.Stat(candidate); err == nil && fi.IsDir() {
				logDir = candidate
				break
			}
		}
	}

	if logDir == "" {
		return path
	}

	path = strings.ReplaceAll(path, "${APACHE_LOG_DIR}", logDir)
	path = strings.ReplaceAll(path, "$APACHE_LOG_DIR", logDir)
	return path
}

// detectApacheLogInfo parses apache config to find ALL CustomLog paths with their ServerNames.
func detectApacheLogInfo() []LogPathInfo {
	apacheInstalled := false
	for _, cmd := range []string{"apache2ctl", "apachectl", "httpd"} {
		if _, err := exec.LookPath(cmd); err == nil {
			apacheInstalled = true
			break
		}
	}
	if !apacheInstalled {
		return nil
	}

	configFiles := []string{
		"/etc/apache2/apache2.conf",
		"/etc/httpd/conf/httpd.conf",
		"/usr/local/apache/conf/httpd.conf",
	}
	vhostFiles, _ := filepath.Glob("/etc/apache2/sites-enabled/*.conf")
	configFiles = append(configFiles, vhostFiles...)
	vhostFiles2, _ := filepath.Glob("/etc/httpd/conf.d/*.conf")
	configFiles = append(configFiles, vhostFiles2...)
	confFiles, _ := filepath.Glob("/etc/apache2/conf-enabled/*.conf")
	configFiles = append(configFiles, confFiles...)

	pathDomains := make(map[string]map[string]bool)

	for _, cf := range configFiles {
		data, err := os.ReadFile(cf)
		if err != nil {
			continue
		}
		for _, vhost := range parseApacheVhosts(string(data)) {
			for _, lp := range vhost.logPaths {
				lp = resolveApacheEnvVars(lp)
				if _, err := os.Stat(lp); err != nil {
					continue
				}
				if pathDomains[lp] == nil {
					pathDomains[lp] = make(map[string]bool)
				}
				for _, d := range vhost.serverNames {
					pathDomains[lp][d] = true
				}
			}
		}
	}

	var result []LogPathInfo
	for path, domainSet := range pathDomains {
		var domains []string
		for d := range domainSet {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		result = append(result, LogPathInfo{Path: path, Domains: domains})
	}
	return result
}

type apacheVhost struct {
	serverNames []string
	logPaths    []string
	docRoot     string // DocumentRoot ("" when unset or not a literal path)
}

// isBandwidthLog reports whether a CustomLog directive points at a bandwidth
// accounting file rather than an access log. HestiaCP/VestaCP emit two CustomLog
// lines per vhost — the real "combined" log plus a "<domain>.bytes" file written
// with the "bytes" format. The latter holds byte counters, not HTTP requests, so
// tailing it finds nothing and wastes a watcher on every vhost.
func isBandwidthLog(path string, parts []string) bool {
	if strings.HasSuffix(path, ".bytes") {
		return true
	}
	return len(parts) >= 3 && strings.Trim(parts[2], "\"") == "bytes"
}

// parseApacheVhosts extracts ServerName/ServerAlias + CustomLog pairs from Apache config.
func parseApacheVhosts(content string) []apacheVhost {
	var results []apacheVhost
	var current *apacheVhost

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)

		if strings.HasPrefix(lower, "<virtualhost") {
			current = &apacheVhost{}
			continue
		}
		if strings.HasPrefix(lower, "</virtualhost") {
			if current != nil {
				results = append(results, *current)
				current = nil
			}
			continue
		}

		if current == nil {
			// Outside VirtualHost — capture global CustomLog
			if strings.HasPrefix(trimmed, "CustomLog ") {
				parts := strings.Fields(trimmed)
				if len(parts) >= 2 {
					path := strings.Trim(parts[1], "\"")
					if !strings.HasPrefix(path, "|") && !strings.HasPrefix(path, "syslog:") && !isBandwidthLog(path, parts) {
						results = append(results, apacheVhost{logPaths: []string{path}})
					}
				}
			}
			continue
		}

		if strings.HasPrefix(lower, "servername ") {
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				current.serverNames = append(current.serverNames, parts[1])
			}
		}
		if strings.HasPrefix(lower, "serveralias ") {
			parts := strings.Fields(trimmed)
			for _, alias := range parts[1:] {
				current.serverNames = append(current.serverNames, alias)
			}
		}
		if strings.HasPrefix(trimmed, "CustomLog ") {
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				path := strings.Trim(parts[1], "\"")
				if !strings.HasPrefix(path, "|") && !strings.HasPrefix(path, "syslog:") && !isBandwidthLog(path, parts) {
					current.logPaths = append(current.logPaths, path)
				}
			}
		}
		if strings.HasPrefix(lower, "documentroot ") {
			current.docRoot = literalRoot(trimmed[len("documentroot "):])
		}
	}
	return results
}

// ── cPanel domlog detection ─────────────────────────────────────────

// detectCpanelDomlogs finds per-domain access logs in cPanel's domlogs directory.
// cPanel stores individual access logs at /usr/local/apache/domlogs/<domain>
// (symlinked from /var/log/apache2/domlogs/ on some setups); the HTTPS
// requests of a domain go to <domain>-ssl_log next to it, and some versions
// keep them in a directory per account (domlogs/<user>/). Apache and
// LiteSpeed Enterprise (which reads Apache's configuration) both write them.
func detectCpanelDomlogs() []LogPathInfo {
	for _, dir := range []string{"/usr/local/apache/domlogs", "/var/log/apache2/domlogs"} {
		if result := cpanelDomlogsIn(dir); len(result) > 0 {
			log.Printf("[webwatcher] detected %d cPanel domlogs in %s", len(result), dir)
			return result // found domlogs, no need to check other dirs
		}
	}
	return nil
}

// maxCpanelDomlogs bounds the logs taken from a domlogs directory.
const maxCpanelDomlogs = 4000

// cpanelDomlogsIn lists the access logs of a cPanel domlogs directory and
// of its per-account directories, each file once (through symlinks too).
func cpanelDomlogsIn(dir string) []LogPathInfo {
	var result []LogPathInfo
	seen := map[string]bool{}
	var scan func(d string, depth int)
	scan = func(d string, depth int) {
		entries, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if len(result) >= maxCpanelDomlogs {
				return
			}
			name := entry.Name()
			path := filepath.Join(d, name)
			if strings.HasPrefix(name, ".") {
				continue
			}
			if entry.IsDir() {
				if depth == 0 && rootOwnedDir(path) {
					scan(path, 1)
				}
				continue
			}
			domain, ok := cpanelDomlogDomain(name)
			if !ok {
				continue
			}
			info, err := os.Stat(path)
			if err != nil || info.IsDir() || info.Size() == 0 {
				continue
			}
			// In an account's directory only the web server's own files:
			// regular (no symlink), owned by the agent's user (root), not
			// writable by others. Lines written by someone else could ban any
			// address.
			if depth == 1 && !trustedLogFile(path) {
				continue
			}
			// An account's directory also keeps old logs: only those still
			// written (the hot reload picks up one that starts again).
			if depth == 1 && time.Since(info.ModTime()) > 7*24*time.Hour {
				continue
			}
			real := path
			if r, err := filepath.EvalSymlinks(path); err == nil {
				real = r
			}
			if seen[real] {
				continue
			}
			seen[real] = true
			result = append(result, LogPathInfo{Path: path, Domains: []string{domain}})
		}
	}
	scan(dir, 0)
	return result
}

// cpanelDomlogDomain: the domain of a domlogs file name (example.com, the
// HTTPS log example.com-ssl_log), false for what is not an access log
// (bandwidth and FTP logs, rotated or compressed copies).
func cpanelDomlogDomain(name string) (string, bool) {
	if name == "ftpxferlog" || strings.HasSuffix(name, "-bytes_log") || strings.HasSuffix(name, "-ftp_log") {
		return "", false
	}
	for _, suffix := range []string{".gz", ".bz2", ".xz", ".zip", ".bkup", ".offset", ".tmp", ".old"} {
		if strings.HasSuffix(name, suffix) {
			return "", false
		}
	}
	domain := strings.TrimSuffix(name, "-ssl_log")
	// The filename IS the domain name in cPanel domlogs; one ending in a
	// number (example.com.1, example.com.20260101) is a rotated copy.
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	if !strings.ContainsRune(domain, '.') || strings.ContainsAny(domain, " /_") || !isTLDLabel(tld) {
		return "", false
	}
	return domain, true
}

// isTLDLabel: letters only, or an IDN label (xn--).
func isTLDLabel(s string) bool {
	if strings.HasPrefix(s, "xn--") {
		return len(s) > 4
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return len(s) >= 2
}

// rootOwnedDir: a directory owned by the agent's user and not writable by
// group or others.
func rootOwnedDir(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && fi.Mode().Perm()&0o022 == 0 && ownedByMe(fi)
}

// trustedLogFile: a regular file (not a symlink) owned by the agent's user,
// not writable by group or others.
func trustedLogFile(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o022 == 0 && ownedByMe(fi)
}

func ownedByMe(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// ── Docker container log detection ──────────────────────────────────

// detectDockerLogInfo finds web server access logs inside Docker containers.
// Containers are selected for monitoring if they match one of:
//  1. Image name contains a web keyword (nginx, apache, httpd, caddy, openresty, traefik)
//  2. Label `infrafence.monitor=true` is present (overrides image detection)
//
// Log path resolution order:
//  1. Label `infrafence.log-path` — explicit host path(s), comma-separated
//  2. `docker exec nginx -T` — parses nginx config for log directives
//  3. Fallback: scan bind-mounted directories for *access*.log files
//
// Traefik and Caddy proxy containers get neither 2 nor 3 (no nginx in them,
// JSON logs): the domains behind them come from labels (internal/proxysites).
//
// Supported labels:
//
//	infrafence.monitor=true     — force-monitor this container (even if not a web image)
//	infrafence.monitor=false    — skip this container (even if it matches a web image)
//	infrafence.log-path=/path   — explicit host log path(s), comma-separated
//	infrafence.waf=true         — (informational) reported in heartbeat, WAF config comes from panel
//	infrafence.domain=example   — associate domain(s) with this container's logs, comma-separated
func detectDockerLogInfo() ([]LogPathInfo, map[string]bool) {
	filesFor := make(map[string]bool) // containers whose logs were found as files
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, filesFor
	}

	out, err := exec.Command("docker", "ps",
		"--format", "{{.ID}}|{{.Image}}|{{.Names}}|{{.Labels}}",
		"--filter", "status=running",
	).Output()
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return nil, filesFor
	}

	webKeywords := []string{"nginx", "apache", "httpd", "caddy", "openresty", "traefik"}
	seen := make(map[string]bool)
	var result []LogPathInfo

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "|", 4)
		if len(parts) < 3 {
			continue
		}
		id, image, name := parts[0], strings.ToLower(parts[1]), parts[2]
		rawLabels := ""
		if len(parts) >= 4 {
			rawLabels = parts[3]
		}

		labels := parseDockerLabels(rawLabels)

		// Label-based override: infrafence.monitor=false skips, =true forces
		if v, ok := labels["infrafence.monitor"]; ok {
			if v == "false" || v == "0" || v == "no" {
				continue
			}
		}

		// Determine if this is a web container
		isWeb := false
		if v, ok := labels["infrafence.monitor"]; ok && (v == "true" || v == "1" || v == "yes") {
			isWeb = true
			log.Printf("[webwatcher] docker: container %s selected via infrafence.monitor label", name)
		}
		if !isWeb {
			for _, kw := range webKeywords {
				if strings.Contains(image, kw) {
					isWeb = true
					break
				}
			}
		}
		if !isWeb {
			continue
		}

		// Label: infrafence.domain — explicit domain association
		var labelDomains []string
		if d, ok := labels["infrafence.domain"]; ok && d != "" {
			for _, dom := range strings.Split(d, ",") {
				dom = strings.TrimSpace(dom)
				if dom != "" {
					labelDomains = append(labelDomains, dom)
				}
			}
		}

		// Label: infrafence.log-path — explicit host path(s), highest priority
		if lp, ok := labels["infrafence.log-path"]; ok && lp != "" {
			for _, p := range strings.Split(lp, ",") {
				p = strings.TrimSpace(p)
				filesFor[name] = true
				if p != "" && !seen[p] {
					seen[p] = true
					result = append(result, LogPathInfo{Path: p, Domains: labelDomains})
					log.Printf("[webwatcher] docker: watching %s from container %s (infrafence.log-path label)", p, name)
				}
			}
			continue // explicit path set — skip auto-detection
		}

		// Traefik and Caddy (Coolify's coolify-proxy, for one) run no
		// nginx: their access logs are found from their configuration
		// through the Docker API (detectDockerSources).
		if proxysites.Flavour(image) != "" {
			continue
		}

		mounts := dockerBindMounts(id)

		// Primary: run nginx -T inside the container to get precise paths + domain names.
		if nginxOut, err := exec.Command("docker", "exec", name, "nginx", "-T").CombinedOutput(); err == nil {
			for _, info := range nginxBlocksToLogPathInfos(parseNginxBlocks(string(nginxOut)), mounts) {
				filesFor[name] = true
				if !seen[info.Path] {
					seen[info.Path] = true
					if len(labelDomains) > 0 {
						info.Domains = append(info.Domains, labelDomains...)
					}
					result = append(result, info)
					log.Printf("[webwatcher] docker: watching %s from container %s", info.Path, name)
				}
			}
			continue // nginx -T worked; skip the generic fallback below
		}

		// Fallback: scan host-side bind-mount directories for *access*.log files.
		for _, hostDir := range mounts {
			entries, err := os.ReadDir(hostDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				// Regular files only: the container writes to the mount,
				// and a symlink or a FIFO there must not be followed.
				if !e.Type().IsRegular() {
					continue
				}
				lower := strings.ToLower(e.Name())
				if strings.Contains(lower, "access") && strings.HasSuffix(lower, ".log") {
					hostPath := filepath.Join(hostDir, e.Name())
					filesFor[name] = true
					if !seen[hostPath] {
						seen[hostPath] = true
						result = append(result, LogPathInfo{Path: hostPath, Domains: labelDomains})
						log.Printf("[webwatcher] docker: watching %s (mount scan, container %s)", hostPath, name)
					}
				}
			}
		}
	}

	return result, filesFor
}

// parseDockerLabels parses the comma-separated key=value label string from `docker ps --format {{.Labels}}`.
func parseDockerLabels(raw string) map[string]string {
	labels := make(map[string]string)
	if raw == "" {
		return labels
	}
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if eq := strings.IndexByte(pair, '='); eq > 0 {
			labels[pair[:eq]] = pair[eq+1:]
		}
	}
	return labels
}

// dockerBindMounts returns a containerPath→hostPath map for a container's bind mounts.
func dockerBindMounts(containerID string) map[string]string {
	out, err := exec.Command("docker", "inspect",
		"--format", "{{range .Mounts}}{{if eq .Type \"bind\"}}{{.Destination}}|{{.Source}}\n{{end}}{{end}}",
		containerID,
	).Output()
	if err != nil {
		return nil
	}
	m := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		p := strings.SplitN(line, "|", 2)
		if len(p) == 2 && p[0] != "" && p[1] != "" {
			m[p[0]] = p[1]
		}
	}
	return m
}

// resolveDockerMount translates a container-internal file path to its host bind-mount path.
// Uses longest-prefix matching across the mount table. Returns "" if no mount covers the path.
func resolveDockerMount(containerPath string, mounts map[string]string) string {
	// Cleaned first: "/var/log/nginx/../../../etc/x" is /etc/x, in no mount.
	containerPath = filepath.Clean(containerPath)
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(mounts))
	for k, v := range mounts {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return len(pairs[i].k) > len(pairs[j].k) // longest prefix first
	})
	for _, p := range pairs {
		if containerPath == p.k || strings.HasPrefix(containerPath, p.k+"/") {
			rel := strings.TrimPrefix(containerPath, p.k)
			return filepath.Join(p.v, rel)
		}
	}
	return ""
}

// ── WebWatcher lifecycle ────────────────────────────────────────────

// NewWebWatcher creates a watcher for web server access logs.
func NewWebWatcher(paths []string, domainMap map[string][]string, onBan BanFunc, onEvent EventFunc) *WebWatcher {
	if domainMap == nil {
		domainMap = make(map[string][]string)
	}
	return &WebWatcher{
		logPaths:      paths,
		domainMap:     domainMap,
		onBan:         onBan,
		onEvent:       onEvent,
		attempts:      make(map[string][]time.Time),
		banned:        make(map[string]bool),
		whitelist:     make(map[string]bool),
		scorer:        NewBotScoreTracker(),
		scoredActions: make(map[string]string),
		recentScores:  make(map[string]time.Time),
		parseStats:    make(map[string]*parseFileStats),
		fcrdns:          newFcrdnsCache(24 * time.Hour),
		portScanResults: newPortScanCache(24 * time.Hour),
		activePaths:   make(map[string]context.CancelFunc),
		sources:       make(map[string]LogPathInfo),
		cfWarned:      make(map[string]bool),
		flood:         newFloodState(),
		floodBacklog:  make(map[string]bool),
	}
}

// SetOnScoredBan sets a callback for score-based bans (with duration).
// RequestsAnalyzed returns and resets the request counter since last call.
func (w *WebWatcher) RequestsAnalyzed() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	count := w.requestsAnalyzed
	w.requestsAnalyzed = 0
	return count
}

func (w *WebWatcher) SetOnScoredBan(fn ScoredBanFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onScoredBan = fn
}

// SetModsecDedup sets the ModSecurity dedup tracker. When set, the WAF log watcher
// skips events for IPs that ModSecurity already reported (avoids duplicate events).
func (w *WebWatcher) SetModsecDedup(d interface{ ShouldSkip(ip string) bool }) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.modsecDedup = d
}

// SetPortScanEnabled enables reverse port scanning of client IPs.
// When enabled, bot_unknown events include open port data as a bot signal.
func (w *WebWatcher) SetPortScanEnabled(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.portScanEnabled = enabled
	if enabled {
		log.Printf("[webwatcher] reverse port scanning enabled")
	}
}

// SetCheckIP sets a callback for immediate ban (e.g. geoblocking).
func (w *WebWatcher) SetCheckIP(fn CheckIPFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.checkIP = fn
}

// UpdateWhitelist replaces the whitelist.
func (w *WebWatcher) UpdateWhitelist(ips []string, cidrs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.whitelist = make(map[string]bool, len(ips))
	for _, ip := range ips {
		w.whitelist[ip] = true
	}

	w.wlNets = make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err == nil {
			w.wlNets = append(w.wlNets, ipNet)
		}
	}
}

func (w *WebWatcher) isWhitelisted(ip string) bool {
	if w.whitelist[ip] {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range w.wlNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// Run starts tailing all access logs. Blocks indefinitely.
func (w *WebWatcher) Run() {
	if len(w.logPaths) == 0 {
		details := map[string]string{
			"reason": "no_web_logs_found",
			"hint":   "Mount your container log directory to the host (e.g. /var/log/nginx:/var/log/nginx) or set WEB_LOG_PATH in the agent systemd unit",
		}
		if hints := CurrentWebLogHints(); len(hints) > 0 {
			// A reverse proxy writes no access log (Coolify's, for one): what
			// to add was logged with the proxy (weblog_sources.go).
			h := hints[0]
			details["reason"] = h.Reason
			details["server"] = h.Server
			details["container"] = h.Container
			if len(h.Settings) > 0 {
				details["hint"] = "Add to the proxy's command: " + strings.Join(h.Settings, " ")
				if h.Platform == "coolify" {
					details["hint"] = "In Coolify, Servers > this server > Proxy > Configuration, add to the command: " + strings.Join(h.Settings, " ") + " (then restart the proxy)"
				}
			}
			// Report to the panel so users can see the issue without SSH access.
			go w.onEvent("0.0.0.0", "waf_disabled", "warning", details)
		}
		// Otherwise no web server runs here (a mail or database server, say):
		// nothing to report, as before (main logged that no log was found).
		// A log that appears later (an access log turned on) is picked up
		// by the hot reload.
		go w.cleanupLoop()
		go w.hotReloadLoop()
		select {}
	}

	// Startup logging with domain info
	totalDomains := 0
	for _, p := range w.logPaths {
		if src := w.sources[p]; src.Container != "" || src.Server != "" {
			log.Printf("[webwatcher] reading %s: %s", p, describeSource(src))
		}
		if domains, ok := w.domainMap[p]; ok && len(domains) > 0 {
			log.Printf("[webwatcher] watching %s (%s)", p, strings.Join(domains, ", "))
			totalDomains += len(domains)
		} else {
			log.Printf("[webwatcher] watching %s", p)
		}
	}
	if totalDomains > 0 {
		log.Printf("[webwatcher] monitoring %d log file(s) covering %d domain(s)", len(w.logPaths), totalDomains)
	}

	// Periodic cleanup of stale attempts
	go w.cleanupLoop()

	// Hot-reload of new log files every 5 minutes
	go w.hotReloadLoop()

	// Start a goroutine per log file
	for _, p := range w.logPaths {
		w.startTailGoroutine(p)
	}

	// Block forever
	select {}
}

// startTailGoroutine launches a tailing goroutine for a log file if not already active.
func (w *WebWatcher) startTailGoroutine(path string) {
	w.mu.Lock()
	if _, exists := w.activePaths[path]; exists {
		w.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.activePaths[path] = cancel
	w.mu.Unlock()

	go func() {
		defer func() {
			w.mu.Lock()
			delete(w.activePaths, path)
			w.mu.Unlock()
		}()

		container := strings.HasPrefix(path, containerLogPrefix)
		delay, lastErr := 5*time.Second, ""
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			start := time.Now()
			if err := w.tailRecovered(ctx, path); err != nil {
				if ctx.Err() != nil {
					return
				}
				if !container {
					// Logged when the error changes (a log replaced by a
					// symlink fails the same way every time).
					if msg := err.Error(); msg != lastErr {
						lastErr = msg
						log.Printf("[webwatcher] %s error: %v — retrying in 5s", filepath.Base(path), err)
					}
					time.Sleep(5 * time.Second)
					continue
				}
				// A container's output: a stopped container or a log driver
				// the API cannot read fails again at once, so the wait
				// doubles up to 5 minutes, and an error is logged once.
				if time.Since(start) > time.Minute {
					delay = 5 * time.Second
				}
				if msg := err.Error(); msg != lastErr {
					lastErr = msg
					log.Printf("[webwatcher] %s: %v — retrying in %s (longer while it fails)", path, err, delay)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
				if delay *= 2; delay > 5*time.Minute {
					delay = 5 * time.Minute
				}
			}
		}
	}()
}

// tailRecovered is tailWithContext with a panic turned into an error, so
// the tail is retried instead of the agent stopping.
func (w *WebWatcher) tailRecovered(ctx context.Context, path string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return w.tailWithContext(ctx, path)
}

// hotReloadLoop periodically re-detects log paths and starts tailing new ones.
func (w *WebWatcher) hotReloadLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		newInfos, newDomainMap := DetectWebLogInfo()

		newPathSet := make(map[string]bool)
		for _, info := range newInfos {
			newPathSet[info.Path] = true
		}

		w.mu.Lock()

		// Update domain map
		for path, domains := range newDomainMap {
			w.domainMap[path] = domains
		}
		w.knownDomains = nil
		w.setSourcesLocked(newInfos)

		// Find new paths not yet being watched
		var toStart []string
		for _, info := range newInfos {
			if _, exists := w.activePaths[info.Path]; !exists {
				toStart = append(toStart, info.Path)
				w.logPaths = append(w.logPaths, info.Path)
			}
		}

		// Find removed paths to stop
		var toStop []string
		for path, cancel := range w.activePaths {
			if !newPathSet[path] {
				cancel()
				toStop = append(toStop, path)
			}
		}

		w.mu.Unlock()

		for _, path := range toStart {
			domainStr := ""
			if domains, ok := newDomainMap[path]; ok && len(domains) > 0 {
				domainStr = " (" + strings.Join(domains, ", ") + ")"
			}
			log.Printf("[webwatcher] new log detected: %s%s", path, domainStr)
			w.startTailGoroutine(path)
		}

		for _, path := range toStop {
			log.Printf("[webwatcher] log removed, stopped watching: %s", filepath.Base(path))
		}
	}
}

func (w *WebWatcher) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		w.mu.Lock()
		now := time.Now()
		for key, times := range w.attempts {
			var recent []time.Time
			for _, t := range times {
				if now.Sub(t) <= 5*time.Minute {
					recent = append(recent, t)
				}
			}
			if len(recent) == 0 {
				delete(w.attempts, key)
			} else {
				w.attempts[key] = recent
			}
		}
		// Cap total entries to prevent unbounded memory growth
		if len(w.attempts) > 50000 {
			w.attempts = make(map[string][]time.Time)
		}
		w.mu.Unlock()
		w.pruneFlood()
	}
}

// Some access logs are in directories a site user writes to (/home/*/logs):
// the tail reads at most maxTailRead bytes at a time, and a line that has
// no end after maxTailLine bytes is dropped, so a huge or sparse file
// cannot exhaust the agent's memory.
const (
	maxTailRead = 2 * floodBacklogBytes
	maxTailLine = 1 << 20
)

// openLogFile opens the access log at path for reading: a regular file
// only, so a FIFO (which would block) or a device such as /dev/zero put
// in its place is refused. With noSymlinks (an Untrusted log), no element
// of path may be a symlink: a site user cannot make root read another
// file in its place.
func openLogFile(path string, noSymlinks bool) (*os.File, error) {
	var f *os.File
	var err error
	if noSymlinks {
		f, err = openNoSymlinks(path)
	} else {
		f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	// A regular file: back to blocking reads.
	if rc, err := f.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = syscall.SetNonblock(int(fd), false) })
	}
	return f, nil
}

// openNoSymlinks opens the file at path, an absolute path, from / one
// element at a time without following a symlink (O_NOFOLLOW), the last one
// without blocking.
func openNoSymlinks(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("%s is not a clean absolute path", path)
	}
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	elems := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, name := range elems {
		flags := dirFlags
		if i == len(elems)-1 {
			flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		}
		next, err := unix.Openat(fd, name, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// testHookCaughtUp runs, in tests only, when a tail has read a backlog to
// its end.
var testHookCaughtUp func(logPath string)

// tailWithContext follows a single access log file, respecting context cancellation.
func (w *WebWatcher) tailWithContext(ctx context.Context, logPath string) error {
	if name, ok := strings.CutPrefix(logPath, containerLogPrefix); ok {
		return w.tailContainer(ctx, logPath, name)
	}
	w.mu.Lock()
	untrusted := w.sources[logPath].Untrusted
	w.mu.Unlock()
	f, err := openLogFile(logPath, untrusted)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	// Each read opens the file again: kept open, this one would hold the disk
	// space of the log after it is rotated and deleted.
	f.Close()
	if err != nil {
		return err
	}

	// WEBLOG_REPLAY=1 → process the entire existing file (for testing/backfill)
	var offset int64
	replay := os.Getenv("WEBLOG_REPLAY") == "1"
	if replay {
		offset = 0
		log.Printf("[webwatcher] REPLAY mode: processing %s from beginning (%d bytes)", filepath.Base(logPath), fi.Size())
	} else {
		offset = fi.Size()
	}

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	// The file being read: a log rotated by renaming it and creating a new
	// one is read from the start, even when the new one has grown past the
	// old offset by the next tick.
	cur := fi

	var partial string
	// skipLine: the end of a line dropped as too long is still to come.
	// catchingUp: the tail is reading lines of the past (a replay, a tail
	// held up), over as many reads as that takes.
	skipLine, catchingUp := false, replay

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}

		// A log found Untrusted since the tail started is read as one.
		w.mu.Lock()
		untrusted = untrusted || w.sources[logPath].Untrusted
		w.mu.Unlock()
		if untrusted {
			fi, err = os.Lstat(logPath)
		} else {
			fi, err = os.Stat(logPath)
		}
		if err != nil {
			return err
		}

		size := fi.Size()
		if !os.SameFile(fi, cur) {
			cur, offset, partial, skipLine = fi, 0, "", false // rotated: a new file
		}
		if size <= offset {
			if size < offset {
				offset = 0 // rotated
			}
			continue
		}

		readF, err := openLogFile(logPath, untrusted)
		if err != nil {
			return err
		}

		readF.Seek(offset, io.SeekStart)
		if size-offset > floodBacklogBytes {
			catchingUp = true
		}
		// The rest, if more, on the next ticks.
		buf := make([]byte, min(size-offset, maxTailRead))
		n, err := io.ReadFull(readF, buf)
		readF.Close()

		if n > 0 {
			partial += string(buf[:n])
			offset += int64(n)

			// Lines of the past read at once (a replay, a tail that was held
			// up) would all count as this second's requests for http_flood.
			backlog := catchingUp
			if offset >= size {
				catchingUp = false
			}
			if backlog {
				w.setFloodBacklog(logPath, true)
			}
			if skipLine {
				if idx := strings.IndexByte(partial, '\n'); idx < 0 {
					partial = ""
				} else {
					partial, skipLine = partial[idx+1:], false
				}
			}
			for {
				idx := strings.IndexByte(partial, '\n')
				if idx < 0 {
					break
				}
				w.processLine(logPath, partial[:idx])
				partial = partial[idx+1:]
			}
			if len(partial) > maxTailLine {
				// No access log line is that long: dropped, up to its end.
				partial, skipLine = "", true
			}
			if backlog {
				w.setFloodBacklog(logPath, false)
				if !catchingUp && testHookCaughtUp != nil {
					testHookCaughtUp(logPath)
				}
			}
		}

		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
	}
}

// ── Log parsing ─────────────────────────────────────────────────────

// accessLogEntry holds parsed fields from an access log line.
type accessLogEntry struct {
	ip        string
	method    string
	uri       string
	status    int
	bodySize  int
	referer   string
	userAgent string
	domain    string // extracted from vhost_combined format (domain:port IP ...)
	user      string // the authenticated user the web server logged, "" for none

	format         string // formatCombined, formatTraefikJSON, ... (weblog_formats.go)
	forwardedFor   string // X-Forwarded-For, when the format logs it
	cfConnectingIP string // CF-Connecting-IP, when the format logs it
	router         string // Traefik's router
}

// parseAccessLog parses a combined log format line without regex.
// Supports two formats:
//
//   Standard:       IP - - [timestamp] "METHOD URI PROTO" STATUS SIZE "REFERER" "USER-AGENT"
//   vhost_combined: DOMAIN:PORT IP - - [timestamp] "METHOD URI PROTO" STATUS SIZE "REFERER" "USER-AGENT"
func parseAccessLog(line string) (accessLogEntry, bool) {
	var e accessLogEntry

	// Extract first field
	spaceIdx := strings.IndexByte(line, ' ')
	if spaceIdx < 0 {
		return e, false
	}
	firstField := line[:spaceIdx]

	// Check if first field is a domain (vhost_combined format)
	// A domain contains a dot but is NOT an IP address (IPs are digits+dots only, or contain ':' for IPv6)
	if isVhostField(firstField) {
		// vhost_combined: strip optional :port from domain
		e.domain = firstField
		if colonIdx := strings.LastIndexByte(e.domain, ':'); colonIdx > 0 {
			// Only strip if after colon is a number (port), not part of IPv6
			port := e.domain[colonIdx+1:]
			if len(port) <= 5 && len(port) > 0 && port[0] >= '0' && port[0] <= '9' {
				e.domain = e.domain[:colonIdx]
			}
		}
		// Advance past the domain field to find the IP
		line = line[spaceIdx+1:]
		spaceIdx = strings.IndexByte(line, ' ')
		if spaceIdx < 0 {
			return e, false
		}
		firstField = line[:spaceIdx]
	}

	e.ip = firstField
	e.user = logUser(line[spaceIdx+1:])

	// Validate IP has at least a dot or colon (quick sanity check)
	if !strings.ContainsRune(e.ip, '.') && !strings.ContainsRune(e.ip, ':') {
		return e, false
	}

	// Check for domain between timestamp "]" and request quote (FarmaOffice/custom format)
	// Format: IP - - [timestamp] DOMAIN "METHOD URI PROTO" STATUS ...
	if e.domain == "" {
		closeBracket := strings.IndexByte(line, ']')
		q1Check := strings.IndexByte(line, '"')
		if closeBracket > 0 && q1Check > closeBracket+2 {
			between := strings.TrimSpace(line[closeBracket+1 : q1Check])
			if between != "" && strings.ContainsRune(between, '.') && !isIPAddress(between) {
				e.domain = between
			}
		}
	}

	// Find request line between first pair of quotes: "METHOD URI PROTO"
	q1 := strings.IndexByte(line, '"')
	if q1 < 0 {
		return e, false
	}
	q2 := strings.IndexByte(line[q1+1:], '"')
	if q2 < 0 {
		return e, false
	}
	reqLine := line[q1+1 : q1+1+q2]

	// Parse method and URI from request line
	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) < 2 {
		return e, false
	}
	e.method = parts[0]
	e.uri = parts[1]

	// Parse status code: first number after closing quote (skip past `" `;
	// the closing quote may be the line's last byte)
	afterReq := line[min(q1+1+q2+2, len(line)):]
	start := 0
	if afterReq != "" && !isDigit(afterReq[0]) {
		start = 1
	}
	end := digitsEnd(afterReq, start)
	if end > start {
		e.status, _ = strconv.Atoi(afterReq[start:end])
	}
	if end < len(afterReq) && afterReq[end] == ' ' {
		if szEnd := digitsEnd(afterReq, end+1); szEnd > end+1 {
			e.bodySize, _ = strconv.Atoi(afterReq[end+1 : szEnd])
		}
	}

	// Extract user-agent (last quoted string) and referer (second-to-last)
	lastQ2 := strings.LastIndexByte(line, '"')
	if lastQ2 > 0 {
		sub := line[:lastQ2]
		lastQ1 := strings.LastIndexByte(sub, '"')
		if lastQ1 >= 0 {
			e.userAgent = sub[lastQ1+1:]

			// Referer is the quoted string before user-agent
			sub2 := sub[:lastQ1]
			if refQ2 := strings.LastIndexByte(sub2, '"'); refQ2 > 0 {
				sub3 := sub2[:refQ2]
				if refQ1 := strings.LastIndexByte(sub3, '"'); refQ1 >= 0 {
					e.referer = sub3[refQ1+1:]
				}
			}
		}
	}

	return e, e.ip != "" && e.uri != ""
}

// logUser is the user field of a combined line, given what follows the
// address ("ident user [timestamp] ..."); "" when there is none.
func logUser(rest string) string {
	i := strings.IndexByte(rest, '[')
	if q := strings.IndexByte(rest, '"'); i < 0 || q >= 0 && q < i {
		return ""
	}
	f := strings.Fields(rest[:i])
	if len(f) < 2 || f[len(f)-1] == "-" {
		return ""
	}
	return f[len(f)-1]
}

// isVhostField: the first field of a vhost_combined line, a domain with an
// optional port ("example.com:443"), not an address.
func isVhostField(f string) bool {
	if i := strings.LastIndexByte(f, ':'); i > 0 && i < len(f)-1 && digitsEnd(f, i+1) == len(f) {
		f = f[:i]
	}
	return strings.ContainsRune(f, '.') && !isIPAddress(f)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// digitsEnd is the index of the first byte at or after i in s that is not a
// digit.
func digitsEnd(s string, i int) int {
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

// extractDomainFromLogPath tries to extract a domain name from a per-domain log file path.
// Examples:
//
//	/var/log/apache2/access-example.com.log → example.com
//	/var/www/vhosts/example.com/logs/access.log → example.com
//	/var/log/httpd/domains/example.com.log → example.com
func extractDomainFromLogPath(path string) string {
	base := filepath.Base(path)
	dir := filepath.Dir(path)

	// Pattern: access-DOMAIN.log or access_DOMAIN.log
	for _, prefix := range []string{"access-", "access_"} {
		if strings.HasPrefix(base, prefix) {
			domain := strings.TrimPrefix(base, prefix)
			domain = strings.TrimSuffix(domain, ".log")
			domain = strings.TrimSuffix(domain, "_log")
			if strings.ContainsRune(domain, '.') && !isIPAddress(domain) {
				return domain
			}
		}
	}

	// Pattern: DOMAIN.access_log (CyberPanel / OpenLiteSpeed)
	if domain := strings.TrimSuffix(base, ".access_log"); domain != base &&
		strings.ContainsRune(domain, '.') && !isIPAddress(domain) {
		return domain
	}

	// Pattern: /var/www/vhosts/DOMAIN/logs/ or /var/log/*/DOMAIN/
	parts := strings.Split(dir, string(filepath.Separator))
	for i, p := range parts {
		if (p == "vhosts" || p == "httpd" || p == "nginx" || p == "ispconfig") && i+1 < len(parts) {
			candidate := parts[i+1]
			if candidate != "system" && strings.ContainsRune(candidate, '.') && !isIPAddress(candidate) {
				return candidate
			}
			// Plesk: vhosts/system/DOMAIN/
			if candidate == "system" && i+2 < len(parts) {
				candidate = parts[i+2]
				if strings.ContainsRune(candidate, '.') && !isIPAddress(candidate) {
					return candidate
				}
			}
		}
	}

	// Pattern: /home/USER/logs/ — can't extract domain, skip
	// Pattern: DOMAIN.log in /domains/ dir
	if strings.TrimSuffix(base, ".log") != base {
		candidate := strings.TrimSuffix(base, ".log")
		if strings.ContainsRune(candidate, '.') && !isIPAddress(candidate) && filepath.Base(dir) == "domains" {
			return candidate
		}
	}

	return ""
}

// isIPAddress returns true if s looks like an IPv4 or IPv6 address (not a domain).
func isIPAddress(s string) bool {
	// Strip ::ffff: prefix for mapped IPv4
	s = strings.TrimPrefix(s, "::ffff:")
	// IPv6: contains colon and no dot-separated labels
	if strings.ContainsRune(s, ':') {
		return true
	}
	// IPv4: all characters are digits or dots
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return strings.ContainsRune(s, '.')
}

// ── Detection rules ─────────────────────────────────────────────────

// Instant-ban patterns: a single match = immediate ban (zero false positives).
// Checked against the lowercased URI.
var instantBanPatterns = []struct {
	name      string
	patterns  []string
	eventType string
}{
	// Path traversal & local file inclusion
	{"path_traversal", []string{
		"../", "..%2f", "..%252f",
		"etc/passwd", "etc/shadow", "proc/self",
	}, "path_traversal"},

	// SQL injection
	{"sql_injection", []string{
		"union+select", "union%20select", "union+all+select", "union%20all%20select",
		"' or 1=1", "' or '1'='1", "%27%20or%20", "%27+or+",
		"benchmark(", "sleep(", "waitfor+delay",
		"information_schema", "load_file(", "into+outfile", "into%20outfile",
		"group_concat(",
	}, "sql_injection"},

	// .env file probing — never served by any legitimate application
	{"env_probe", []string{"/.env"}, "env_probe"},

	// Config / secret file probing
	{"config_probe", []string{
		"wp-config.php", "wp-config.bak", "wp-config.old", "wp-config.txt",
		".git/config", ".git/head", "/.svn/", "/.hg/",
		"web.config", "/.htpasswd",
		"/server-status", "/server-info",
	}, "config_probe"},

	// Remote code execution attempts
	{"rce_attempt", []string{
		"eval(", "exec(", "system(", "passthru(", "shell_exec(",
		"phpinfo(", "php://input", "php://filter", "data://text",
		"${jndi:",
	}, "rce_attempt"},

	// XSS attempts
	{"xss_attempt", []string{
		"<script", "javascript:", "onerror=", "onload=", "document.cookie",
		"<img src=x", "<svg/onload", "onfocus=", "onmouseover=",
		"%3cscript", "data:text/html", "vbscript:",
	}, "xss_attempt"},

	// SSRF attempts
	{"ssrf_attempt", []string{
		"169.254.169.254", "file://", "dict://", "gopher://",
	}, "ssrf_attempt"},

	// Web shell access attempts
	{"web_shell", []string{
		"/c99.php", "/r57.php", "/webshell",
		"/wso.php", "/b374k.php", "/alfa.php",
		"cmd=whoami", "cmd=id", "cmd=ls",
	}, "web_shell"},

	// Known framework/server exploits (CVEs)
	{"web_exploit", []string{
		// Spring4Shell (CVE-2022-22965) — near-zero false positives
		"class.module.classloader",
		// JBoss / WildFly management consoles — never served by a legitimate app
		"/jmx-console/", "/web-console/",
		"/invoker/jmxinvokerservlet", "/invoker/readonly",
		// Apache Tomcat manager (no legitimate public-facing app exposes this)
		"/manager/html", "/manager/text",
		// Apache Struts OGNL injection via redirect prefix
		"redirect:${", "redirect:%24%7b",
		// ThinkPHP RCE (widely exploited in Asia-Pacific traffic)
		"invokefunction&function=call_user_func_array",
		// Drupalgeddon2 (CVE-2018-7600)
		"%23markup%5d", "element_parents%5d",
	}, "web_exploit"},
}

var headerInjectionPatterns = []string{"\r\n", "%0d%0a", "content-type:", "set-cookie:"}

const shellshockPattern = "() {"

var scannerAgents = []string{
	"sqlmap", "nikto", "nmap", "masscan", "dirbuster", "wpscan",
	"gobuster", "dirb", "nuclei", "acunetix", "nessus", "openvas",
	"havij", "w3af", "zgrab", "httprobe", "subfinder", "whatweb",
	"jorgee", "zmeu", "webdav", "python-requests/",
}

// ajaxProbe reports whether a POST to admin-ajax.php looks like a script trying
// actions: WordPress answers 400 to an unknown action and 403 to a wrong nonce,
// and a browser sends the page it is on as the Referer. Only "-" means the
// request had none: the Referer is empty in the formats that do not log it
// (HAProxy, common, Traefik by default), where a visitor looks the same.
func ajaxProbe(status int, referer string) bool {
	switch status {
	case 400, 401, 403:
		return referer == "-"
	}
	return false
}

// Threshold-based rules
type thresholdRule struct {
	key       string // map key prefix
	eventType string
	threshold int
	window    time.Duration
}

var (
	ruleWPLogin    = thresholdRule{"wp_login", "wp_bruteforce", 10, 2 * time.Minute}
	ruleXMLRPC     = thresholdRule{"xmlrpc", "xmlrpc_abuse", 5, 1 * time.Minute}
	ruleWPAjax     = thresholdRule{"wp_ajax", "wp_bruteforce", 10, 30 * time.Second}
	ruleDrupalAuth = thresholdRule{"drupal_auth", "cms_bruteforce", 5, 30 * time.Second}
	ruleJoomlaAuth = thresholdRule{"joomla_auth", "cms_bruteforce", 5, 30 * time.Second}
	// Medusa: POST /auth/{user,customer}/emailpass answers 401 to a wrong password.
	ruleMedusaAuth = thresholdRule{"medusa_auth", "cms_bruteforce", 10, 2 * time.Minute}
	rulePluginScan = thresholdRule{"plugin_scan", "scanner_detected", 5, 5 * time.Minute}
	rule404Flood   = thresholdRule{"404_flood", "404_flood", 15, 5 * time.Minute}
	// http_flood is counted per address across every log (httpflood.go);
	// listed here for the catalog.
	ruleHTTPFlood = thresholdRule{httpFloodType, httpFloodType, httpFloodDefault, floodWindowSecs * time.Second}
)

// ── Line processing ─────────────────────────────────────────────────

// enrichDetails adds domain, log_file, and raw log line to event details.
// lineDomain is the domain extracted from vhost_combined log format (may be empty).
func (w *WebWatcher) enrichDetails(logPath, rawLine, lineDomain string, details map[string]string) map[string]string {
	// Priority: domain from log line (vhost_combined) > existing in details > domain from config (domainMap)
	if lineDomain != "" {
		details["domain"] = lineDomain
	} else if details["domain"] == "" {
		if domains, ok := w.domainMap[logPath]; ok && len(domains) > 0 {
			details["domain"] = strings.Join(domains, ",")
		}
	}
	details["log_file"] = filepath.Base(logPath)
	if len(rawLine) > 2000 {
		rawLine = rawLine[:2000]
	}
	details["raw_line"] = rawLine
	return details
}

// lineRecovered: when a panic on a log line was last logged (unix seconds).
var lineRecovered atomic.Int64

// recoverLine ends a panic while processing one access log line: the line
// is skipped and the tail goes on. A line comes from whoever sends a
// request, and an agent that crashed on it would stay down (a restart
// reads the same line again). Logged at most once a minute.
func recoverLine(logPath string) {
	r := recover()
	if r == nil {
		return
	}
	now := time.Now().Unix()
	if last := lineRecovered.Load(); now-last >= 60 && lineRecovered.CompareAndSwap(last, now) {
		log.Printf("[webwatcher] %s: a line could not be processed and was skipped: %v\n%s", logPath, r, debug.Stack())
	}
}

func (w *WebWatcher) processLine(logPath, line string) {
	// Runs after every defer below (the mutex is unlocked first).
	defer recoverLine(logPath)

	w.mu.Lock()
	src := w.sources[logPath]
	server, untrusted := src.Server, src.Untrusted
	w.mu.Unlock()
	entry, res := parseLine(line, server)
	if res == parseSkip {
		return // a proxy's own log line, not a request
	}
	// Before taking w.mu again: it may read the open connections.
	unproven := false
	if src.PeerCheck && !untrusted && res == parseOK {
		ip := normIP(entry.ip)
		unproven = ip != "" && !isPrivateIP(ip) && !webPeers.connected(ip)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	w.noBanLine, w.noPeerLine = untrusted || unproven, unproven
	defer func() { w.noBanLine, w.noPeerLine = false, false }()

	// Track parse stats
	stats := w.parseStats[logPath]
	if stats == nil {
		stats = &parseFileStats{}
		w.parseStats[logPath] = stats
	}
	stats.totalLines++
	w.requestsAnalyzed++

	if res != parseOK {
		stats.failedLines++
		// A container's output mixes requests with everything else it prints.
		if !stats.warned && stats.totalLines >= 100 && !strings.HasPrefix(logPath, containerLogPrefix) {
			rate := float64(stats.failedLines) / float64(stats.totalLines)
			if rate > 0.5 {
				stats.warned = true
				log.Printf("[webwatcher] WARNING: %s — high parse failure rate (%.0f%% of %d lines). Custom log format? Use combined format or set WEB_LOG_PATH to exclude.",
					logPath, rate*100, stats.totalLines)
			}
		}
		return
	}

	stats.parsed++
	stats.format = entry.format

	ip, ok := w.clientIP(logPath, line, &entry)
	if !ok {
		return
	}
	// Traefik's default format logs the router, not the host.
	if entry.domain == "" && entry.router != "" {
		entry.domain = routerHost(entry.router)
	}

	uriRaw := strings.ToLower(entry.uri)

	// ── http_flood: every request but static files, from every log ──
	// Counted before the exemptions below (private addresses, whitelist),
	// which the rule checks itself when an address crosses the threshold,
	// so an exempt flood is logged rather than invisible.
	// Not the lines that may not ban: forged ones would add to a real
	// address' count.
	if !w.noBanLine && !w.banned[ip] && w.isTypeEnabled(httpFloodType) && !floodStatic(uriRaw, entry.status) {
		if !w.floodBacklog[logPath] {
			w.countFlood(ip, logPath, line, server, &entry)
		} else if at, ok := floodBacklogTime(line, floodNow()); ok {
			w.countFloodAt(ip, logPath, line, server, &entry, at)
		}
	}

	// A CDN edge relays the requests of many visitors (the log has the
	// edge, not the visitor): no rule below may ban it.
	if cdn := cdnProvider(ip); cdn != "" {
		if !w.cdnWarned[logPath] {
			if w.cdnWarned == nil {
				w.cdnWarned = make(map[string]bool)
			}
			w.cdnWarned[logPath] = true
			log.Printf("[webwatcher] %s: requests come from %s edge addresses, not from the visitors; they are not checked (an edge is never banned). Log the visitor's address: Apache mod_remoteip, nginx real_ip, LiteSpeed \"Use Client IP in Header\"", logPath, cdn)
		}
		return
	}

	// Skip private/reserved IPs (Docker bridge, localhost, etc.)
	if isPrivateIP(ip) {
		return
	}

	// Double-decode URI to catch double URL-encoded attacks (%252fetc → %2fetc → /etc)
	uriLower := strings.ToLower(lenientUnescape(lenientUnescape(uriRaw)))
	uaLower := strings.ToLower(entry.userAgent)
	refLower := strings.ToLower(entry.referer)

	if w.banned[ip] {
		return
	}
	if w.isWhitelisted(ip) {
		return
	}

	// Geoblocking callback
	if w.checkIP != nil && !w.noBanLine {
		if reason := w.checkIP(ip); reason != "" {
			w.banned[ip] = true
			go w.onBan(ip, reason, 1)
			return
		}
	}

	// ── Skip WAF scoring for static resources ──
	// Static files (CSS, JS, images, fonts) should never trigger WAF rules.
	// CRS regex patterns match cache-busters, srcset URLs, and numeric filenames.
	if isStaticResource(uriLower) {
		// Still allow bot detection (above) but skip all WAF scoring below
		return
	}

	// ── Score-based detection: path traversal, SQL injection, etc. ──
	// Each match adds points to the IP's cumulative score. Action depends on total score.
	for _, rule := range instantBanPatterns {
		if !w.isTypeEnabled(rule.eventType) {
			continue
		}
		for _, pat := range rule.patterns {
			if w.wafDisabled[rule.name+":"+pat] {
				continue
			}
			if strings.Contains(uriLower, pat) || strings.Contains(uriRaw, pat) {
				eventType := rule.eventType
				if eventType == "web_shell" {
					if entry.status != 200 && entry.status != 0 {
						eventType = "scanner_detected"
					} else if entry.status == 200 && entry.bodySize < 50000 {
						eventType = "scanner_detected"
					}
				}
				w.addScore(ip, eventType, logPath, line, map[string]string{
				"domain":     entry.domain,
					"uri":        entry.uri,
					"method":     entry.method,
					"user_agent": entry.userAgent,
					"pattern":    pat,
				})
				return
			}
		}
	}

	// ── Dynamic WAF rules (virtual patches from panel) ──
	for i := range w.dynamicWafRules {
		rule := &w.dynamicWafRules[i]
		if !w.isTypeEnabled(rule.Category) {
			continue
		}
		var haystack string
		switch rule.Target {
		case "ua":
			haystack = uaLower
		case "referer":
			haystack = refLower
		default: // "uri"
			haystack = uriLower
		}
		matched := false
		if rule.IsRegex && rule.Re != nil {
			matched = rule.Re.MatchString(haystack)
		} else {
			matched = strings.Contains(haystack, rule.Pattern)
		}
		if matched {
			details := map[string]string{
				"domain":     entry.domain,
				"uri":        entry.uri,
				"method":     entry.method,
				"user_agent": entry.userAgent,
				"waf_rule":   fmt.Sprintf("%d", rule.ID),
				"target":     rule.Target,
				"pattern":    rule.Pattern,
			}
			if rule.CVE != "" {
				details["cve"] = rule.CVE
			}
			w.addScore(ip, rule.Category, logPath, line, details)
			return
		}
	}

	// ── Score-based: known scanner user-agents ──
	if w.isTypeEnabled("scanner_detected") {
		for _, agent := range scannerAgents {
			if w.wafDisabled["scanner_ua:"+agent] {
				continue
			}
			if strings.Contains(uaLower, agent) {
				w.addScore(ip, "scanner_detected", logPath, line, map[string]string{
				"domain":     entry.domain,
					"uri":        entry.uri,
					"user_agent": entry.userAgent,
					"scanner":    agent,
				})
				return
			}
		}
	}

	// ── Bot fingerprint matching (outside scoring — has its own allow/log/block) ──
	// A bot that is not blocked still goes through the Shellshock, header
	// injection and login brute force rules below: its User-Agent is the
	// client's own claim.
	botMatched := false
	crawler := false // its requests are left out of the 4xx rules below
	for i := range w.botFingerprints {
		bot := &w.botFingerprints[i]
		if bot.lit != "" && !strings.Contains(uaLower, bot.lit) {
			continue
		}
		matched := false
		if bot.IsRegex && bot.Re != nil {
			matched = bot.Re.MatchString(entry.userAgent)
		} else {
			matched = uapattern.HasName(uaLower, bot.lit)
		}
		if matched {
			details := w.enrichDetails(logPath, line, entry.domain, map[string]string{
				"uri":          entry.uri,
				"user_agent":   entry.userAgent,
				"bot_slug":     bot.Slug,
				"bot_name":     bot.Name,
				"bot_category": bot.Category,
				"bot_action":   bot.Action,
			})
			_, verifiable := knownBotDomains[bot.Slug]
			preview := isLinkPreview(bot.Slug, entry.userAgent)
			if preview {
				verifiable = false
				details["link_preview"] = "true"
			}
			allow := bot.Action != "block" && bot.Action != "log" && bot.Action != "monitor"
			dealtWith := false
			if bot.Action == "block" && w.mayBan() && searchEngineSlugs[bot.Slug] {
				// Refused only once FCrDNS shows it is not the real crawler.
				blocked := entry
				w.withBotVerdict(ip, bot.Slug, func(v fcrdnsVerdict, hostname string) {
					w.blockSearchEngineBot(ip, bot.Slug, v, hostname, blocked, details)
				})
				dealtWith = true
			} else if bot.Action == "block" && preview {
				// Often a visitor's own phone: the rule is about the crawler.
				if w.botEventDue(ip, bot.Slug) {
					details["not_banned"] = "link_preview"
					w.emit(ip, "bot_detected", "info", details)
				}
			} else if bot.Action == "block" {
				dealtWith = w.refuseBot(ip, bot.Slug, &entry, details)
			} else if allow && verifiable {
				// An allowed crawler is trusted only once FCrDNS confirms it;
				// an impostor is scored like any other bad request.
				w.withBotVerdict(ip, bot.Slug, func(v fcrdnsVerdict, hostname string) {
					w.allowVerifiableBot(ip, bot.Slug, v, hostname, logPath, line, details)
				})
			} else if !w.botEventDue(ip, bot.Slug) {
				// already reported this bot from this IP within the hour
			} else if bot.Action == "log" {
				w.emit(ip, "bot_detected", "info", details)
			} else if bot.Action == "monitor" {
				// monitor — detected and logged but excluded from stats
				w.emit(ip, "bot_monitor", "info", details)
			} else {
				// allow, and no rDNS domains to verify it with
				w.emit(ip, "bot_crawl", "info", details)
			}
			if dealtWith {
				return
			}
			botMatched = true
			// Naming Facebook is not enough: the address must be Meta's.
			crawler = !preview && (len(knownBotNetworks[bot.Slug]) == 0 || inBotNetwork(ip, bot.Slug))
			break
		}
	}

	// ── Unknown bot detection ──────────────────────────────────
	// If UA looks like a bot but matched no fingerprint, emit bot_unknown
	// (once an hour per address).
	if !botMatched && w.isTypeEnabled("bot_unknown") {
		uaPatterns := []string{"bot", "crawler", "spider", "scraper", "fetch", "python-requests", "python-urllib", "go-http-client", "java/", "curl/", "wget/", "libwww", "httpx", "axios/", "ruby", "perl/", "php/"}
		for _, pat := range uaPatterns {
			if strings.Contains(uaLower, pat) {
				if !w.botEventDue(ip, "bot_unknown") {
					break
				}
				// Enriched here, with w.mu held (domainMap).
				details := w.enrichDetails(logPath, line, entry.domain, map[string]string{
					"uri":        entry.uri,
					"user_agent": entry.userAgent,
				})
				// Reverse port scan: if enabled, check if client has open server
				// ports. Not for a line that may be forged (it would scan any
				// address), nor for a reserved address; a few at a time.
				if w.portScanEnabled && !w.noBanLine && !floodReserved(ip) && reverseScanSlots.TryAcquire() {
					go func(ipAddr string, d map[string]string) {
						defer reverseScanSlots.Release()
						openPorts := w.reversePortScan(ipAddr)
						if len(openPorts) >= 2 {
							d["open_ports"] = formatPorts(openPorts)
							d["is_infra"] = "true"
							w.onEvent(ipAddr, "bot_unknown", "warning", d)
						} else {
							w.onEvent(ipAddr, "bot_unknown", "info", d)
						}
					}(ip, details)
				} else {
					w.emit(ip, "bot_unknown", "info", details)
				}
				break
			}
		}
	}

	// ── Score-based: Shellshock (CVE-2014-6271) ──
	if w.isTypeEnabled("shellshock") && !w.wafDisabled["shellshock:"+shellshockPattern] &&
		(strings.Contains(refLower, shellshockPattern) || strings.Contains(uaLower, shellshockPattern)) {
		w.addScore(ip, "shellshock", logPath, line, map[string]string{
				"domain":     entry.domain,
			"uri":        entry.uri,
			"user_agent": entry.userAgent,
			"referer":    entry.referer,
		})
		return
	}

	// ── Score-based: Header injection ──
	if w.isTypeEnabled("header_injection") {
		for _, pat := range headerInjectionPatterns {
			if w.wafDisabled["header_injection:"+pat] {
				continue
			}
			if strings.Contains(uaLower, pat) || strings.Contains(refLower, pat) {
				w.addScore(ip, "header_injection", logPath, line, map[string]string{
				"domain":     entry.domain,
					"uri":        entry.uri,
					"user_agent": entry.userAgent,
					"referer":    entry.referer,
					"pattern":    pat,
				})
				return
			}
		}
	}

	// ── Pre-filter: only process threshold-based rules for suspicious/4xx requests ──
	isSuspiciousURI := strings.Contains(uriLower, "wp-login") ||
		strings.Contains(uriLower, "xmlrpc") ||
		strings.Contains(uriLower, "wp-content/plugins/") ||
		strings.Contains(uriLower, "wp-admin") ||
		strings.Contains(uriLower, "phpmyadmin") ||
		strings.Contains(uriLower, ".env") ||
		strings.Contains(uriLower, "config.") ||
		strings.Contains(uriLower, "debug") ||
		strings.Contains(uriLower, "shell") ||
		strings.Contains(uriLower, "eval(") ||
		strings.Contains(uriLower, "base64")

	is4xx := entry.status >= 400 && entry.status < 500

	if !isSuspiciousURI && !is4xx {
		return
	}

	if crawler && entry.method != "POST" {
		return // a crawler's requests (404s among them) are not counted
	}

	now := time.Now()
	// The per-site counters are keyed by the site, from the request's Host
	// in some formats: normalized, and only a site this server has.
	keyDomain := w.ruleDomain(logPath, entry.domain)

	// ── Threshold → score: WP Login brute force ──
	if entry.method == "POST" && strings.Contains(uriLower, "wp-login.php") && entry.status != 302 {
		if w.isTypeEnabled("wp_bruteforce") {
			ruleKey := ruleWPLogin.key
			if keyDomain != "" {
				ruleKey = ruleWPLogin.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, ruleWPLogin.eventType, w.wafThreshold("wp_bruteforce", ruleWPLogin.threshold), ruleWPLogin.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "wp_bruteforce", logPath, line, map[string]string{
				"domain":     entry.domain,
					"uri": entry.uri,
				})
			}
		}
		return
	}

	// ── Threshold → score: XMLRPC abuse ──
	if entry.method == "POST" && strings.Contains(uriLower, "xmlrpc.php") {
		if w.isTypeEnabled("xmlrpc_abuse") {
			ruleKey := ruleXMLRPC.key
			if keyDomain != "" {
				ruleKey = ruleXMLRPC.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, ruleXMLRPC.eventType, w.wafThreshold("xmlrpc_abuse", ruleXMLRPC.threshold), ruleXMLRPC.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "xmlrpc_abuse", logPath, line, map[string]string{
				"domain":     entry.domain,
					"uri": entry.uri,
				})
			}
		}
		return
	}

	// ── Threshold → score: WP admin-ajax probing ──
	// Checkout pages, the editor and the site's own background jobs post here
	// many times a minute: only refused requests that no page sent count.
	if entry.method == "POST" && strings.Contains(uriLower, "wp-admin/admin-ajax.php") {
		if ajaxProbe(entry.status, entry.referer) && w.isTypeEnabled("wp_bruteforce") {
			ruleKey := ruleWPAjax.key
			if keyDomain != "" {
				ruleKey = ruleWPAjax.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, ruleWPAjax.eventType, w.wafThreshold("wp_bruteforce", ruleWPAjax.threshold), ruleWPAjax.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "wp_bruteforce", logPath, line, map[string]string{
					"domain": entry.domain,
					"uri":    entry.uri,
				})
			}
		}
		return
	}

	// ── Threshold → score: Drupal login brute force ──
	// POST /user/login with 302 redirect back to /user/login = failed login
	if entry.method == "POST" && (uriLower == "/user/login" || strings.HasPrefix(uriLower, "/user/login?")) && entry.status != 303 {
		if w.isTypeEnabled("cms_bruteforce") {
			ruleKey := ruleDrupalAuth.key
			if keyDomain != "" {
				ruleKey = ruleDrupalAuth.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, ruleDrupalAuth.eventType, w.wafThreshold("cms_bruteforce", ruleDrupalAuth.threshold), ruleDrupalAuth.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "cms_bruteforce", logPath, line, map[string]string{
					"domain": entry.domain,
					"uri":    entry.uri,
					"cms":    "drupal",
				})
			}
		}
		return
	}

	// ── Threshold → score: Joomla admin brute force ──
	if entry.method == "POST" && strings.Contains(uriLower, "/administrator/index.php") {
		if w.isTypeEnabled("cms_bruteforce") {
			ruleKey := ruleJoomlaAuth.key
			if keyDomain != "" {
				ruleKey = ruleJoomlaAuth.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, ruleJoomlaAuth.eventType, w.wafThreshold("cms_bruteforce", ruleJoomlaAuth.threshold), ruleJoomlaAuth.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "cms_bruteforce", logPath, line, map[string]string{
					"domain": entry.domain,
					"uri":    entry.uri,
					"cms":    "joomla",
				})
			}
		}
		return
	}

	// ── Threshold → score: Medusa (e-commerce) login brute force ──
	if entry.method == "POST" && entry.status == 401 && isMedusaLogin(uriLower) {
		if w.isTypeEnabled("cms_bruteforce") {
			ruleKey := ruleMedusaAuth.key
			if keyDomain != "" {
				ruleKey = ruleMedusaAuth.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, ruleMedusaAuth.eventType, w.wafThreshold("cms_bruteforce", ruleMedusaAuth.threshold), ruleMedusaAuth.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "cms_bruteforce", logPath, line, map[string]string{
					"domain": entry.domain,
					"uri":    entry.uri,
					"cms":    "medusa",
				})
			}
		}
		return
	}

	// ── Threshold → score: plugin scanner ──
	if strings.Contains(uriLower, "wp-content/plugins/") && entry.status == 404 {
		if w.isTypeEnabled("scanner_detected") {
			ruleKey := rulePluginScan.key
			if keyDomain != "" {
				ruleKey = rulePluginScan.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, rulePluginScan.eventType, w.wafThreshold("scanner_detected", rulePluginScan.threshold), rulePluginScan.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "scanner_detected", logPath, line, map[string]string{
				"domain":     entry.domain,
					"uri": entry.uri,
				})
			}
		}
		return
	}

	// ── Threshold → score: 404 flood ──
	if entry.status == 404 {
		// Skip static assets — 404s for favicon, images, CSS, JS, fonts are never attacks.
		// This prevents false positives on shared hosting where users browse multiple sites.
		if isStaticAsset404(uriLower) {
			return
		}
		if w.isTypeEnabled("404_flood") {
			// Use per-domain threshold when domain is available (shared hosting).
			// This prevents a user browsing 10 sites from being flagged as a 404 flooder.
			ruleKey := rule404Flood.key
			if keyDomain != "" {
				ruleKey = rule404Flood.key + ":" + keyDomain
			}
			rule := thresholdRule{ruleKey, rule404Flood.eventType, w.wafThreshold("404_flood", rule404Flood.threshold), rule404Flood.window}
			if w.checkThresholdOnly(ip, rule, now) {
				w.addScore(ip, "404_flood", logPath, line, map[string]string{
					"domain": entry.domain,
					"uri":    entry.uri,
				})
			}
		}
		return
	}
}

// ruleDomain is the site a per-site threshold counts a request for: the
// domain logged with it, lower case, without a port or a trailing dot. On
// a log whose sites are known (domainMap), a name this server does not
// serve counts with the requests of no site: a client that sends a
// different Host each time cannot spread its attempts over as many
// counters. Must be called with w.mu held.
func (w *WebWatcher) ruleDomain(logPath, d string) string {
	if d == "" {
		return ""
	}
	d = strings.TrimSuffix(strings.ToLower(hostOnly(d)), ".")
	if w.knownDomains == nil {
		w.knownDomains = make(map[string]bool)
		for _, names := range w.domainMap {
			for _, n := range names {
				for _, n := range strings.Split(n, ",") {
					if n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), "."); n != "" {
						w.knownDomains[n] = true
					}
				}
			}
		}
	}
	if len(w.domainMap[logPath]) == 0 || len(w.knownDomains) == 0 || w.knownDomains[d] {
		return d
	}
	// A wildcard name (*.example.com) covers its subdomains.
	for rest := d; ; {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			break
		}
		rest = rest[i+1:]
		if w.knownDomains["*."+rest] {
			return d
		}
	}
	if w.knownDomains["www."+d] || (strings.HasPrefix(d, "www.") && w.knownDomains[d[4:]]) {
		return d
	}
	return ""
}

// isMedusaLogin: Medusa's password login routes (admin users and store
// customers), /auth/user/emailpass and /auth/customer/emailpass.
func isMedusaLogin(uriLower string) bool {
	if i := strings.IndexByte(uriLower, '?'); i >= 0 {
		uriLower = uriLower[:i]
	}
	return uriLower == "/auth/user/emailpass" || uriLower == "/auth/customer/emailpass"
}

// isStaticAsset404 returns true if the URI is a request for a static asset.
// 404s for these are normal (missing favicon, broken image links) and should
// not count toward 404_flood scoring, especially on shared hosting.
func isStaticAsset404(uriLower string) bool {
	// By the path: "/x.php?f=a.js" is a script.
	if i := strings.IndexAny(uriLower, "?#"); i >= 0 {
		uriLower = uriLower[:i]
	}
	if hasScript(uriLower) {
		return false
	}
	// Common static asset extensions
	staticExts := []string{
		".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif",
		".css", ".js", ".map",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		".mp4", ".webm", ".mp3", ".ogg",
		".pdf", ".txt",
	}
	for _, ext := range staticExts {
		if strings.HasSuffix(uriLower, ext) {
			return true
		}
	}
	// Common static paths
	if strings.HasPrefix(uriLower, "/favicon") {
		return true
	}
	if strings.HasPrefix(uriLower, "/apple-touch-icon") {
		return true
	}
	return false
}

// checkThresholdOnly increments the counter for a rule+IP and returns true if
// the threshold was crossed. Does NOT ban — the caller should use addScore instead.
// Resets the counter after triggering so it can fire again. Caller must hold w.mu.
func (w *WebWatcher) checkThresholdOnly(ip string, rule thresholdRule, now time.Time) bool {
	key := rule.key + ":" + ip
	attempts := w.attempts
	if w.noBanLine {
		// Counted apart, in a map of their own: forged lines must not bring
		// a real address to the threshold, nor fill (and so reset) the
		// real counters.
		if w.untrustedAttempts == nil || len(w.untrustedAttempts) >= maxUntrustedAttempts {
			w.untrustedAttempts = make(map[string][]time.Time)
		}
		attempts = w.untrustedAttempts
	}

	// Clean old entries
	var recent []time.Time
	for _, t := range attempts[key] {
		if now.Sub(t) <= rule.window {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	attempts[key] = recent

	if len(recent) >= rule.threshold {
		// Reset counter so it can fire again for sustained attacks
		attempts[key] = nil
		return true
	}
	return false
}

const (
	// maxUntrustedAttempts bounds the threshold counters of Untrusted
	// logs' lines (cleared when full).
	maxUntrustedAttempts = 10000
	// untrustedEventsPerMinute bounds the events one Untrusted log raises:
	// its lines can carry any number of made-up addresses.
	untrustedEventsPerMinute = 30
	// maxBotEventSeen: botEventSeen is cleared beyond this, even when its
	// entries are recent.
	maxBotEventSeen = 100000
)

// untrustedEventDue reports whether the Untrusted log logPath may raise one
// more event this minute, and counts it. Must be called with w.mu held.
func (w *WebWatcher) untrustedEventDue(logPath string) bool {
	now := time.Now()
	if w.untrustedBudget == nil {
		w.untrustedBudget = make(map[string]*eventBudget)
	}
	b := w.untrustedBudget[logPath]
	if b == nil || now.Sub(b.start) >= time.Minute {
		if len(w.untrustedBudget) > maxUserLogs {
			w.untrustedBudget = make(map[string]*eventBudget)
		}
		b = &eventBudget{start: now}
		w.untrustedBudget[logPath] = b
	}
	if b.n >= untrustedEventsPerMinute {
		return false
	}
	b.n++
	return true
}

// emit reports an event of the line being processed. One from an address that
// is not proven (noPeerLine) says so, which keeps it out of reputation and
// network bans in the dashboard, and counts in a budget. Must be called with
// w.mu held.
func (w *WebWatcher) emit(ip, eventType, severity string, details map[string]string) {
	if w.noPeerLine {
		// addScore's are in the log's budget already.
		if details["not_banned"] != "unverified_source" && !w.untrustedEventDue("unproven") {
			return
		}
		details = maps.Clone(details)
		if details == nil {
			details = map[string]string{}
		}
		details["unauthenticated_source"] = "true"
	}
	go w.onEvent(ip, eventType, severity, details)
}

type eventBudget struct {
	start time.Time
	n     int
}

// ── WAF Configuration ───────────────────────────────────────────────

// WAFConfig holds the per-server WAF settings received from the panel sync.
type WAFConfig struct {
	EnabledTypes    []string       `json:"enabled_types"`
	DetectOnlyTypes []string       `json:"detect_only_types"`
	Thresholds      map[string]int `json:"thresholds"`
	ScorePoints     map[string]int `json:"score_points"`
	// DisabledPatterns lists built-in pattern IDs ("group:pattern", see
	// BuiltinWAFCatalog) to skip, e.g. for a false positive on one site.
	DisabledPatterns []string `json:"disabled_patterns"`
}

// UpdateWAFConfig applies WAF configuration from the panel.
// Pass nil to reset all settings to defaults (all types enabled, hardcoded thresholds).
func (w *WebWatcher) UpdateWAFConfig(cfg *WAFConfig) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if cfg == nil {
		log.Println("[webwatcher] WAF config reset to defaults — all types enabled")
		w.wafEnabled = nil
		w.wafDetectOnly = nil
		w.wafThresholds = nil
		w.wafDisabled = nil
		return
	}

	w.wafDisabled = nil
	if len(cfg.DisabledPatterns) > 0 {
		w.wafDisabled = make(map[string]bool, len(cfg.DisabledPatterns))
		for _, id := range cfg.DisabledPatterns {
			w.wafDisabled[id] = true
		}
	}

	if cfg.EnabledTypes != nil {
		m := make(map[string]bool, len(cfg.EnabledTypes))
		for _, t := range cfg.EnabledTypes {
			m[t] = true
		}
		w.wafEnabled = m
		if len(cfg.EnabledTypes) == 0 {
			log.Println("[webwatcher] WAF disabled — 0 enabled types")
		} else {
			log.Printf("[webwatcher] WAF config applied: %d enabled types, %d detect-only, %d thresholds", len(cfg.EnabledTypes), len(cfg.DetectOnlyTypes), len(cfg.Thresholds))
		}
	} else {
		w.wafEnabled = nil
		log.Println("[webwatcher] WAF config: no types specified — all types enabled by default")
	}

	if len(cfg.DetectOnlyTypes) > 0 {
		m := make(map[string]bool, len(cfg.DetectOnlyTypes))
		for _, t := range cfg.DetectOnlyTypes {
			m[t] = true
		}
		w.wafDetectOnly = m
	} else {
		w.wafDetectOnly = nil
	}

	if len(cfg.Thresholds) > 0 {
		w.wafThresholds = cfg.Thresholds
	} else {
		w.wafThresholds = nil
	}

	if len(cfg.ScorePoints) > 0 {
		w.wafScorePoints = cfg.ScorePoints
	} else {
		w.wafScorePoints = nil
	}
}

// isTypeEnabled returns true if this attack type should be processed.
// When wafEnabled is nil (no explicit config from panel), all types are enabled by default.
// Must be called with w.mu held.
func (w *WebWatcher) isTypeEnabled(eventType string) bool {
	if w.wafEnabled == nil {
		return true
	}
	return w.wafEnabled[eventType]
}

// SetMonitorMode enables or disables monitor-only mode. When enabled, all WAF
// event types are treated as detect-only — events are recorded but no bans issued.
func (w *WebWatcher) SetMonitorMode(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.monitorMode = enabled
	if w.monitorMode {
		w.botBlocked = nil // the firewall lets them in
	}
	log.Printf("[webwatcher] monitor mode: %v", enabled)
}

// isDetectOnly returns true if the type should only record an event, not ban.
// Must be called with w.mu held.
func (w *WebWatcher) isDetectOnly(eventType string) bool {
	if w.monitorMode {
		return true
	}
	if w.wafDetectOnly == nil {
		return false
	}
	return w.wafDetectOnly[eventType]
}

// wafThreshold returns the configured threshold for a rule, falling back to the default.
// Must be called with w.mu held.
func (w *WebWatcher) wafThreshold(key string, defaultVal int) int {
	if w.wafThresholds == nil {
		return defaultVal
	}
	if v, ok := w.wafThresholds[key]; ok && v > 0 {
		return v
	}
	return defaultVal
}

// ── IP Scoring Engine ───────────────────────────────────────────────

// getScorePoints returns the configured points for a detection type.
// Falls back to defaultScorePoints, then 0. Must be called with w.mu held.
func (w *WebWatcher) getScorePoints(eventType string) int {
	if w.wafScorePoints != nil {
		if v, ok := w.wafScorePoints[eventType]; ok {
			return v
		}
	}
	if v, ok := defaultScorePoints[eventType]; ok {
		return v
	}
	return 0
}

// addScore adds points to an IP's cumulative score and takes the appropriate action.
// Must be called with w.mu held. Uses BotScoreTracker (has its own mutex, so we
// release w.mu before calling it, then re-acquire). Returns whether the event
// was reported.
func (w *WebWatcher) addScore(ip, eventType, logPath, line string, details map[string]string) bool {
	points := w.getScorePoints(eventType)
	if points == 0 {
		return false
	}

	// A line of an Untrusted log: reported (once an hour per address and
	// type, at most untrustedEventsPerMinute per log), never scored, as it
	// may be forged.
	if w.noBanLine {
		if !w.untrustedEventDue(logPath) || !w.botEventDue(ip, "untrusted:"+eventType) {
			return false
		}
		details["not_banned"] = "untrusted_log"
		if w.noPeerLine {
			details["not_banned"] = "unverified_source"
		}
		details = w.enrichDetails(logPath, line, "", details)
		w.emit(ip, eventType, "warning", details)
		return true
	}

	// ModSecurity dedup: if ModSecurity already reported this IP, the event
	// is not reported again (ModSecurity's is more precise), but the score
	// still counts: one ModSecurity report must not switch the log rules
	// off for the address.
	modsecReported := w.modsecDedup != nil && w.modsecDedup.ShouldSkip(ip)

	// Dedup: skip if we scored this IP+type within the last 2 seconds
	// (same request logged in multiple access log files)
	dedupKey := ip + ":" + eventType
	now := time.Now()
	if last, ok := w.recentScores[dedupKey]; ok && now.Sub(last) < 2*time.Second {
		return false
	}
	w.recentScores[dedupKey] = now

	// Release w.mu before calling scorer (which has its own lock). The
	// scorer must not panic here: processLine's deferred Unlock would then
	// unlock an unlocked mutex, which recover cannot catch.
	w.mu.Unlock()
	score, category := w.scorer.AddScore(ip, eventType, points)
	w.mu.Lock()

	action := ActionForScore(score)
	severity := SeverityForAction(action)

	details["bot_score"] = strconv.Itoa(score)
	details["bot_action"] = action
	details["bot_category"] = category
	details = w.enrichDetails(logPath, line, "", details)

	// Ban actions: only escalate, never downgrade. Monitor mode never bans,
	// it just observes everything.
	prevAction := w.scoredActions[ip]
	ban := !w.monitorMode && (action == "block" && prevAction != "block" && prevAction != "blacklist" ||
		action == "blacklist" && prevAction != "blacklist")
	if ban && w.spare != nil {
		if d := w.spare(ip, eventType); d != nil {
			// A customer's address: neither banned nor marked as such, so
			// its next requests are still checked; reported once an hour.
			if modsecReported || !w.botEventDue(ip, "spared:"+eventType) {
				return false
			}
			maps.Copy(details, d)
			log.Printf("[webwatcher] %s matched %s (score=%d) — not banned (%s)", ip, eventType, score, d["not_banned"])
			w.emit(ip, eventType, severity, details)
			return true
		}
	}

	// Always report the event when score reaches observe level (30+)
	if modsecReported {
		log.Printf("[webwatcher] %s matched %s (score=%d, action=%s) — already reported by ModSecurity", ip, eventType, score, action)
	} else if score >= thresholdObserve {
		log.Printf("[webwatcher] %s matched %s (score=%d, action=%s) — reporting event", ip, eventType, score, action)
		w.emit(ip, eventType, severity, details)
	} else {
		log.Printf("[webwatcher] %s matched %s (score=%d) — below observe threshold, not reported", ip, eventType, score)
	}

	reported := score >= thresholdObserve && !modsecReported

	if !ban {
		return reported
	}
	if action == "block" {
		w.scoredActions[ip] = "block"
		w.banned[ip] = true
		if w.onScoredBan != nil {
			go w.onScoredBan(ip, eventType, score, 1*time.Hour)
		}
	} else {
		w.scoredActions[ip] = "blacklist"
		w.banned[ip] = true
		if w.onScoredBan != nil {
			go w.onScoredBan(ip, eventType, score, 24*time.Hour)
		}
	}
	return reported
}

// CleanExpiredScores removes expired IP scores and resets ban state for re-evaluation.
// Should be called periodically (e.g. every 5 minutes).
func (w *WebWatcher) CleanExpiredScores() {
	w.scorer.DecayAndCleanup()

	w.mu.Lock()
	defer w.mu.Unlock()
	// Reset scored actions for IPs whose scores have been cleaned up
	for ip := range w.scoredActions {
		if s, _ := w.scorer.GetScore(ip); s == 0 {
			delete(w.scoredActions, ip)
			delete(w.banned, ip)
		}
	}
	// Clean old dedup entries
	now := time.Now()
	for k, t := range w.recentScores {
		if now.Sub(t) > 10*time.Second {
			delete(w.recentScores, k)
		}
	}
}

// ── Bot Fingerprint Configuration ───────────────────────────────────

// BotFingerprintInput matches the JSON structure from the panel sync.
type BotFingerprintInput struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Pattern  string `json:"ua_pattern"`
	IsRegex  bool   `json:"is_regex"`
	Category string `json:"category"`
	Action   string `json:"action"`
}

// UpdateBotFingerprints compiles and stores bot fingerprint rules from the panel.
// Also persists the raw inputs to /etc/infrafence/bot_fingerprints.json for cache reload on restart.
// A pattern that would match ordinary browsers, or too short to name one
// bot (uapattern.Check), is left out: whatever its action, it would act on
// every visitor.
func (w *WebWatcher) UpdateBotFingerprints(fps []BotFingerprintInput) {
	kept := make([]BotFingerprintInput, 0, len(fps))
	for _, fp := range fps {
		if err := uapattern.Check(fp.Pattern, fp.IsRegex); err != nil {
			uapattern.LogRefused("webwatcher", fp.Pattern, err)
			continue
		}
		kept = append(kept, fp)
	}
	fps = kept

	w.mu.Lock()
	defer w.mu.Unlock()

	bots := make([]compiledBot, 0, len(fps))
	for _, fp := range fps {
		cb := compiledBot{
			Slug:     fp.Slug,
			Name:     fp.Name,
			Category: fp.Category,
			Action:   fp.Action,
			Pattern:  fp.Pattern,
			IsRegex:  fp.IsRegex,
		}
		if fp.IsRegex {
			re, err := regexp.Compile("(?i)" + fp.Pattern)
			if err != nil {
				log.Printf("[webwatcher] invalid bot regex %q (%s): %v", fp.Pattern, fp.Slug, err)
				continue
			}
			cb.Re = re
			cb.lit = botLiteralPrefix(fp.Pattern)
		} else {
			cb.lit = strings.ToLower(fp.Pattern)
		}
		bots = append(bots, cb)
	}
	w.botFingerprints = bots
	log.Printf("[webwatcher] loaded %d bot fingerprints", len(bots))

	// Persist to cache so fingerprints survive agent restarts (never an
	// empty list over a good copy).
	const cachePath = "/etc/infrafence/bot_fingerprints.json"
	if len(fps) == 0 {
		return
	}
	if data, err := json.Marshal(fps); err == nil {
		if err := writeCacheFile(cachePath, data); err != nil {
			log.Printf("[webwatcher] failed to save bot fingerprints cache: %v", err)
		}
	}
}

func botLiteralPrefix(pattern string) string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return ""
	}
	lit, _ := re.LiteralPrefix()
	return strings.ToLower(lit)
}

// botEventDue reports whether a bot event for this IP and bot should be
// emitted now, and records it. Must be called with w.mu held.
func (w *WebWatcher) botEventDue(ip, slug string) bool {
	now := time.Now()
	if w.botEventSeen == nil {
		w.botEventSeen = make(map[string]time.Time)
	}
	key := ip + "|" + slug
	if last, ok := w.botEventSeen[key]; ok && now.Sub(last) < time.Hour {
		return false
	}
	if len(w.botEventSeen) > 20000 {
		for k, t := range w.botEventSeen {
			if now.Sub(t) >= time.Hour {
				delete(w.botEventSeen, k)
			}
		}
		if len(w.botEventSeen) > maxBotEventSeen {
			w.botEventSeen = make(map[string]time.Time)
		}
	}
	w.botEventSeen[key] = now
	return true
}

// LoadBotFingerprintsCache loads bot fingerprints from the on-disk cache written by
// UpdateBotFingerprints. Should be called once at startup before the first sync.
func (w *WebWatcher) LoadBotFingerprintsCache() {
	const cachePath = "/etc/infrafence/bot_fingerprints.json"
	data, err := os.ReadFile(cachePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[webwatcher] failed to read bot fingerprints cache: %v", err)
		}
		return
	}
	var fps []BotFingerprintInput
	if err := json.Unmarshal(data, &fps); err != nil {
		log.Printf("[webwatcher] failed to parse bot fingerprints cache: %v", err)
		return
	}
	log.Printf("[webwatcher] loaded %d bot fingerprints from cache", len(fps))
	w.UpdateBotFingerprints(fps)
}

// ── Dynamic WAF Rules (Virtual Patching) ────────────────────────────

// WafRuleInput matches the JSON structure from the panel sync.
type WafRuleInput struct {
	ID       int64  `json:"id"`
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
	Target   string `json:"target"`
	IsRegex  bool   `json:"is_regex"`
	CVE      string `json:"cve,omitempty"`
}

var wafCVERe = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// wafRuleCVE keeps the rule's CVE only when it is a well-formed CVE id.
func wafRuleCVE(cve string) string {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if wafCVERe.MatchString(cve) {
		return cve
	}
	return ""
}

// UpdateWafRules compiles and stores dynamic WAF rules from the panel.
// Also persists the raw inputs to /etc/infrafence/waf_rules.json for cache reload on restart.
func (w *WebWatcher) UpdateWafRules(rules []WafRuleInput) {
	w.mu.Lock()
	defer w.mu.Unlock()

	compiled := make([]compiledWafRule, 0, len(rules))
	for _, r := range rules {
		target := r.Target
		if target == "" {
			target = "uri"
		}
		cr := compiledWafRule{
			ID:       r.ID,
			Category: r.Category,
			Target:   target,
			Pattern:  strings.ToLower(r.Pattern),
			IsRegex:  r.IsRegex,
			CVE:      wafRuleCVE(r.CVE),
		}
		if r.IsRegex {
			re, err := regexp.Compile("(?i)" + r.Pattern)
			if err != nil {
				log.Printf("[webwatcher] invalid WAF rule regex %q (id=%d): %v", r.Pattern, r.ID, err)
				continue
			}
			cr.Re = re
		}
		compiled = append(compiled, cr)
	}
	w.dynamicWafRules = compiled
	log.Printf("[webwatcher] loaded %d dynamic WAF rules", len(compiled))

	const cachePath = "/etc/infrafence/waf_rules.json"
	if data, err := json.Marshal(rules); err == nil {
		if err := writeCacheFile(cachePath, data); err != nil {
			log.Printf("[webwatcher] failed to save WAF rules cache: %v", err)
		}
	}
}

// LoadWafRulesCache loads dynamic WAF rules from the on-disk cache written by
// UpdateWafRules. Should be called once at startup before the first sync.
func (w *WebWatcher) LoadWafRulesCache() {
	const cachePath = "/etc/infrafence/waf_rules.json"
	data, err := os.ReadFile(cachePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[webwatcher] failed to read WAF rules cache: %v", err)
		}
		return
	}
	var rules []WafRuleInput
	if err := json.Unmarshal(data, &rules); err != nil {
		log.Printf("[webwatcher] failed to parse WAF rules cache: %v", err)
		return
	}
	log.Printf("[webwatcher] loaded %d dynamic WAF rules from cache", len(rules))
	w.UpdateWafRules(rules)
}
