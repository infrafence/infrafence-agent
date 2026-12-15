package watcher

import (
	"context"
	"log"
	"maps"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/infrafence/infrafence-agent/internal/authlog"
	"github.com/infrafence/infrafence-agent/internal/loginhistory"
	"github.com/infrafence/infrafence-agent/internal/logtail"
)

// SSHPattern pairs a compiled regex with the ban reason it represents.
type SSHPattern struct {
	Re     *regexp.Regexp
	Reason string
}

// sshPatterns contains all SSH detection patterns, ordered by frequency.
// Each one is anchored on the whole of sshd's message (the text after the
// "sshd[pid]: " tag, see sshdMessage) and has a group "ip" for the address,
// at the place sshd writes it itself. A client controls part of many of
// these messages: the user name of "Invalid user NAME from ADDR port N" is
// logged as sent, spaces included, so "x from 203.0.113.7" as a user name
// must not frame 203.0.113.7. The user name comes before the address, and
// sshd always ends the message with its own " from ADDR port N" (or
// " ADDR port N"), so the groups before the address are greedy and the
// message is anchored at its end: the address taken is always the last
// one, sshd's. A group "user" is the client's user name: one holding
// " from " is refused (no account has one), so a line built to look like
// another is never counted, whatever the regex makes of it.
//
// Auth failures (normal mode) — standard brute force indicators:
//
//   - "Failed password for root from X port N ssh2"
//   - "Failed password for invalid user foo from X port N ssh2"
//   - "Invalid user foo from X port N"
//   - "pam_unix(sshd:auth): authentication failure; ... rhost=X user=foo"
//   - "maximum authentication attempts exceeded for foo from X port N ssh2"
//   - "Received disconnect from X port N:3: ... Auth fail"
//   - "User foo from X not allowed because ..."
//   - "ROOT LOGIN REFUSED FROM X"
//   - "Disconnecting invalid user foo X port N: Too many authentication failures"
//
// Pre-auth scanning (ddos mode) — connection-level abuse:
//
//   - "Did not receive identification string from X port N"
//   - "Bad protocol version identification '...' from X port N"
//   - "Unable to negotiate with X port N: no matching ..."
//   - "Connection closed by X port N [preauth]"
//   - "banner exchange: Connection from X port N: ..."
//   - "ssh_dispatch_run_fatal: Connection from X port N: ..."
//   - "Timeout before authentication for X port N"
var sshPatterns = []SSHPattern{
	// ── Auth failures (most common first) ──────────────────────────────
	{Re: sshRe(`Failed \S+ for (?:invalid user )?(?P<user>.*) from ` + sshIP + ` port \d+ ssh2(?:: .*)?`), Reason: "brute_force_ssh"},
	{Re: sshRe(`[iI](?:llegal|nvalid) user (?P<user>.*) from ` + sshIP + `(?: port \d+)?`), Reason: "brute_force_ssh"},
	{Re: sshRe(`pam_[a-z_]+\(sshd:auth\): +authentication failure; logname=\S* uid=\d+ euid=\d+ tty=\S* ruser=\S* rhost=` + sshIP + `(?:\s+user=(?P<user>.*))?`), Reason: "brute_force_ssh"},
	{Re: sshRe(`maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from ` + sshIP + ` port \d+ ssh2(?: \[preauth\])?`), Reason: "brute_force_ssh"},
	{Re: sshRe(`Received disconnect from ` + sshIP + `(?: port \d+)?: ?3: .*Auth fail.*`), Reason: "brute_force_ssh"},
	{Re: sshRe(`User (?P<user>.*) from ` + sshIP + ` not allowed because [a-zA-Z' ]+`), Reason: "brute_force_ssh"},
	{Re: sshRe(`ROOT LOGIN REFUSED FROM ` + sshIP + `(?: port \d+)?(?: \[preauth\])?`), Reason: "brute_force_ssh"},
	{Re: sshRe(`refused connect from \S+ \(` + sshIP + `\)`), Reason: "brute_force_ssh"},
	{Re: sshRe(`Disconnecting (?:invalid|authenticating) user (?P<user>.*) ` + sshIP + ` port \d+: Too many authentication failures \[preauth\]`), Reason: "brute_force_ssh"},

	// ── Pre-auth scanning / DDoS ───────────────────────────────────────
	{Re: sshRe(`Did not receive identification string from ` + sshIP + `(?: port \d+)?`), Reason: "brute_force_ssh_preauth"},
	{Re: sshRe(`Bad protocol version identification '.*' from ` + sshIP + `(?: port \d+)?`), Reason: "brute_force_ssh_preauth"},
	{Re: sshRe(`Unable to negotiate with ` + sshIP + `(?: port \d+)?: .*`), Reason: "brute_force_ssh_preauth"},
	{Re: sshRe(`(?:banner exchange|ssh_dispatch_run_fatal): Connection from ` + sshIP + ` port \d+: .*`), Reason: "brute_force_ssh_preauth"},
	{Re: sshRe(`Connection (?:closed|reset) by ` + sshIP + `(?: port \d+)? \[preauth\]`), Reason: "brute_force_ssh_preauth"},
	{Re: sshRe(`Timeout before authentication for (?:connection from )?` + sshIP + `(?: port \d+)?(?: to \S+, pid = \d+)?(?: \[preauth\])?`), Reason: "brute_force_ssh_preauth"},
}

// sshIP is an IPv4 or IPv6 address; net.ParseIP decides.
const sshIP = `(?P<ip>[0-9A-Fa-f:.]{2,45})`

// sshRe anchors a message pattern on the whole message, after sshd's
// optional "error: " or "fatal: " level.
func sshRe(msg string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:(?:error|fatal): )?` + msg + `$`)
}

// reSSHDTag is sshd's syslog tag: sshd, or sshd-session and sshd-auth
// (OpenSSH 9.8 and 10.0 split it), with the pid.
var reSSHDTag = regexp.MustCompile(`^sshd(?:-session|-auth)?(?:\[\d+\])?$`)

// reBusyboxSSHD: busybox syslogd's layout, with the facility and level
// before the tag ("Mmm dd hh:mm:ss host auth.info sshd[pid]: message").
var reBusyboxSSHD = regexp.MustCompile(`^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S+ [a-z0-9]+\.[a-z]+ sshd(?:-session|-auth)?(?:\[\d+\])?: (.*)$`)

// sshdMessage returns sshd's message of a syslog-format line: the text
// after the "sshd[pid]: " tag, which must end the line's header (a host
// name or a time holds no ": "). A line of another program, or with a tag
// that is not exactly sshd's ("x sshd[1]", which a local program can log
// under), is not sshd's. A line with no header at all is taken as the bare
// message: the patterns are anchored on its start, so a line with a header
// of another layout never matches.
func sshdMessage(line string) (string, bool) {
	if tag, msg, ok := loginhistory.SyslogMessage(line); ok {
		if reSSHDTag.MatchString(tag) {
			return msg, true
		}
		return "", false
	}
	if m := reBusyboxSSHD.FindStringSubmatch(line); m != nil {
		return m[1], true
	}
	return line, true
}

// BanFunc is called when an IP exceeds the threshold.
type BanFunc func(ip, reason string, count int)

// CheckIPFunc is called for every detected IP. If it returns a non-empty reason,
// the IP is banned immediately (used for geoblocking).
type CheckIPFunc func(ip string) (banReason string)

// Config holds the watcher's tunable parameters.
type Config struct {
	Threshold int
	Window    time.Duration
}

// Watcher tails auth.log and calls onBan when an IP exceeds the threshold.
type Watcher struct {
	logPath string
	source  authlog.Source
	onBan   BanFunc
	onEvent EventFunc
	checkIP CheckIPFunc
	// onLogin sees every successful SSH login line; neverBan says why an
	// address must not be banned ("" : it may be). See SetLoginGuard.
	onLogin  func(line string)
	neverBan func(ip string) string
	spare    SpareFunc

	mu          sync.Mutex
	threshold   int
	window      time.Duration
	attempts    map[string][]time.Time
	banned      map[string]bool
	spared      map[string]bool // in banned, but not banned (spare)
	whitelist   map[string]bool // IPs or CIDRs that are never banned
	wlNets      []*net.IPNet    // parsed CIDR whitelists
	monitorMode bool            // when true, detect but do not ban
}

func New(onBan BanFunc) *Watcher {
	src := authlog.Detect()

	return &Watcher{
		logPath:   src.Path,
		source:    src,
		threshold: 5,
		window:    5 * time.Minute,
		onBan:     onBan,
		attempts:  make(map[string][]time.Time),
		banned:    make(map[string]bool),
		spared:    make(map[string]bool),
		whitelist: make(map[string]bool),
	}
}

// SetCheckIP sets a callback that is invoked for every unique IP seen.
// If it returns a non-empty string, the IP is banned immediately.
func (w *Watcher) SetCheckIP(fn CheckIPFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.checkIP = fn
}

// SetLoginGuard sets the successful-login hook (onLogin, called with every
// "Accepted ..." line, also while the session tracker is off) and the guard
// consulted before a ban: an address neverBan names a reason for is not
// banned; its attack is still reported, with action "not_banned".
func (w *Watcher) SetLoginGuard(onLogin func(line string), neverBan func(ip string) string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onLogin, w.neverBan = onLogin, neverBan
}

// SetSpare sets the customer logins' guard (see SpareFunc).
func (w *Watcher) SetSpare(fn SpareFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.spare = fn
}

// SetOnEvent sets the callback used to report detection events (e.g. in monitor mode).
func (w *Watcher) SetOnEvent(fn EventFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onEvent = fn
}

// SetMonitorMode enables or disables monitor-only mode. When enabled, the
// watcher detects attacks and reports events but does not call onBan.
func (w *Watcher) SetMonitorMode(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.monitorMode = enabled
	log.Printf("[watcher] monitor mode: %v", enabled)
}

// UpdateConfig reconfigures threshold and window at runtime.
func (w *Watcher) UpdateConfig(cfg Config) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if cfg.Threshold > 0 {
		w.threshold = cfg.Threshold
	}
	if cfg.Window > 0 {
		w.window = cfg.Window
	}

	log.Printf("[watcher] config updated: threshold=%d window=%s", w.threshold, w.window)
}

// customSSHPatterns are the per-server patterns defined in the dashboard.
// They are checked after the built-in ones, never instead of them.
var customSSHPatterns atomic.Pointer[[]SSHPattern]

// SetCustomPatterns replaces the dashboard-defined SSH patterns; an empty
// list leaves only the built-in ones.
func (w *Watcher) SetCustomPatterns(patterns []SSHPattern) {
	cp := append([]SSHPattern(nil), patterns...)
	old := customSSHPatterns.Swap(&cp)
	if old == nil && len(cp) == 0 {
		return
	}
	if old == nil || len(*old) != len(cp) {
		log.Printf("[watcher] custom SSH patterns: %d (plus %d built-in)", len(cp), len(sshPatterns))
	}
}

// ParsePattern compiles a regex string into an SSHPattern. Returns nil on
// error or when the regex has no capture group for the IP address.
func ParsePattern(pattern, reason string) *SSHPattern {
	if len(pattern) > 1000 {
		log.Printf("[watcher] pattern too long (%d chars), ignored", len(pattern))
		return nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		log.Printf("[watcher] invalid pattern %q: %v", pattern, err)
		return nil
	}
	if re.NumSubexp() < 1 {
		log.Printf("[watcher] pattern %q has no capture group for the IP, ignored", pattern)
		return nil
	}
	if reason == "" {
		reason = "brute_force_ssh"
	}
	return &SSHPattern{Re: re, Reason: reason}
}

// matchSSH returns the IP and reason of the first matching pattern:
// built-in first (on sshd's own messages only), then the dashboard's (on
// the whole line). The address is returned in canonical form ("::ffff:"
// addresses as IPv4), or "" when the text is not an address.
func matchSSH(line string) (ip, reason string) {
	if msg, ok := sshdMessage(line); ok {
		for _, p := range sshPatterns {
			m := p.Re.FindStringSubmatch(msg)
			if m == nil {
				continue
			}
			if u := p.Re.SubexpIndex("user"); u > 0 && strings.Contains(m[u], " from ") {
				return "", "" // a user name built to look like another line
			}
			if ip := canonicalIP(m[p.Re.SubexpIndex("ip")]); ip != "" {
				return ip, p.Reason
			}
			return "", ""
		}
	}
	if custom := customSSHPatterns.Load(); custom != nil {
		for _, p := range *custom {
			if m := p.Re.FindStringSubmatch(line); len(m) >= 2 {
				if ip := canonicalIP(m[1]); ip != "" {
					return ip, p.Reason
				}
			}
		}
	}
	return "", ""
}

// canonicalIP returns s as a canonical address, "" when it is none.
func canonicalIP(s string) string {
	p := net.ParseIP(s)
	if p == nil {
		return ""
	}
	if v4 := p.To4(); v4 != nil {
		return v4.String()
	}
	return p.String()
}

// UpdateWhitelist replaces the whitelist with a new set of IPs/CIDRs.
func (w *Watcher) UpdateWhitelist(ips []string, cidrs []string) {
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

	log.Printf("[watcher] whitelist updated: %d IPs, %d CIDRs", len(ips), len(w.wlNets))
}

// isWhitelisted checks if an IP is in the whitelist. Caller must hold w.mu.
func (w *Watcher) isWhitelisted(ip string) bool {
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

// Run starts tailing the log file. Blocks indefinitely.
func (w *Watcher) Run() {
	log.Printf("[watcher] watching %s (threshold: %d in %s)", w.source, w.threshold, w.window)

	go w.cleanupLoop()

	for {
		if w.source.Journal {
			err := authlog.FollowJournal(context.Background(), w.processLine)
			log.Printf("[watcher] journal: %v — retrying in 5s", err)
			time.Sleep(5 * time.Second)
			continue
		}
		if err := w.tail(); err != nil {
			log.Printf("[watcher] error: %v — retrying in 5s", err)
			time.Sleep(5 * time.Second)
		}
	}
}

// cleanupLoop periodically prunes stale entries from attempts and banned maps
// to prevent unbounded memory growth on long-running agents. Without this,
// each unique attacker IP leaves a permanent residue in memory.
func (w *Watcher) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		w.pruneStale()
	}
}

func (w *Watcher) pruneStale() {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	for ip, times := range w.attempts {
		var recent []time.Time
		for _, t := range times {
			if now.Sub(t) <= w.window {
				recent = append(recent, t)
			}
		}
		if len(recent) == 0 {
			delete(w.attempts, ip)
			delete(w.banned, ip)
			delete(w.spared, ip)
		} else {
			w.attempts[ip] = recent
		}
	}
	const maxEntries = 50000
	if len(w.attempts) > maxEntries {
		w.attempts = make(map[string][]time.Time)
		w.banned = make(map[string]bool)
		w.spared = make(map[string]bool)
		log.Printf("[watcher] attempts map exceeded %d entries — reset", maxEntries)
	}
}

// tail follows the log file within logtail's bounds: a regular file only,
// read at most 1 MiB at a time, lines over 64 KiB dropped.
func (w *Watcher) tail() error {
	return logtail.Follow(context.Background(), w.logPath, 0, w.processLine)
}

// isPrivateIP returns true for loopback, link-local, and RFC-1918 private IPs
// (e.g. 127.x, 10.x, 172.16-31.x, 192.168.x, Docker bridge 172.20.0.1).
// These must never be reported as events or banned.
func isPrivateIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsPrivate()
}

func (w *Watcher) processLine(line string) {
	if strings.Contains(line, "Accepted ") {
		w.mu.Lock()
		onLogin := w.onLogin
		w.mu.Unlock()
		if onLogin != nil {
			onLogin(line)
		}
	}
	ip, reason := matchSSH(line)
	if ip == "" {
		return
	}

	if isPrivateIP(ip) {
		return
	}

	w.recordAttempt(ip, reason)
}

// recordAttempt tracks a failed attempt for the given IP and bans when threshold is exceeded.
func (w *Watcher) recordAttempt(ip, reason string) {
	now := time.Now()

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.banned[ip] {
		if w.spared[ip] && !w.monitorMode && !w.isWhitelisted(ip) && (w.neverBan == nil || w.neverBan(ip) == "") && w.spare(ip, reason) == nil {
			// Not protected any more.
			delete(w.spared, ip)
			go w.onBan(ip, reason, w.threshold)
			w.emitBanEvent(ip, reason, w.threshold)
		}
		return
	}

	if w.isWhitelisted(ip) {
		return
	}

	// Check geoblocking callback first — immediate ban
	if w.checkIP != nil {
		if banReason := w.checkIP(ip); banReason != "" {
			w.banned[ip] = true
			if w.guarded(ip, banReason, 1) {
				return
			}
			if w.monitorMode {
				if w.onEvent != nil {
					go w.onEvent(ip, "brute_force", "critical", map[string]string{
						"reason": banReason,
					})
				}
			} else {
				go w.onBan(ip, banReason, 1)
				w.emitBanEvent(ip, banReason, 1)
			}
			return
		}
	}

	// Keep only attempts within the window
	var recent []time.Time
	for _, t := range w.attempts[ip] {
		if now.Sub(t) <= w.window {
			recent = append(recent, t)
		}
	}

	recent = append(recent, now)
	w.attempts[ip] = recent

	if len(recent) >= w.threshold {
		w.banned[ip] = true
		count := len(recent)
		if w.guarded(ip, reason, count) {
			return
		}
		if w.monitorMode {
			if w.onEvent != nil {
				go w.onEvent(ip, "brute_force", "critical", map[string]string{
					"reason": reason,
				})
			}
		} else {
			go w.onBan(ip, reason, count)
			w.emitBanEvent(ip, reason, count)
		}
	}
}

// GuessedLogin reports whether ip reached the brute-force threshold of
// failed attempts within the window: a login from it right after is a
// guess that worked, not an administrator's address.
func (w *Watcher) GuessedLogin(ip string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	now := time.Now()
	for _, t := range w.attempts[ip] {
		if now.Sub(t) <= w.window {
			n++
		}
	}
	return n >= w.threshold
}

// guarded reports the attack of an address the login guard or a customer's
// login protects, which is not banned. Caller must hold w.mu.
func (w *Watcher) guarded(ip, reason string, attempts int) bool {
	if w.monitorMode {
		return false
	}
	d := map[string]string{}
	if w.neverBan != nil {
		if why := w.neverBan(ip); why != "" {
			d["action"], d["not_banned"] = "not_banned", why
		}
	}
	if len(d) == 0 && w.spare != nil {
		maps.Copy(d, w.spare(ip, reason))
		if len(d) > 0 {
			w.spared[ip] = true
		}
	}
	if len(d) == 0 {
		return false
	}
	d["reason"], d["attempts"] = reason, strconv.Itoa(attempts)
	if w.onEvent != nil {
		go w.onEvent(ip, "brute_force", "critical", d)
	}
	return true
}

// emitBanEvent reports the attack behind a ban as an event too. Without it,
// SSH brute force only ever reached the bans table in enforcement mode and
// never showed up in the event stream or the SSH tile.
func (w *Watcher) emitBanEvent(ip, reason string, attempts int) {
	if w.onEvent == nil {
		return
	}
	go w.onEvent(ip, "brute_force", "critical", map[string]string{
		"reason":   reason,
		"attempts": strconv.Itoa(attempts),
		"action":   "banned",
	})
}
