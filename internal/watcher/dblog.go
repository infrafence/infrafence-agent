package watcher

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/logtail"
	"github.com/infrafence/infrafence-agent/internal/netstate"
)

// DBPattern pairs a compiled regex with the event reason and the default
// port of its database (for the declared clients of that port). Its group
// "ip" (or its first group) is the client's address. OneIP: the line must
// hold no other address (see onlyAddress).
type DBPattern struct {
	Re     *regexp.Regexp
	Reason string
	Port   int
	OneIP  bool
	// ByPID: the line has no client address of PostgreSQL's own: it is
	// the one of the backend's "connection received" line (pgClients).
	ByPID bool
}

// dbPatterns contains all database auth detection patterns.
//
// A client chooses the user and database names these messages quote, as
// sent, so a pattern must not take an address out of them: "x host=9.9.9.9"
// as a PostgreSQL role, or 'a'@'9.9.9.9' as a MySQL user, would frame
// 9.9.9.9. MySQL ends its messages with its own text after the address, so
// those are anchored at the end. PostgreSQL and the older MongoDB messages
// quote names on both sides of the address (and log_line_prefix can put
// %u before it): there the line must hold that one address only, or it is
// not counted.
//
// MySQL / MariaDB:
//   - "Access denied for user 'root'@'X' (using password: YES)"
//   - "Host 'X' is blocked because of many connection errors"
//   - "Aborted connection N to db: 'd' user: 'u' host: 'X' (Got an error reading communication packets)"
//
// PostgreSQL (with log_connections, and %p in log_line_prefix):
//   - "[pid] LOG: connection received: host=X port=N" gives the backend's
//     client; its later lines are counted for that client:
//   - "[pid] FATAL: password authentication failed for user ..."
//   - "[pid] LOG: could not receive data from client: Connection reset by peer"
//   - "FATAL: no pg_hba.conf entry for host \"X\", user ..." (the address is
//     in the message itself)
//
// An address log_line_prefix shows (%h, %r) is never taken: a role or
// database name in the same prefix (%u, %d) can read "host=X" too.
//
// MongoDB:
//   - 4.4 and later (JSON): "msg":"Authentication failed", "remote":"X:port"
//   - older: "Failed to authenticate u@db from client X:port ...",
//     "... client: X"
var dbPatterns = []DBPattern{
	// ── MySQL / MariaDB ───────────────────────────────────────────────
	{Re: regexp.MustCompile(`Access denied for user '.*'@'` + dbIP + `' \(using password: (?:YES|NO)\)\.?$`), Reason: "db_brute_force", Port: 3306},
	{Re: regexp.MustCompile(`Host '` + dbIP + `' is blocked because of many connection errors(?:; unblock with 'mysqladmin flush-hosts')?\.?$`), Reason: "db_brute_force", Port: 3306},
	{Re: regexp.MustCompile(`Aborted connection \d+ to db: '.*' user: '.*' host: '` + dbIP + `' \([^()]*\)\.?$`), Reason: "db_suspicious", Port: 3306},

	// ── PostgreSQL (the client is found by its backend pid: pgClients) ──
	{Re: regexp.MustCompile(`FATAL:\s+no pg_hba\.conf entry for host "?` + dbIP), Reason: "db_brute_force", Port: 5432, OneIP: true},
	{Re: regexp.MustCompile(`FATAL:\s+password authentication failed for user "`), Reason: "db_brute_force", Port: 5432, ByPID: true},
	{Re: regexp.MustCompile(`could not receive data from client: `), Reason: "db_suspicious", Port: 5432, ByPID: true},

	// ── MongoDB (before 4.4; 4.4+ JSON lines: mongoJSONFailure) ───────
	{Re: regexp.MustCompile(`(?:Failed to authenticate|[Aa]uthentication failed).*(?:from client|client:)\s*` + dbIP), Reason: "db_brute_force", Port: 27017, OneIP: true},
	{Re: regexp.MustCompile(`Unauthorized.*client:\s*` + dbIP), Reason: "db_brute_force", Port: 27017, OneIP: true},
}

// dbIP captures an IPv4 or IPv6 address (net.ParseIP decides); vsftpd
// and MongoDB write IPv4 clients as ::ffff:a.b.c.d on IPv6 sockets.
const dbIP = `(?P<ip>[0-9A-Fa-f:.]{2,45})`

// pgConnReceived is PostgreSQL's own message (log_connections), written
// before the backend knows the role or the database: the address ends it.
var pgConnReceived = regexp.MustCompile(`LOG:\s+connection received: host=` + dbIP + `(?: port=\d+)?$`)

// rePGPID: the backend pid of log_line_prefix's "[%p]", the first one.
var rePGPID = regexp.MustCompile(`\[(\d{1,10})\]`)

// pgClients remembers the client of each PostgreSQL backend for a minute
// (at most pgClientsMax backends).
var pgClients = struct {
	sync.Mutex
	m map[string]pgClient
}{m: map[string]pgClient{}}

type pgClient struct {
	ip string
	at time.Time
}

const pgClientsMax = 10000

func pgClientOf(line string) string {
	m := rePGPID.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	pgClients.Lock()
	defer pgClients.Unlock()
	c, ok := pgClients.m[m[1]]
	if !ok || time.Since(c.at) > time.Minute {
		return ""
	}
	return c.ip
}

func notePGClient(line string) bool {
	m := pgConnReceived.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	pid := rePGPID.FindStringSubmatch(line)
	ip := canonicalIP(m[1])
	if pid == nil || ip == "" {
		return true
	}
	pgClients.Lock()
	defer pgClients.Unlock()
	if len(pgClients.m) >= pgClientsMax {
		for k, c := range pgClients.m {
			if time.Since(c.at) > time.Minute {
				delete(pgClients.m, k)
			}
		}
		if len(pgClients.m) >= pgClientsMax {
			return true
		}
	}
	pgClients.m[pid[1]] = pgClient{ip, time.Now()}
	return true
}

// matchDBLine returns the client address and the pattern of a database log
// line, or "" and nil.
func matchDBLine(line string) (string, *DBPattern) {
	if ip, ok := mongoJSONFailure(line); ok {
		return ip, &mongoJSONPattern
	}
	if notePGClient(line) {
		return "", nil
	}
	for i := range dbPatterns {
		p := &dbPatterns[i]
		m := p.Re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if p.ByPID {
			if ip := pgClientOf(line); ip != "" {
				return ip, p
			}
			return "", nil
		}
		ip := canonicalIP(stripPort(m[p.Re.SubexpIndex("ip")]))
		if ip == "" || (p.OneIP && !onlyAddress(line, ip)) {
			return "", nil
		}
		return ip, p
	}
	return "", nil
}

var mongoJSONPattern = DBPattern{Reason: "db_brute_force", Port: 27017}

// mongoJSONFailure reads a MongoDB 4.4+ structured log line: an
// "Authentication failed" message and its attr.remote ("X:port", JSON
// escaped, so a user name can't add fields).
func mongoJSONFailure(line string) (string, bool) {
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, "Authentication failed") {
		return "", false
	}
	var e struct {
		Msg  string `json:"msg"`
		Attr struct {
			Remote string `json:"remote"`
		} `json:"attr"`
	}
	if json.Unmarshal([]byte(line), &e) != nil || e.Msg != "Authentication failed" {
		return "", false
	}
	host, _, err := net.SplitHostPort(e.Attr.Remote)
	if err != nil {
		return "", false
	}
	ip := canonicalIP(host)
	return ip, ip != ""
}

// stripPort drops a ":port" after an IPv4 address ("1.2.3.4:5678").
func stripPort(s string) string {
	if i := strings.LastIndexByte(s, ':'); i > 0 && strings.Count(s, ":") == 1 {
		return s[:i]
	}
	return s
}

// reAddrToken: the runs of characters an address is made of.
var reAddrToken = regexp.MustCompile(`[0-9A-Fa-f:.]{2,}`)

// onlyAddress reports whether ip is the only address in line (another
// address, in a name a client chose, makes the line ambiguous: not
// counted). "1.2.3.4:5678" counts as 1.2.3.4.
func onlyAddress(line, ip string) bool {
	for _, tok := range reAddrToken.FindAllString(line, -1) {
		tok = strings.Trim(tok, ".:")
		a := canonicalIP(tok)
		if a == "" {
			a = canonicalIP(stripPort(tok))
		}
		if a != "" && a != ip {
			return false
		}
	}
	return true
}

// DBLogPath holds a detected database log path and its type.
type DBLogPath struct {
	Path   string
	DBType string // "mysql", "postgresql", "mongodb"
}

// DBWatcher tails database logs and calls onBan when an IP exceeds the threshold.
type DBWatcher struct {
	logPaths []DBLogPath
	onBan    BanFunc
	onEvent  EventFunc
	checkIP  CheckIPFunc
	// knownClient says why an address must not be banned for a failed
	// login on port ("": it may be): a known client of the database. See
	// SetKnownClient.
	knownClient func(ip string, port int) string
	spare       SpareFunc // customer logins

	mu          sync.Mutex
	threshold   int
	window      time.Duration
	attempts    map[string][]time.Time
	banned      map[string]bool
	spared      map[string]bool // in banned, but not banned (spare)
	whitelist   map[string]bool
	wlNets      []*net.IPNet
	monitorMode bool
	// knownSeen: the guard's answer per address, for one window. dropped:
	// the dropped connections (db_suspicious) per address, reported once a
	// window.
	knownSeen map[string]*dbKnown // key: address and port
	dropped   map[string]*dbDropped
}

// dbKnown is the guard's answer for an address, asked at since.
type dbKnown struct {
	since time.Time
	why   string
	// geo: the country ban it was spared was reported.
	geo bool
}

// dbDropped counts the dropped connections of an address since the window
// that started at since was reported.
type dbDropped struct {
	since time.Time
	lines int
}

// dbMaxEntries bounds each per-address map of the watcher.
const dbMaxEntries = 50000

// detectDBLogPaths returns all detected database log paths.
func detectDBLogPaths() []DBLogPath {
	if p := os.Getenv("DB_LOG_PATH"); p != "" {
		return []DBLogPath{{Path: p, DBType: "custom"}}
	}

	var paths []DBLogPath

	// MySQL / MariaDB
	mysqlPaths := []string{
		"/var/log/mysql/error.log",
		"/var/log/mysqld.log",
		"/var/log/mariadb/mariadb.log",
		"/var/log/mysql/mysql-error.log",
	}
	for _, p := range mysqlPaths {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, DBLogPath{Path: p, DBType: "mysql"})
			break // one MySQL log is enough
		}
	}

	// PostgreSQL
	pgPaths := []string{
		"/var/log/postgresql/postgresql-main.log",
		"/var/log/postgresql/postgresql.log",
	}
	for _, p := range pgPaths {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, DBLogPath{Path: p, DBType: "postgresql"})
			break
		}
	}
	// Also check pg_log directories (version-specific)
	pgDirs := []string{"/var/lib/pgsql/data/pg_log", "/var/lib/pgsql/data/log"}
	for _, dir := range pgDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".log") {
				paths = append(paths, DBLogPath{Path: dir + "/" + e.Name(), DBType: "postgresql"})
				break
			}
		}
		break
	}

	// MongoDB
	mongoPaths := []string{
		"/var/log/mongodb/mongod.log",
		"/var/log/mongod.log",
	}
	for _, p := range mongoPaths {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, DBLogPath{Path: p, DBType: "mongodb"})
			break
		}
	}

	return paths
}

// HasDBService returns true if a database server is detected.
func HasDBService() bool {
	for _, svc := range []string{"mysql", "mysqld", "mariadb", "postgresql", "mongod"} {
		if out, err := exec.Command("systemctl", "is-active", svc).Output(); err == nil {
			if strings.TrimSpace(string(out)) == "active" {
				return true
			}
		}
	}
	return len(detectDBLogPaths()) > 0
}

// ExposedDBPort is a database port reachable from the internet: listening
// on all addresses (0.0.0.0, [::]) or on a public address of the host.
type ExposedDBPort struct {
	Port    int
	Service string // MySQL/MariaDB, PostgreSQL, MongoDB, Redis
	Warning string
	// BindAddress: the exposed listening addresses, "0.0.0.0:3306",
	// "[::]:3306, 203.0.113.10:3306".
	BindAddress string
}

// dbPorts are the database ports checked, in report order.
var dbPorts = []PortService{
	{3306, "MySQL/MariaDB"},
	{5432, "PostgreSQL"},
	{6379, "Redis"},
	{27017, "MongoDB"},
}

// PortService is a TCP port and the service that normally listens on it.
type PortService struct {
	Port int
	Name string
}

// Replaced in tests.
var (
	dbSockets     = netstate.Sockets
	dbHasPublicV6 = netstate.HasPublicIPv6
)

// ExposedDBPortList checks which database ports listen on all addresses
// (0.0.0.0 or [::]) or on a public address, in port order. Read only: the
// kernel's socket table (/proc/net/tcp, tcp6), no connection is made.
func ExposedDBPortList() []ExposedDBPort {
	return exposedDBPorts(dbSockets(), dbHasPublicV6())
}

// ExposedPortList is ExposedDBPortList for the ports of table, in table
// order (same rules, same read-only source).
func ExposedPortList(table []PortService) []ExposedDBPort {
	return exposedPorts(dbSockets(), dbHasPublicV6(), table)
}

func exposedDBPorts(socks []netstate.Conn, publicV6 bool) []ExposedDBPort {
	return exposedPorts(socks, publicV6, dbPorts)
}

func exposedPorts(socks []netstate.Conn, publicV6 bool, table []PortService) []ExposedDBPort {
	const listen = 0x0A
	var exposed []ExposedDBPort
	for _, entry := range table {
		db := struct {
			port int
			name string
		}{entry.Port, entry.Name}
		var binds []string
		seen := map[string]bool{}
		ipv4 := false
		for _, c := range socks {
			if c.State == listen && c.LocalPort == db.port && c.LocalIP.To4() != nil {
				ipv4 = true
			}
		}
		for _, c := range socks {
			if c.State != listen || c.LocalPort != db.port {
				continue
			}
			ip := c.LocalIP
			switch {
			case ip.IsUnspecified() && ip.To4() == nil:
				// [::] also takes IPv4 unless the socket is IPv6-only. A
				// daemon that opens an IPv4 socket too sets IPv6-only; then,
				// without a public IPv6 address, nothing reaches it.
				if !publicV6 && ipv4 {
					continue
				}
			case ip.IsUnspecified():
			case netstate.IsPublic(ip):
			default:
				continue // loopback, private, link-local
			}
			b := net.JoinHostPort(ip.String(), strconv.Itoa(db.port))
			if !seen[b] {
				seen[b] = true
				binds = append(binds, b)
			}
		}
		if len(binds) == 0 {
			continue
		}
		sort.Strings(binds)
		bind := strings.Join(binds, ", ")
		exposed = append(exposed, ExposedDBPort{
			Port:        db.port,
			Service:     db.name,
			Warning:     fmt.Sprintf("%s is exposed publicly on port %d", db.name, db.port),
			BindAddress: bind,
		})
	}
	return exposed
}

// NewDBWatcher creates a watcher for database logs.
// Returns nil if no database logs are found.
func NewDBWatcher(onBan BanFunc) *DBWatcher {
	paths := detectDBLogPaths()
	if len(paths) == 0 {
		return nil
	}

	return &DBWatcher{
		logPaths:  paths,
		threshold: 5,
		window:    5 * time.Minute,
		onBan:     onBan,
		attempts:  make(map[string][]time.Time),
		banned:    make(map[string]bool),
		spared:    make(map[string]bool),
		whitelist: make(map[string]bool),
	}
}

func (w *DBWatcher) SetCheckIP(fn CheckIPFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.checkIP = fn
}

func (w *DBWatcher) SetOnEvent(fn EventFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onEvent = fn
}

// SetKnownClient sets the guard consulted before a ban (country included):
// an address knownClient names a reason for is not banned; its attack is
// still reported, with action "not_banned".
func (w *DBWatcher) SetKnownClient(knownClient func(ip string, port int) string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.knownClient = knownClient
}

// SetSpare sets the customer logins' guard (see SpareFunc).
func (w *DBWatcher) SetSpare(fn SpareFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.spare = fn
}

func (w *DBWatcher) SetMonitorMode(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.monitorMode = enabled
}

func (w *DBWatcher) UpdateConfig(cfg Config) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if cfg.Threshold > 0 {
		w.threshold = cfg.Threshold
	}
	if cfg.Window > 0 {
		w.window = cfg.Window
	}
}

func (w *DBWatcher) UpdateWhitelist(ips []string, cidrs []string) {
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

func (w *DBWatcher) isWhitelisted(ip string) bool {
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

// Run starts tailing all detected database log files. Blocks indefinitely.
func (w *DBWatcher) Run() {
	for _, lp := range w.logPaths {
		log.Printf("[dbwatcher] watching %s (%s) (threshold: %d in %s)", lp.Path, lp.DBType, w.threshold, w.window)
		go w.tailFile(lp.Path)
	}
	go w.cleanupLoop()
	// Block forever
	select {}
}

func (w *DBWatcher) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		w.cleanup(time.Now())
	}
}

// cleanup forgets what is out of the window: attempts, and with them the
// address's ban state, the guard's answers and old dropped-connection
// counts (kept one window more, so the next event carries them).
func (w *DBWatcher) cleanup(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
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
	for ip, k := range w.knownSeen {
		if now.Sub(k.since) > w.window {
			delete(w.knownSeen, ip)
		}
	}
	for ip, d := range w.dropped {
		if now.Sub(d.since) > 2*w.window {
			delete(w.dropped, ip)
		}
	}
	if len(w.attempts) > dbMaxEntries {
		w.attempts = make(map[string][]time.Time)
		w.banned = make(map[string]bool)
		w.spared = make(map[string]bool)
		log.Printf("[dbwatcher] attempts map exceeded %d entries — reset", dbMaxEntries)
	}
	if len(w.knownSeen) > dbMaxEntries {
		w.knownSeen = nil
	}
	if len(w.dropped) > dbMaxEntries {
		w.dropped = nil
	}
}

func (w *DBWatcher) tailFile(path string) {
	for {
		if err := w.tail(path); err != nil {
			log.Printf("[dbwatcher] error tailing %s: %v — retrying in 5s", path, err)
			time.Sleep(5 * time.Second)
		}
	}
}

// tail follows one database log within logtail's bounds (a log the
// database's own account writes to may be made huge, sparse or a FIFO).
func (w *DBWatcher) tail(path string) error {
	return logtail.Follow(context.Background(), path, 0, w.processLine)
}

func (w *DBWatcher) processLine(line string) {
	ip, p := matchDBLine(line)
	if p == nil {
		return
	}
	reason, port := p.Reason, p.Port
	if isPrivateIP(ip) {
		return
	}
	w.recordAttempt(ip, reason, port)
}

func (w *DBWatcher) recordAttempt(ip, reason string, port int) {
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.banned[ip] {
		if w.spared[ip] && !w.monitorMode && !w.isWhitelisted(ip) && reason == "db_brute_force" && w.spare(ip, reason) == nil {
			// Not protected any more.
			delete(w.spared, ip)
			go w.onBan(ip, reason, w.threshold)
		}
		return
	}
	if w.isWhitelisted(ip) {
		return
	}
	severity := "warning"
	if reason == "db_brute_force" {
		severity = "critical"
	}

	// Geoblocking (a known client is not banned for its country: reported
	// once a window)
	if w.checkIP != nil {
		if banReason := w.checkIP(ip); banReason != "" {
			k := w.known(ip, port, now)
			if k == nil || k.why == "" {
				w.banned[ip] = true
				if w.monitorMode {
					if w.onEvent != nil {
						go w.onEvent(ip, reason, "critical", map[string]string{"reason": banReason})
					}
				} else {
					go w.onBan(ip, banReason, 1)
				}
				return
			}
			if !k.geo {
				k.geo = true
				log.Printf("[dbwatcher] not banning %s for its country: known database client (%s, %s)", ip, k.why, banReason)
				if w.onEvent != nil {
					go w.onEvent(ip, reason, severity, map[string]string{
						"reason":     banReason,
						"action":     "not_banned",
						"not_banned": k.why,
					})
				}
			}
		}
	}

	// A dropped connection (db_suspicious) is not an attack: legitimate
	// clients drop connections all the time. Reported once a window, with
	// the lines since the last report, never counted toward a ban. A port
	// scanner that only leaves such lines is not banned by this watcher.
	if reason != "db_brute_force" {
		d := w.dropped[ip]
		if d != nil && now.Sub(d.since) <= w.window {
			d.lines++
			return
		}
		lines := 1
		if d != nil {
			lines += d.lines
		}
		if w.dropped == nil {
			w.dropped = make(map[string]*dbDropped)
		}
		w.dropped[ip] = &dbDropped{since: now}
		if w.onEvent != nil {
			go w.onEvent(ip, reason, severity, map[string]string{"lines": strconv.Itoa(lines)})
		}
		return
	}

	// Report event
	if w.onEvent != nil {
		go w.onEvent(ip, reason, severity, map[string]string{})
	}

	// Threshold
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
		if w.monitorMode {
			return
		}
		if k := w.known(ip, port, now); k != nil && k.why != "" {
			// An application with a wrong or just changed password: not
			// cut off. Reported once per window.
			log.Printf("[dbwatcher] not banning %s: known database client (%s, %d failed logins)", ip, k.why, count)
			if w.onEvent != nil {
				go w.onEvent(ip, reason, "critical", map[string]string{
					"reason":     reason,
					"attempts":   strconv.Itoa(count),
					"action":     "not_banned",
					"not_banned": k.why,
				})
			}
			return
		}
		if w.spare != nil {
			if d := w.spare(ip, reason); d != nil {
				w.spared[ip] = true
				d["reason"], d["attempts"] = reason, strconv.Itoa(count)
				if w.onEvent != nil {
					go w.onEvent(ip, reason, "critical", d)
				}
				return
			}
		}
		go w.onBan(ip, reason, count)
	}
}

// known returns the guard's answer for ip, asked at most once a window;
// nil without a guard and in monitor mode, which bans nothing. Caller must
// hold w.mu.
func (w *DBWatcher) known(ip string, port int, now time.Time) *dbKnown {
	if w.knownClient == nil || w.monitorMode {
		return nil
	}
	key := net.JoinHostPort(ip, strconv.Itoa(port))
	k := w.knownSeen[key]
	if k == nil || now.Sub(k.since) > w.window {
		if w.knownSeen == nil {
			w.knownSeen = make(map[string]*dbKnown)
		}
		k = &dbKnown{since: now, why: w.knownClient(ip, port)}
		w.knownSeen[key] = k
	}
	return k
}
