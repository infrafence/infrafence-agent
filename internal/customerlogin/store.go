package customerlogin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// What a login protects from, and the limits that keep it from being a
// bypass for whoever owns one mailbox or just guessed a password.
const (
	// Window: a login counts for a week, so an office that closes for a long
	// weekend stays known (an SSH login counts for 30 days).
	Window = 7 * 24 * time.Hour

	// MaxOtherAccounts: failed logins for this many different accounts
	// within AttackWindow are an attack on the server's accounts, whoever
	// else logs in from the address. Accounts that logged in from it do not
	// count: an office whose passwords were changed keeps its protection.
	MaxOtherAccounts = 5
	AttackWindow     = 24 * time.Hour
	// MaxFailures an hour for other accounts. A mail client with an old
	// password retries a few times a minute; password guessing at the pace
	// this leaves (below the 5 accounts too) is hopeless. A failure whose
	// line names no account counts unnamedWeight times, as it can't count
	// as an account.
	MaxFailures   = 300
	unnamedWeight = 5
	// MaxOwnFailures of one account within the hour before its first login
	// from an address: the password was guessed.
	MaxOwnFailures = 20

	// MaxStrikes: the other detections (SSH, web login, flood, port scan,
	// the dashboard's automatic bans) are spared twice a day; the third is
	// no longer a first suspicion. Detections within StrikeGap are the same
	// one, and so is a ban the dashboard orders within DashboardGap: it
	// answers the events of that detection, some time later.
	MaxStrikes   = 3
	StrikeGap    = 10 * time.Minute
	DashboardGap = time.Hour
	StrikeWindow = 24 * time.Hour

	// MaxAccountNets: an account that logged in from more networks (/24)
	// than this within Window protects none of them: a stolen
	// account used by a botnet. Well above a person on mobile networks.
	// Each family on its own, IPv6 by /64: a phone changes them often, and
	// must not cost the office (IPv4) its protection.
	MaxAccountNets = 30

	// MaxAccountLost: an account with this many addresses that lost their
	// protection within Window protects no new one: its owner, or whoever
	// stole it, moves on to the next address each time.
	MaxAccountLost = 3

	// MaxEntries bounds the addresses kept, maxPerNet those of one network
	// (so one network can't push the others out), maxAccounts the accounts
	// of one address, maxAttackers the addresses whose failures are counted.
	MaxEntries   = 5000
	maxPerNet    = 64
	maxAccounts  = 64
	maxAttackers = 10000
	// refreshSave: a login that only moves an address's last login is saved
	// this often.
	refreshSave = time.Hour
	spreadFor   = 10 * time.Minute
)

// Reasons an address may be spared for. Any other one (web shell, RCE, SQL
// injection, env and config probes, scanners, the dashboard's own patterns)
// is an attack no customer makes by mistake: it bans at once and ends the
// protection. A country ban is the owner's own rule and applies too.
var (
	// Judged by the accounts tried (Failure), not counted as strikes: the
	// mail client with an old password fails all day.
	accountReasons = map[string]bool{"mail_brute_force": true, "ftp_brute_force": true}
	strikeReasons  = map[string]bool{
		"brute_force_ssh": true, "brute_force_ssh_preauth": true, "db_brute_force": true,
		"mail_relay_scan": true, "mail_suspicious": true,
		"wp_bruteforce": true, "cms_bruteforce": true, "xmlrpc_abuse": true,
		"404_flood": true, "http_flood": true, "bot_blocked": true, "bot_spoofed": true,
		// An FTP client in passive mode behind a closed port range.
		"port_scan":     true,
		DashboardReason: true,
	}
)

// attackReasons are the detections that end the protection at once. Spare
// treats an unknown reason the same; the dashboard's bans come with free
// text, where only these say so.
var attackReasons = map[string]bool{
	"web_shell": true, "rce_attempt": true, "shellshock": true, "sql_injection": true,
	"ssrf_attempt": true, "path_traversal": true, "header_injection": true, "xss_attempt": true,
	"web_exploit": true, "env_probe": true, "config_probe": true, "scanner_detected": true,
	"honeypot_triggered": true,
}

// IsAttack reports whether reason is one no customer sets off by mistake.
func IsAttack(reason string) bool { return attackReasons[reason] }

// DashboardReason is the reason of a ban the dashboard ordered by itself.
const DashboardReason = "dashboard"

// Entry is one address (IPv6: one /64) customers logged in from. Accounts are hashes: only
// whether a name is one of them matters.
type Entry struct {
	IP       string    `json:"ip"`
	Service  string    `json:"service"`
	Last     time.Time `json:"last_at"`
	Accounts []string  `json:"accounts"`
	Strikes  []Strike  `json:"strikes,omitempty"`
	// Lost: when the address lost its protection, for Window. Logins
	// meanwhile do not bring it back.
	Lost time.Time `json:"lost_at,omitzero"`

	net   string
	saved time.Time // Last as last marked for saving
	// spreadLocked's answer, for spreadFor (a flood asks at every request).
	spread   bool
	spreadAt time.Time
}

// Strike is a detection the address was spared. Keys are the dashboard's
// bans that go with it: a ban is listed at every sync and counts once.
type Strike struct {
	At   time.Time `json:"at"`
	Keys []string  `json:"keys,omitempty"`
}

// maxKeys bounds the bans of one strike, maxStrikesKept the strikes loaded
// (two a day for Window, at most).
const (
	maxKeys        = 8
	maxStrikesKept = 2 * 8
)

// attacker counts the failed logins of one address.
type attacker struct {
	last     time.Time
	accounts map[string]*tries
	hour     time.Time
	n        int // failures for other accounts since hour
}

type tries struct {
	last time.Time
	hour time.Time
	n    int
}

// Store is the addresses with a recent customer login, saved as JSON (0600)
// at path.
type Store struct {
	path string
	now  func() time.Time

	mu        sync.Mutex
	entries   map[string]*Entry
	attackers map[string]*attacker
	dirty     bool
}

// NewStore returns an empty store saved at path ("" : never saved).
func NewStore(path string) *Store {
	return &Store{path: path, now: time.Now, entries: map[string]*Entry{}, attackers: map[string]*attacker{}}
}

// Load reads the saved addresses; a missing file leaves the store empty.
func (s *Store) Load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var list []Entry
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, e := range list {
		ip := keyIP(e.IP)
		if ip == "" || len(s.entries) >= MaxEntries || e.Last.After(now.Add(time.Hour)) || !e.live(now) {
			continue
		}
		e.IP, e.net, e.saved = ip, network(ip), e.Last
		e.Accounts = e.Accounts[:min(len(e.Accounts), maxAccounts)]
		e.Strikes = e.Strikes[:min(len(e.Strikes), maxStrikesKept)]
		s.entries[ip] = &e
	}
	return nil
}

func (e *Entry) live(now time.Time) bool { return now.Sub(e.Last) < Window || e.lost(now) }
func (e *Entry) lost(now time.Time) bool { return !e.Lost.IsZero() && now.Sub(e.Lost) < Window }

// Len is the number of addresses kept.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Login records a successful login. added: the address was not known.
// refused says why the login does not protect it: "attack" (it attacks
// other accounts) or "guessed" (the password was).
func (s *Store) Login(l Login) (added bool, refused string) {
	ip := keyIP(l.IP)
	if ip == "" || l.User == "" {
		return false, ""
	}
	acct := accountID(l.User)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := s.entries[ip]
	if e != nil && !e.live(now) {
		delete(s.entries, ip)
		e = nil
	}
	if e != nil && e.lost(now) {
		return false, "attack"
	}
	known := e != nil && slices.Contains(e.Accounts, acct)
	if a := s.attackers[ip]; a != nil && !known {
		if s.otherAccounts(a, e, acct, now) >= MaxOtherAccounts {
			return false, "attack"
		}
		if t := a.accounts[acct]; t != nil && now.Sub(t.hour) < time.Hour && t.n >= MaxOwnFailures {
			return false, "guessed"
		}
	}
	if !known && s.lostAddresses(acct, now) >= MaxAccountLost {
		return false, "attack"
	}
	if e == nil {
		e = &Entry{IP: ip, net: network(ip)}
		s.makeRoom(e.net)
		s.entries[ip] = e
		added = true
	}
	e.Last, e.Service = now, l.Service
	if !known {
		if len(e.Accounts) >= maxAccounts {
			e.Accounts = slices.Delete(e.Accounts, 0, 1)
		}
		e.Accounts = append(e.Accounts, acct)
	}
	if !known || now.Sub(e.saved) >= refreshSave {
		e.saved, s.dirty = now, true
	}
	return added, ""
}

// Failure counts a failed login from ip for user ("" when the log does not
// say); lost: it ended the protection of the address.
func (s *Store) Failure(ip, user string) (lost bool) {
	if ip = keyIP(ip); ip == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := s.entries[ip]
	acct, weight := "", unnamedWeight
	if user != "" {
		acct, weight = accountID(user), 1
		if e != nil && slices.Contains(e.Accounts, acct) {
			return false // its own account
		}
	}
	a := s.attackers[ip]
	if a == nil {
		if len(s.attackers) >= maxAttackers {
			s.pruneAttackers(now)
		}
		a = &attacker{accounts: map[string]*tries{}}
		s.attackers[ip] = a
	}
	a.last = now
	if now.Sub(a.hour) >= time.Hour {
		a.hour, a.n = now, 0
	}
	a.n += weight
	if acct != "" {
		t := a.accounts[acct]
		// Past the limit more accounts change nothing.
		if t == nil && len(a.accounts) >= 4*MaxOtherAccounts {
			for k, x := range a.accounts {
				if now.Sub(x.last) >= AttackWindow {
					delete(a.accounts, k)
				}
			}
		}
		if t == nil && len(a.accounts) < 4*MaxOtherAccounts {
			t = &tries{}
			a.accounts[acct] = t
		}
		if t != nil {
			if now.Sub(t.hour) >= time.Hour {
				t.hour, t.n = now, 0
			}
			t.last = now
			t.n++
		}
	}
	if e == nil || e.lost(now) || (a.n < MaxFailures && s.otherAccounts(a, e, "", now) < MaxOtherAccounts) {
		return false
	}
	s.loseLocked(e, now)
	return true
}

// lostAddresses counts the addresses of acct that lost their protection.
func (s *Store) lostAddresses(acct string, now time.Time) int {
	n := 0
	for _, e := range s.entries {
		if e.lost(now) && slices.Contains(e.Accounts, acct) {
			n++
		}
	}
	return n
}

// otherAccounts counts the accounts a failed on within AttackWindow, without
// except and the ones that logged in from the address.
func (s *Store) otherAccounts(a *attacker, e *Entry, except string, now time.Time) int {
	n := 0
	for acct, t := range a.accounts {
		if acct != except && now.Sub(t.last) < AttackWindow && (e == nil || !slices.Contains(e.Accounts, acct)) {
			n++
		}
	}
	return n
}

// Recent reports whether a customer logged in from ip within Window and the
// address has not lost its protection, and the last login. Unlike Spare it
// changes nothing (no strike, no loss): for a ban whose reason this server
// did not see itself (a mesh peer's).
func (s *Store) Recent(ip string) (Entry, bool) {
	ip = keyIP(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := s.entries[ip]
	if e == nil || e.lost(now) || now.Sub(e.Last) >= Window {
		return Entry{}, false
	}
	return Entry{IP: e.IP, Service: e.Service, Last: e.Last}, true
}

// Spare reports whether ip is not to be banned for reason, and its last
// login. Asking counts: the detection is a strike (see MaxStrikes), and one
// that no customer sets off by mistake ends the protection. key names the
// dashboard's ban, "" for a detection here.
func (s *Store) Spare(ip, reason, key string) (Entry, bool) {
	ip = keyIP(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := s.entries[ip]
	if e == nil || e.lost(now) || now.Sub(e.Last) >= Window || strings.HasPrefix(reason, "geoblock_") {
		return Entry{}, false
	}
	if s.spreadLocked(e, now) {
		return Entry{}, false
	}
	switch {
	case accountReasons[reason]:
	case strikeReasons[reason]:
		if !s.strikeLocked(e, key, now) {
			s.loseLocked(e, now)
			return Entry{}, false
		}
	default:
		s.loseLocked(e, now)
		return Entry{}, false
	}
	return Entry{IP: e.IP, Service: e.Service, Last: e.Last}, true
}

// strikeLocked counts a detection; false when it is one too many.
func (s *Store) strikeLocked(e *Entry, key string, now time.Time) bool {
	// Kept for Window when a ban goes with it: the dashboard may list the
	// same one for days.
	e.Strikes = slices.DeleteFunc(e.Strikes, func(x Strike) bool {
		return now.Sub(x.At) >= Window || (len(x.Keys) == 0 && now.Sub(x.At) >= StrikeWindow)
	})
	gap := StrikeGap
	if key != "" {
		gap = DashboardGap
		for _, x := range e.Strikes {
			if slices.Contains(x.Keys, key) {
				return true
			}
		}
	}
	n := 0
	for i := range e.Strikes {
		x := &e.Strikes[i]
		if now.Sub(x.At) < gap && (key == "" || len(x.Keys) < maxKeys) {
			if key != "" {
				x.Keys = append(x.Keys, key)
				s.dirty = true
			}
			return true
		}
		if now.Sub(x.At) < StrikeWindow {
			n++
		}
	}
	if n >= MaxStrikes-1 {
		return false
	}
	st := Strike{At: now}
	if key != "" {
		st.Keys = []string{key}
	}
	e.Strikes = append(e.Strikes, st)
	s.dirty = true
	return true
}

func (s *Store) loseLocked(e *Entry, now time.Time) {
	e.Lost, e.Strikes = now, nil
	s.dirty = true
}

// spreadLocked: every account of e logged in from more than MaxAccountNets
// networks.
func (s *Store) spreadLocked(e *Entry, now time.Time) bool {
	if now.Sub(e.spreadAt) >= spreadFor {
		e.spread, e.spreadAt = s.spreadNow(e, now), now
	}
	return e.spread
}

func (s *Store) spreadNow(e *Entry, now time.Time) bool {
	v6 := strings.Contains(e.IP, ":")
	for _, acct := range e.Accounts {
		nets := map[string]bool{}
		for _, o := range s.entries {
			if strings.Contains(o.IP, ":") != v6 {
				continue
			}
			if now.Sub(o.Last) < Window && slices.Contains(o.Accounts, acct) {
				if v6 {
					nets[o.IP] = true
				} else {
					nets[o.net] = true
				}
			}
		}
		if len(nets) <= MaxAccountNets {
			return false
		}
	}
	return true
}

// makeRoom keeps the bounds before an address of network n is added: the
// expired addresses go first, then the oldest logins.
func (s *Store) makeRoom(n string) {
	now := s.now()
	inNet := 0
	var oldest, oldestNet *Entry
	for ip, e := range s.entries {
		if !e.live(now) {
			delete(s.entries, ip)
			continue
		}
		if oldest == nil || e.Last.Before(oldest.Last) {
			oldest = e
		}
		if e.net == n {
			inNet++
			if oldestNet == nil || e.Last.Before(oldestNet.Last) {
				oldestNet = e
			}
		}
	}
	switch {
	case inNet >= maxPerNet:
		delete(s.entries, oldestNet.IP)
	case len(s.entries) >= MaxEntries:
		delete(s.entries, oldest.IP)
	}
}

// pruneAttackers drops the addresses quiet for AttackWindow or, when that
// frees too little, the older half: never the ones of a protected address,
// or failures from many others would reset its count.
func (s *Store) pruneAttackers(now time.Time) {
	ips := make([]string, 0, len(s.attackers))
	for ip, a := range s.attackers {
		if now.Sub(a.last) >= AttackWindow {
			delete(s.attackers, ip)
			continue
		}
		if s.entries[ip] == nil {
			ips = append(ips, ip)
		}
	}
	if len(s.attackers) < maxAttackers*3/4 {
		return
	}
	sort.Slice(ips, func(i, j int) bool { return s.attackers[ips[i]].last.Before(s.attackers[ips[j]].last) })
	for _, ip := range ips[:len(ips)/2] {
		delete(s.attackers, ip)
	}
}

// Save writes the store when it changed (0600, replaced atomically).
func (s *Store) Save() error {
	s.mu.Lock()
	if !s.dirty || s.path == "" {
		s.mu.Unlock()
		return nil
	}
	now := s.now()
	list := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		if e.live(now) {
			c := *e
			c.Accounts, c.Strikes = slices.Clone(e.Accounts), slices.Clone(e.Strikes)
			list = append(list, c)
		}
	}
	s.dirty = false
	s.mu.Unlock()
	err := s.write(list)
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

func (s *Store) write(list []Entry) error {
	sort.Slice(list, func(i, j int) bool { return list[i].Last.After(list[j].Last) })
	data, err := json.Marshal(list)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(s.path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// accountID is a short hash of an account name. Cryptographic: a customer
// choosing mailbox names must not be able to make one that stands for
// somebody else's.
func accountID(user string) string {
	h := sha256.Sum256([]byte(strings.ToLower(user)))
	return hex.EncodeToString(h[:16])
}

// keyIP is what an address is kept and counted as: itself, or the /64 of an
// IPv6 one, which is one customer's line. They change address within it all
// day, and so would an attacker.
func keyIP(ip string) string {
	if ip = normIP(ip); strings.Contains(ip, ":") {
		return net.ParseIP(ip).Mask(net.CIDRMask(64, 128)).String()
	}
	return ip
}

// network is the /24 of an IPv4 address, the /48 of an IPv6 one.
func network(ip string) string {
	p := net.ParseIP(ip)
	if v4 := p.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	return p.Mask(net.CIDRMask(48, 128)).String()
}
