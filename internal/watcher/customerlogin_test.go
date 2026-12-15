package watcher

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type spareRecorder struct {
	mu     sync.Mutex
	bans   []string
	events []map[string]string
	spare  bool
}

func (r *spareRecorder) ban(ip, reason string, _ int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bans = append(r.bans, reason)
}

func (r *spareRecorder) event(ip, typ, severity string, d map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, d)
}

func (r *spareRecorder) ask(ip, reason string) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.spare || reason == "rce_attempt" {
		return nil
	}
	return map[string]string{"action": "not_banned", "not_banned": "customer_login"}
}

func (r *spareRecorder) set(v bool) { r.mu.Lock(); r.spare = v; r.mu.Unlock() }

// result: the bans and how many events say why there was none.
func (r *spareRecorder) result() ([]string, int) {
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, d := range r.events {
		if d["not_banned"] == "customer_login" {
			n++
		}
	}
	return slices.Clone(r.bans), n
}

func TestSpareMailAndFTP(t *testing.T) {
	for _, c := range []struct{ name, line, reason, user string }{
		{"mail", "Dec 12 21:45:17 mx1 dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<info@example.com>, method=PLAIN, rip=203.0.113.20, lip=192.0.2.1", "mail_brute_force", "info@example.com"},
		{"ftp", "Dec 12 21:45:17 srv pure-ftpd: (?@203.0.113.20) [WARNING] Authentication failed for user [shop]", "ftp_brute_force", "shop"},
	} {
		r := &spareRecorder{spare: true}
		var failed []string
		hooks := LoginHooks{Spare: r.ask, OnFailure: func(ip, user string) { failed = append(failed, ip+" "+user) }}
		var process func(string)
		if c.name == "mail" {
			w := &MailWatcher{threshold: 5, window: 5 * time.Minute, attempts: map[string][]time.Time{}, banned: map[string]bool{}, spared: map[string]bool{}, onBan: r.ban, onEvent: r.event}
			w.SetLoginHooks(hooks)
			process = w.processLine
		} else {
			w := &FTPWatcher{threshold: 5, window: 5 * time.Minute, attempts: map[string][]time.Time{}, banned: map[string]bool{}, spared: map[string]bool{}, onBan: r.ban, onEvent: r.event}
			w.SetLoginHooks(hooks)
			process = w.processLine
		}
		for range 8 {
			process(c.line)
		}
		if bans, n := r.result(); len(bans) != 0 || n != 1 {
			t.Errorf("%s: bans %v, %d events with the reason", c.name, bans, n)
		}
		if len(failed) != 8 || failed[7] != "203.0.113.20 "+c.user {
			t.Errorf("%s: failures %v", c.name, failed)
		}
		// The protection lost: banned at the next failure, once.
		r.set(false)
		process(c.line)
		process(c.line)
		if bans, _ := r.result(); len(bans) != 1 || bans[0] != c.reason {
			t.Errorf("%s: bans after the protection was lost: %v", c.name, bans)
		}
	}
}

func TestSpareSSH(t *testing.T) {
	r := &spareRecorder{spare: true}
	w := New(r.ban)
	w.SetOnEvent(r.event)
	w.SetSpare(r.ask)
	for range 6 {
		w.processLine("Dec 12 21:45:17 web1 sshd[11]: Failed password for bob from 203.0.113.20 port 52114 ssh2")
	}
	if bans, n := r.result(); len(bans) != 0 || n != 1 {
		t.Errorf("bans %v, %d events", bans, n)
	}
	// The protection lost: banned at the next failure, once.
	r.set(false)
	for range 2 {
		w.processLine("Dec 12 21:45:17 web1 sshd[11]: Failed password for bob from 203.0.113.20 port 52114 ssh2")
	}
	if bans, _ := r.result(); len(bans) != 1 {
		t.Errorf("bans after the protection was lost: %v", bans)
	}
}

func TestSpareDB(t *testing.T) {
	r := &spareRecorder{spare: true}
	w := &DBWatcher{threshold: 5, window: 5 * time.Minute, attempts: map[string][]time.Time{}, banned: map[string]bool{}, spared: map[string]bool{}, onBan: r.ban, onEvent: r.event}
	w.SetSpare(r.ask)
	for range 8 {
		w.recordAttempt("203.0.113.20", "db_brute_force", 3306)
	}
	if bans, _ := r.result(); len(bans) != 0 {
		t.Errorf("bans %v", bans)
	}
	r.set(false)
	w.recordAttempt("203.0.113.20", "db_suspicious", 3306) // a dropped connection never bans
	if bans, _ := r.result(); len(bans) != 0 {
		t.Errorf("banned for a dropped connection: %v", bans)
	}
	w.recordAttempt("203.0.113.20", "db_brute_force", 3306)
	w.recordAttempt("203.0.113.20", "db_brute_force", 3306)
	if bans, _ := r.result(); len(bans) != 1 {
		t.Errorf("bans after the protection was lost: %v", bans)
	}
}

// A spared address is not left unwatched: an attack right after bans it.
func TestSpareWebThenAttack(t *testing.T) {
	r := &spareRecorder{spare: true}
	w := NewWebWatcher(nil, nil, r.ban, r.event)
	w.SetOnScoredBan(func(ip, reason string, _ int, _ time.Duration) { r.ban(ip, reason, 0) })
	w.SetSpare(r.ask)
	score := func(typ string) {
		w.mu.Lock()
		defer w.mu.Unlock()
		clear(w.recentScores)
		w.addScore("203.0.113.20", typ, "", "", map[string]string{})
	}
	for range 12 {
		score("404_flood")
	}
	if bans, n := r.result(); len(bans) != 0 || n != 1 {
		t.Fatalf("bans %v, %d events with the reason", bans, n)
	}
	score("rce_attempt")
	if bans, _ := r.result(); len(bans) != 1 || bans[0] != "rce_attempt" {
		t.Errorf("bans %v", bans)
	}
}

func TestSpareFlood(t *testing.T) {
	w, rec, _ := newFloodWatcher(t)
	w.SetSpare((&spareRecorder{spare: true}).ask)
	send(w, floodLog, "203.0.113.20", httpFloodDefault+5)
	settle()
	events, bans := rec.snapshot()
	if len(bans) != 0 || len(events) != 1 || events[0].d["not_banned"] != "customer_login" {
		t.Errorf("bans %v, events %+v", bans, events)
	}
}

func TestLoginJournalArgs(t *testing.T) {
	args := strings.Join(loginJournalArgs("89"), " ")
	for _, want := range []string{"--since=now", "SYSLOG_IDENTIFIER=dovecot _UID=0 +", "+ _UID=89 SYSLOG_IDENTIFIER=postfix/smtpd", "_SYSTEMD_UNIT=pure-ftpd.service"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s misses %q", args, want)
		}
	}
	// Without a postfix user no group may be left without a trusted field.
	for _, g := range strings.Split(strings.Join(loginJournalArgs(""), " "), " + ") {
		if !strings.Contains(g, "_UID=") && !strings.Contains(g, "_SYSTEMD_UNIT=") {
			t.Errorf("group %q trusts a name", g)
		}
	}
	if ownLog("/var/log/maillog") || ownLog("/var/log/mail.log") || ownLog("/var/log/messages") {
		t.Error("a syslog file is trusted")
	}
}

func TestFTPLineUser(t *testing.T) {
	for line, want := range map[string]string{
		`Tue Nov  7 10:00:00 2026 [pid 1234] [admin] FAIL LOGIN: Client "203.0.113.20"`:                           "admin",
		`2026-11-07 10:00:00,123 srv proftpd[1] srv (c.example[203.0.113.20]) - USER bob (Login failed): x`:       "bob",
		`2026-11-07 10:00:00,123 srv proftpd[1] srv (c.example[203.0.113.20]): USER bob: no such user found from`: "bob",
	} {
		if got := ftpLineUser(line); got != want {
			t.Errorf("%q, want %q: %s", got, want, line)
		}
	}
}
