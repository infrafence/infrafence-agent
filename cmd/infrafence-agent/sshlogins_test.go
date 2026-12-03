package main

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/loginhistory"
)

func withLoginStore(t *testing.T) *bytes.Buffer {
	t.Helper()
	old, oldState := sshLoginStore, fwStatePath
	sshLoginStore = loginhistory.NewStore(filepath.Join(t.TempDir(), "ssh-logins.json"))
	fwStatePath = filepath.Join(t.TempDir(), "firewall-state.json")
	memoMu.Lock()
	oldMemo := sshLogins
	sshLogins = map[string]int64{}
	memoMu.Unlock()
	guardLogMu.Lock()
	guardLogLast = map[string]time.Time{}
	guardLogMu.Unlock()
	oldTrusted := liveLoginTrusted
	liveLoginTrusted = func() bool { return true }
	liveLoginMu.Lock()
	liveLoginWindow, liveLoginNew = time.Now(), 0
	liveLoginMu.Unlock()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() {
		liveLoginTrusted = oldTrusted
		sshLoginStore, fwStatePath = old, oldState
		memoMu.Lock()
		sshLogins = oldMemo
		memoMu.Unlock()
		log.SetOutput(os.Stderr)
	})
	return &buf
}

func TestLoginGuard(t *testing.T) {
	logs := withLoginStore(t)
	when := time.Now().Add(-72 * time.Hour).Truncate(time.Second)
	sshLoginStore.Apply(loginhistory.Result{Logins: []loginhistory.Login{
		{IP: "198.51.100.7", User: "root", Time: when},
	}}, time.Now())
	noteLoginLine("Nov  3 10:00:00 web1 sshd[1]: Accepted password for ops from 203.0.113.44 port 1 ssh2")

	if !guarded("198.51.100.7", "banning") || !guarded("203.0.113.44", "banning") || guarded("203.0.113.8", "banning") {
		t.Fatal("guard decisions")
	}
	if guardReason("::ffff:198.51.100.7") != "ssh_login" || guardReason("203.0.113.8") != "" {
		t.Error("guardReason")
	}
	want := "[guard] not banning 198.51.100.7: SSH login on " + when.UTC().Format("2006-01-02 15:04 UTC")
	if !strings.Contains(logs.String(), want) {
		t.Errorf("log %q misses %q", logs.String(), want)
	}
	// Once an hour per address.
	guarded("198.51.100.7", "banning")
	if n := strings.Count(logs.String(), "not banning 198.51.100.7"); n != 1 {
		t.Errorf("logged %d times", n)
	}

	bans := guardBans([]api.Ban{{ID: 1, IPAddress: "198.51.100.7"}, {ID: 0, IPAddress: "203.0.113.8"}, {ID: 2, IPAddress: "203.0.113.44"}})
	if len(bans) != 1 || bans[0].IPAddress != "203.0.113.8" {
		t.Errorf("dashboard bans kept: %+v", bans)
	}
	if !strings.Contains(logs.String(), "[guard] not applying the dashboard's ban of 203.0.113.44") {
		t.Errorf("log: %s", logs.String())
	}
	// The egress checks read the history too.
	if !fwSSHLoginSeen("198.51.100.7") {
		t.Error("egress check misses the imported login")
	}
	if ips := sshLoginExempt(); strings.Join(ips, ",") != "198.51.100.7,203.0.113.44" {
		t.Errorf("exempt: %v", ips)
	}
}

// A session event (session tracker) is a live login.
func TestLoginGuardSessionEvent(t *testing.T) {
	withLoginStore(t)
	noteEgressEvent(api.EventRequest{Type: "system_audit", Details: map[string]string{"operation": "ssh_login", "ip": "192.0.2.77", "user": "deploy"}})
	e := sshLoginStore.Entries(0)
	if len(e) != 1 || e[0].IP != "192.0.2.77" || !e[0].Live || e[0].Imported || e[0].Users[0] != "deploy" {
		t.Errorf("entries %+v", e)
	}
}

func TestSSHLoginsPayload(t *testing.T) {
	withLoginStore(t)
	now := time.Now()
	var logins []loginhistory.Login
	for i := 0; i < sshLoginReportMax+20; i++ {
		ip := "198.18." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250+1)
		logins = append(logins, loginhistory.Login{IP: ip, User: "u", Time: now.Add(-time.Duration(i) * time.Minute)})
	}
	sshLoginStore.Apply(loginhistory.Result{Logins: logins}, now)
	p := sshLoginsPayload()
	if len(p.Logins) != sshLoginReportMax || p.Total != sshLoginReportMax+20 || p.Logins[0].IP != "198.18.0.1" ||
		!p.Logins[0].Imported || p.Logins[0].Live || p.ScannedAt == "" {
		t.Errorf("payload: %d logins, total %d, first %+v", len(p.Logins), p.Total, p.Logins[0])
	}
}

// The startup scan fills the store and saves it; the daily scan does not
// count a login twice.
func TestScanSSHLogins(t *testing.T) {
	logs := withLoginStore(t)
	old := sshLoginScan
	t.Cleanup(func() { sshLoginScan = old })
	sshLoginScan = func(_ context.Context, now time.Time) loginhistory.Result {
		return loginhistory.Result{Logins: []loginhistory.Login{{IP: "198.51.100.9", User: "root", Time: now.Add(-time.Hour), Source: "auth_log"}},
			Sources: []string{"auth_log"}, Files: 2, Bytes: 4096}
	}
	scanSSHLogins()
	scanSSHLogins()
	e := sshLoginStore.Entries(0)
	if len(e) != 1 || e[0].Count != 1 || sshLoginStore.ScannedAt().IsZero() {
		t.Errorf("entries %+v", e)
	}
	if !strings.Contains(logs.String(), "1 address(es) with an SSH login in the last 30 days, never banned") {
		t.Errorf("log: %s", logs.String())
	}
}

// A login right after the brute-force threshold is a guess that worked: not
// added. New live addresses are capped per hour.
func TestLiveLoginLimits(t *testing.T) {
	withLoginStore(t)
	oldGuess := guessedLogin
	t.Cleanup(func() { guessedLogin = oldGuess })
	guessedLogin = func(ip string) bool { return ip == "203.0.113.66" }
	noteLiveLogin("203.0.113.66", "root", time.Time{})
	if _, ok := sshLoginStore.LastLogin("203.0.113.66"); ok {
		t.Error("guessed login added")
	}
	liveLoginMu.Lock()
	liveLoginWindow, liveLoginNew = time.Now(), 0
	liveLoginMu.Unlock()
	for i := 0; i < liveLoginNewMax+5; i++ {
		noteLiveLogin("198.18.1."+strconv.Itoa(i+1), "u", time.Time{})
	}
	if n := len(sshLoginStore.IPs()); n != liveLoginNewMax {
		t.Errorf("%d live addresses", n)
	}
	// A known address is always updated.
	noteLiveLogin("198.18.1.1", "u", time.Time{})
	if e := sshLoginStore.Entries(0); e[0].IP != "198.18.1.1" {
		t.Errorf("known address not updated: %+v", e[0])
	}
}

// The logins of SSH service users protect no address; an address another
// user logged in from stays protected.
func TestLoginGuardServiceUsers(t *testing.T) {
	logs := withLoginStore(t)
	now := time.Now()
	var logins []loginhistory.Login
	for i := 1; i <= loginhistory.ServiceUserNets+1; i++ {
		logins = append(logins, loginhistory.Login{IP: "20.42." + strconv.Itoa(i) + ".7", User: "infrafence-deploy", Time: now.Add(-time.Duration(i) * time.Hour)})
	}
	logins = append(logins,
		loginhistory.Login{IP: "198.51.100.7", User: "root", Time: now.Add(-time.Hour)},
		loginhistory.Login{IP: "20.42.3.7", User: "root", Time: now.Add(-time.Hour)},
		loginhistory.Login{IP: "198.51.100.9", User: "ops", Time: now.Add(-time.Hour)},
	)
	sshLoginStore.Apply(loginhistory.Result{Logins: logins}, now)
	// A session event of the deploy user (the session tracker) does not
	// protect the address either.
	noteEgressEvent(api.EventRequest{Type: "ssh_session", Details: map[string]string{"ip": "20.42.5.7", "user": "infrafence-deploy"}})

	if guarded("20.42.5.7", "banning") || guarded("20.42.11.7", "banning") {
		t.Error("a service user's address is guarded")
	}
	if !guarded("20.42.3.7", "banning") || !guarded("198.51.100.7", "banning") {
		t.Error("the administrator's addresses lost the guard")
	}
	if bans := guardBans([]api.Ban{{IPAddress: "20.42.5.7"}, {IPAddress: "198.51.100.7"}}); len(bans) != 1 || bans[0].IPAddress != "20.42.5.7" {
		t.Errorf("dashboard bans kept: %+v", bans)
	}
	// The egress checks still read every login.
	if !fwSSHLoginSeen("20.42.5.7") {
		t.Error("egress check misses a service user's login")
	}
	exempt := strings.Join(sshLoginExempt(), ",")
	if strings.Contains(exempt, "20.42.5.7") || !strings.Contains(exempt, "20.42.3.7") {
		t.Errorf("exempt: %s", exempt)
	}

	// The dashboard's list: nil keeps it, a list applies.
	applySSHServiceUsers(nil)
	if !guarded("198.51.100.9", "banning") {
		t.Error("nil list changed the guard")
	}
	applySSHServiceUsers(&[]string{"ops"})
	if guarded("198.51.100.9", "banning") {
		t.Error("a listed user's address is guarded")
	}
	if !strings.Contains(logs.String(), "[ssh-logins] the dashboard lists 1 SSH service user(s), their logins protect no address: ops") {
		t.Errorf("log: %s", logs.String())
	}
	got := serviceUserList(sshLoginStore.ServiceUsers())
	if got != "infrafence-deploy (11 networks), ops (listed in the dashboard)" {
		t.Errorf("service users %q", got)
	}

	// The report: the protected addresses first.
	req := sshLoginsPayload()
	if req.Logins[0].IP != "198.51.100.7" && req.Logins[0].IP != "20.42.3.7" {
		t.Errorf("first reported %s", req.Logins[0].IP)
	}
	if last := req.Logins[len(req.Logins)-1].IP; last == "198.51.100.7" || last == "20.42.3.7" {
		t.Errorf("last reported %s", last)
	}
}

// After a scan the agent logs the service users once.
func TestScanLogsServiceUsers(t *testing.T) {
	logs := withLoginStore(t)
	old := sshLoginScan
	t.Cleanup(func() { sshLoginScan = old })
	sshLoginScan = func(_ context.Context, now time.Time) loginhistory.Result {
		var r loginhistory.Result
		for i := 1; i <= loginhistory.ServiceUserNets+1; i++ {
			r.Logins = append(r.Logins, loginhistory.Login{IP: "20.42." + strconv.Itoa(i) + ".7", User: "metrics-deploy", Time: now.Add(-time.Hour)})
		}
		r.Logins = append(r.Logins, loginhistory.Login{IP: "198.51.100.7", User: "root", Time: now.Add(-time.Hour)})
		return r
	}
	scanSSHLogins()
	out := logs.String()
	if !strings.Contains(out, "1 address(es) with an SSH login in the last 30 days, never banned") ||
		!strings.Contains(out, "[ssh-logins] service users (their logins protect no address): metrics-deploy (11 networks); 11 address(es) only they logged in from can be banned") {
		t.Errorf("log: %s", out)
	}
}

// Read from a log file (no journal), a login line is believed only for an
// address that holds a logged-in SSH session: any local program can write
// "sshd[1]: Accepted ..." to the file.
func TestLiveLoginFromFileNeedsSession(t *testing.T) {
	logs := withLoginStore(t)
	oldLogged, oldChecks := sshLoggedIn, liveLoginChecks
	t.Cleanup(func() { sshLoggedIn, liveLoginChecks = oldLogged, oldChecks })
	liveLoginTrusted = func() bool { return false }
	liveLoginChecks = []time.Duration{time.Millisecond, time.Millisecond}
	seen := true
	var mu sync.Mutex
	sshLoggedIn = func() ([]string, bool) {
		mu.Lock()
		defer mu.Unlock()
		return []string{"198.51.100.7"}, seen
	}
	wait := func(ip string, want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, ok := sshLoginStore.LastLogin(ip); ok == want && want {
				return
			}
			if _, running := liveLoginPending.Load(ip); !running && !want {
				if _, ok := sshLoginStore.LastLogin(ip); !ok {
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("%s: want added=%v\n%s", ip, want, logs.String())
	}
	noteLoginLine("Nov  3 10:00:00 web1 sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2")
	wait("203.0.113.9", false)
	noteEgressEvent(api.EventRequest{Type: "system_audit", Details: map[string]string{"operation": "ssh_login", "ip": "203.0.113.10", "user": "x"}})
	wait("203.0.113.10", false)
	if fwSSHLoginSeen("203.0.113.10") {
		t.Error("a session event without a session was remembered")
	}
	noteLoginLine("Nov  3 10:00:00 web1 sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2")
	wait("198.51.100.7", true)
	if !strings.Contains(logs.String(), "203.0.113.9: an SSH login line without an SSH session") {
		t.Errorf("log: %s", logs.String())
	}
	// No SSH server process visible: believed (never lock out an admin).
	mu.Lock()
	seen = false
	mu.Unlock()
	noteLoginLine("Nov  3 10:00:00 web1 sshd[1]: Accepted password for root from 198.51.100.8 port 1 ssh2")
	wait("198.51.100.8", true)
	for i := 0; i < 200 && liveLoginWaiting.Load() > 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the last save
}
