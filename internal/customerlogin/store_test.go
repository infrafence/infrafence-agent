package customerlogin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s := NewStore(filepath.Join(t.TempDir(), "customer-logins.json"))
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, &now
}

func spared(s *Store, reason string) bool { _, ok := s.Spare(ip, reason, ""); return ok }

func TestWindow(t *testing.T) {
	s, now := newStore(t)
	if spared(s, "mail_brute_force") {
		t.Fatal("spared without a login")
	}
	if added, refused := s.Login(Login{ip, "bob@example.com", "webmail"}); !added || refused != "" {
		t.Fatal(added, refused)
	}
	e, ok := s.Spare("::ffff:"+ip, "mail_brute_force", "")
	if !ok || e.Service != "webmail" || !e.Last.Equal(*now) {
		t.Fatalf("%+v %v", e, ok)
	}
	if spared(s, "geoblock_xx") {
		t.Error("a blocked country is the owner's rule")
	}
	*now = now.Add(Window)
	if spared(s, "mail_brute_force") {
		t.Error("spared after the window")
	}
}

// The office whose mail client keeps an old password for one mailbox.
func TestOldPasswordAllWeek(t *testing.T) {
	s, now := newStore(t)
	for day := 0; day < 14; day++ {
		s.Login(Login{ip, "anna@example.com", "webmail"})
		for i := 0; i < 24*60*2; i++ { // twice a minute
			*now = now.Add(30 * time.Second)
			if s.Failure(ip, "info@example.com") || !spared(s, "mail_brute_force") {
				t.Fatalf("day %d, failure %d: protection lost", day, i)
			}
		}
	}
}

func TestManyAccountsLoseProtection(t *testing.T) {
	s, now := newStore(t)
	s.Login(Login{ip, "bob@example.com", "imap"})
	// Its own account never counts, however the name is written.
	for i := 0; i < 1000; i++ {
		s.Failure(ip, "Bob@Example.com")
	}
	for i := 1; i < MaxOtherAccounts; i++ {
		if s.Failure(ip, fmt.Sprintf("user%d@example.com", i)) || !spared(s, "mail_brute_force") {
			t.Fatalf("lost after %d accounts", i)
		}
		*now = now.Add(time.Hour)
	}
	if !s.Failure(ip, "last@example.com") || spared(s, "mail_brute_force") {
		t.Fatal("still protected")
	}
	// The next login does not bring it back.
	*now = now.Add(48 * time.Hour)
	if _, refused := s.Login(Login{ip, "bob@example.com", "imap"}); refused != "attack" || spared(s, "mail_brute_force") {
		t.Error("protected again:", refused)
	}
	*now = now.Add(Window)
	if s.Login(Login{ip, "bob@example.com", "imap"}); !spared(s, "mail_brute_force") {
		t.Error("never protected again")
	}
}

func TestFastGuessingLosesProtection(t *testing.T) {
	for _, c := range []struct {
		user string
		n    int
	}{{"ceo@example.com", MaxFailures}, {"", MaxFailures / unnamedWeight}} {
		s, now := newStore(t)
		s.Login(Login{ip, "bob@example.com", "imap"})
		for i := 1; i <= c.n; i++ {
			*now = now.Add(time.Second)
			if lost := s.Failure(ip, c.user); lost != (i == c.n) {
				t.Fatalf("%q: failure %d: lost=%v", c.user, i, lost)
			}
		}
	}
}

func TestLoginAfterFailures(t *testing.T) {
	s, now := newStore(t)
	for i := 0; i < MaxOtherAccounts; i++ {
		s.Failure(ip, fmt.Sprintf("user%d", i))
	}
	if _, refused := s.Login(Login{ip, "victim", "imap"}); refused != "attack" || spared(s, "mail_brute_force") {
		t.Error("a spray that found a password is protected:", refused)
	}
	s, now = newStore(t)
	for i := 0; i < MaxOwnFailures; i++ {
		s.Failure(ip, "victim")
	}
	if _, refused := s.Login(Login{ip, "victim", "imap"}); refused != "guessed" {
		t.Error("a guessed password is protected:", refused)
	}
	// Somebody who mistyped it.
	*now = now.Add(2 * time.Hour)
	s.Failure(ip, "victim")
	s.Failure(ip, "victim")
	if added, refused := s.Login(Login{ip, "victim", "imap"}); !added || refused != "" {
		t.Error("two typos:", refused)
	}
}

func TestStrikes(t *testing.T) {
	s, now := newStore(t)
	s.Login(Login{ip, "reseller", "whm"})
	// A burst is one suspicion.
	for i := 0; i < 50; i++ {
		if !spared(s, "404_flood") || !spared(s, "brute_force_ssh") {
			t.Fatal("first suspicion")
		}
	}
	*now = now.Add(StrikeGap)
	if !spared(s, "wp_bruteforce") {
		t.Fatal("second")
	}
	*now = now.Add(StrikeGap)
	if spared(s, "404_flood") || spared(s, "mail_brute_force") {
		t.Fatal("third still spared")
	}
	// Spread over days they are unrelated.
	s, now = newStore(t)
	for i := 0; i < 20; i++ {
		s.Login(Login{ip, "reseller", "whm"})
		if !spared(s, "404_flood") {
			t.Fatalf("day %d", i/2)
		}
		*now = now.Add(StrikeWindow / 2)
	}
}

func TestAttacksAreNeverSpared(t *testing.T) {
	for _, reason := range []string{"web_shell", "rce_attempt", "sql_injection", "env_probe", "config_probe", "scanner_detected", "some_new_rule", ""} {
		s, _ := newStore(t)
		s.Login(Login{ip, "reseller", "whm"})
		if spared(s, reason) || spared(s, "404_flood") {
			t.Errorf("%q: spared", reason)
		}
	}
}

// A dashboard ban is listed at every sync.
func TestDashboardBans(t *testing.T) {
	s, now := newStore(t)
	s.Login(Login{ip, "reseller", "whm"})
	ask := func(key string) bool { _, ok := s.Spare(ip, DashboardReason, key); return ok }
	if !spared(s, "404_flood") {
		t.Fatal("local")
	}
	*now = now.Add(20 * time.Minute) // AutoMode's answer to the same event
	for i := 0; i < 3*24*60; i++ {
		if !ask("41") {
			t.Fatalf("ban 41 applied after %d minutes", i)
		}
		*now = now.Add(time.Minute)
	}
	if !ask("42") {
		t.Fatal("ban 42")
	}
	*now = now.Add(DashboardGap)
	if !ask("43") {
		t.Fatal("ban 43")
	}
	*now = now.Add(DashboardGap)
	if !ask("43") || ask("44") || ask("43") {
		t.Error("the third ban of a day must apply, and then every one")
	}
}

func TestBotnetAccount(t *testing.T) {
	s, _ := newStore(t)
	for i := 0; i <= MaxAccountNets; i++ {
		s.Login(Login{fmt.Sprintf("198.18.%d.7", i), "stolen@example.com", "imap"})
	}
	if _, ok := s.Spare("198.18.3.7", "mail_brute_force", ""); ok {
		t.Error("a botnet's address is protected")
	}
	s.Login(Login{"198.18.4.7", "anna@example.com", "imap"})
	if _, ok := s.Spare("198.18.4.7", "mail_brute_force", ""); !ok {
		t.Error("another customer logged in from it")
	}
}

// Moving on to another address does not give a new budget: an IPv6 line is
// one address, and an account that lost several protects no new one.
func TestNextAddress(t *testing.T) {
	s, _ := newStore(t)
	attack := func(ip string) (refused string) {
		_, refused = s.Login(Login{ip, "eve@example.com", "imap"})
		for i := 0; i < MaxOtherAccounts; i++ {
			s.Failure(ip, fmt.Sprintf("user%d@example.com", i))
		}
		return refused
	}
	if r := attack("2001:db8:1:1::1"); r != "" {
		t.Fatal(r)
	}
	if r := attack("2001:db8:1:1:aaaa::2"); r != "attack" {
		t.Errorf("another address of the same line is protected: %q", r)
	}
	for i := 2; i <= MaxAccountLost; i++ {
		if r := attack(fmt.Sprintf("198.18.%d.7", i)); r != "" {
			t.Fatal(i, r)
		}
	}
	if r := attack("198.18.99.7"); r != "attack" {
		t.Errorf("address %d of an attacker's account is protected", MaxAccountLost+1)
	}
	// Another customer is not concerned.
	if _, r := s.Login(Login{"198.18.98.7", "anna@example.com", "imap"}); r != "" {
		t.Error(r)
	}
}

// A phone's many IPv6 lines do not cost the office its protection.
func TestPhoneAndOffice(t *testing.T) {
	s, _ := newStore(t)
	s.Login(Login{ip, "bob@example.com", "imap"})
	for i := 0; i <= MaxAccountNets; i++ {
		s.Login(Login{fmt.Sprintf("2001:db8:1:%x::1", i), "bob@example.com", "imap"})
	}
	if !spared(s, "mail_brute_force") {
		t.Error("the office lost its protection")
	}
	if _, ok := s.Spare("2001:db8:1:3::1", "mail_brute_force", ""); ok {
		t.Error("an account on many lines protects each of them")
	}
}

// Failures from many other addresses do not reset a protected one's count.
func TestCountIsNotFlushed(t *testing.T) {
	s, now := newStore(t)
	s.Login(Login{ip, "eve", "imap"})
	for i := 1; i < MaxOtherAccounts; i++ {
		s.Failure(ip, fmt.Sprintf("user%d", i))
	}
	for i := 0; i < 2*maxAttackers; i++ {
		*now = now.Add(time.Millisecond)
		s.Failure(fmt.Sprintf("198.%d.%d.%d", 18+i/62500, i/250%250, i%250+1), "x")
	}
	if !s.Failure(ip, "last") {
		t.Error("the count started again")
	}
}

func TestBounds(t *testing.T) {
	s, now := newStore(t)
	s.Login(Login{ip, "bob", "imap"})
	for i := 0; i < 300; i++ {
		*now = now.Add(time.Second)
		s.Login(Login{fmt.Sprintf("2001:db8:1:%x::1", i), "eve", "imap"})
	}
	if s.Len() != 1+maxPerNet || !spared(s, "mail_brute_force") {
		t.Errorf("one network took %d entries", s.Len()-1)
	}
	for i := 0; i < MaxEntries+500; i++ {
		s.Login(Login{fmt.Sprintf("2001:db8:%x::1", i+16), "eve", "imap"})
	}
	if s.Len() > MaxEntries {
		t.Errorf("%d entries", s.Len())
	}
	for i := 0; i < maxAttackers+500; i++ {
		s.Failure(fmt.Sprintf("198.18.%d.%d", i/250, i%250+1), "x")
	}
	if len(s.attackers) > maxAttackers {
		t.Errorf("%d attackers", len(s.attackers))
	}
	for i := 0; i < 500; i++ {
		s.Failure("198.51.100.9", fmt.Sprintf("u%d", i))
	}
	if n := len(s.attackers["198.51.100.9"].accounts); n > 4*MaxOtherAccounts {
		t.Errorf("%d accounts", n)
	}
}

func TestSaveLoad(t *testing.T) {
	s, now := newStore(t)
	s.Login(Login{ip, "bob@example.com", "webmail"})
	s.Login(Login{"198.51.100.9", "eve@example.com", "imap"})
	s.Spare("198.51.100.9", "rce_attempt", "")
	spared(s, "404_flood")
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(s.path)
	if strings.Contains(string(data), "example.com") {
		t.Errorf("account names saved: %s", data)
	}
	if fi, err := os.Stat(s.path); err != nil || fi.Mode().Perm() != 0600 {
		t.Error("mode", fi.Mode(), err)
	}
	r := NewStore(s.path)
	later := now.Add(StrikeGap)
	r.now = func() time.Time { return later }
	if err := r.Load(); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Spare("198.51.100.9", "mail_brute_force", ""); ok {
		t.Error("the lost protection came back with a restart")
	}
	if !spared(r, "404_flood") {
		t.Error("second strike")
	}
	later = later.Add(StrikeGap)
	if spared(r, "404_flood") {
		t.Error("the first strike was forgotten")
	}
}

// Recent only asks: no reason, no strike, the protection never lost.
func TestRecentHasNoSideEffects(t *testing.T) {
	s, now := newStore(t)
	if _, ok := s.Recent(ip); ok {
		t.Fatal("recent without a login")
	}
	s.Login(Login{ip, "bob@example.com", "webmail"})
	for range 20 {
		if e, ok := s.Recent("::ffff:" + ip); !ok || e.Service != "webmail" {
			t.Fatalf("%+v %v", e, ok)
		}
	}
	// Spare with a reason no customer sets off ends the protection; Recent
	// asked many times before did not.
	if !spared(s, "mail_brute_force") {
		t.Fatal("protection lost by Recent")
	}
	*now = now.Add(Window)
	if _, ok := s.Recent(ip); ok {
		t.Error("recent after the window")
	}
}
