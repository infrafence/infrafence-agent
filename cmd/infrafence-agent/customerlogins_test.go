package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/customerlogin"
)

func withCustomerLogins(t *testing.T) {
	t.Helper()
	old, oldForce := customerLoginStore, banInForce
	customerLoginStore = customerlogin.NewStore(filepath.Join(t.TempDir(), "customer-logins.json"))
	banInForce = func(string) bool { return false }
	t.Cleanup(func() { customerLoginStore, banInForce = old, oldForce })
}

const whmLogin = "[2026-12-12 21:45:17 +0100] info [whostmgrd] 203.0.113.5 NEW examplereseller:s3cr3tSessionId address=203.0.113.5,app=whostmgrd,creator=examplereseller,method=handle_form_login,path=form,possessed=0"

func TestCustomerLoginGuard(t *testing.T) {
	logs := withLoginStore(t)
	withCustomerLogins(t)
	session := panelLoginLogs["/usr/local/cpanel/logs/session_log"]
	session(whmLogin)
	session(strings.ReplaceAll(whmLogin, "203.0.113.5", "104.16.1.1")) // a Cloudflare edge

	d := customerSpare("203.0.113.5", "404_flood")
	if d["not_banned"] != "customer_login" || d["login_service"] != "whm" || d["action"] != "not_banned" {
		t.Fatalf("details %v", d)
	}
	if _, err := time.Parse(time.RFC3339, d["login_at"]); err != nil {
		t.Error(err)
	}
	if customerSpare("203.0.113.6", "404_flood") != nil || customerSpare("104.16.1.1", "404_flood") != nil {
		t.Error("another address is spared")
	}
	// banAndReport asks too: no client, so a ban would panic or be reported.
	banned := false
	oldReport := reportBan
	reportBan = func(*api.Client, api.BanRequest) error { banned = true; return nil }
	defer func() { reportBan = oldReport }()
	banAndReport(nil, "webwatcher", "203.0.113.5", "404_flood", 1)
	if banned {
		t.Error("banned")
	}
	if strings.Contains(logs.String(), "s3cr3t") {
		t.Errorf("the session id is logged: %s", logs)
	}
	if !strings.Contains(logs.String(), "[guard] not banning 203.0.113.5 (404_flood): customer login (whm) on ") {
		t.Errorf("log: %s", logs)
	}
}

func TestCustomerLoginDashboardBans(t *testing.T) {
	withLoginStore(t)
	withCustomerLogins(t)
	panelLoginLogs["/usr/local/cpanel/logs/session_log"](whmLogin)
	auto, person := false, true
	ids := func(bans ...api.Ban) (out []int64) {
		for i := range bans {
			bans[i].IPAddress = "203.0.113.5"
		}
		for _, b := range guardBans(bans) {
			out = append(out, b.ID)
		}
		return out
	}
	for range 5 { // every sync
		if got := ids(api.Ban{ID: 7, Reason: "AutoMode: repeated failed logins", Manual: &auto}, api.Ban{ID: 0, Manual: &auto}); len(got) != 0 {
			t.Fatalf("applied %v", got)
		}
	}
	// A person's ban applies, and so does one already in force here.
	if got := ids(api.Ban{ID: 8, Source: "manual"}, api.Ban{ID: 12, Manual: &person}); len(got) != 2 {
		t.Error("a manual ban is not applied")
	}
	// One that does not say may be a person's.
	if got := ids(api.Ban{ID: 13, Reason: "spam from here"}); len(got) != 1 {
		t.Error("a ban of unknown origin is not applied")
	}
	banInForce = func(string) bool { return true }
	if got := ids(api.Ban{ID: 9, Manual: &auto}); len(got) != 1 {
		t.Error("a ban in force is lifted")
	}
	banInForce = func(string) bool { return false }
	// A detection of an attack, shared by the dashboard.
	if got := ids(api.Ban{ID: 10, Reason: "web_shell", Manual: &auto}, api.Ban{ID: 11, Manual: &auto}); len(got) != 2 {
		t.Errorf("applied %v", got)
	}
}

// Failures of the panel's own log count against the protection.
func TestCustomerLoginPanelFailures(t *testing.T) {
	withLoginStore(t)
	withCustomerLogins(t)
	panelLoginLogs["/var/log/directadmin/login.log"]("2026:12:12-21:45:17: '203.0.113.5' successful login to 'bob'")
	if customerSpare("203.0.113.5", "mail_brute_force") == nil {
		t.Fatal("not protected")
	}
	for _, u := range []string{"a", "b", "c", "d", "e"} {
		panelLoginLogs["/usr/local/cpanel/logs/login_log"]("[2026-12-12 21:45:17 +0100] info [cpaneld] 203.0.113.5 - " + u + ` "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN cpaneld: user password incorrect`)
	}
	if customerSpare("203.0.113.5", "mail_brute_force") != nil {
		t.Error("an address trying five accounts is protected")
	}
}
