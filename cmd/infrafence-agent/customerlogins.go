package main

import (
	"context"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/authlog"
	"github.com/infrafence/infrafence-agent/internal/customerlogin"
	"github.com/infrafence/infrafence-agent/internal/logtail"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

// The customer login guard: an address a customer logged in from in the last
// 7 days (cPanel, WHM, webmail, DirectAdmin, mail, FTP) is not banned at the
// first suspicion.
//
// Weaker than the SSH login guard (sshlogins.go), on purpose: anyone can own
// a mailbox. What ends the protection, and why, is in
// internal/customerlogin; here is where it is asked:
//
//   - by the watchers and banAndReport, before a ban of this agent. The
//     attack is still reported, with not_banned "customer_login";
//   - before a ban the dashboard orders by itself (AutoMode, the network's
//     shared bans) is applied. A ban the dashboard does not say is its own
//     may be a person's: applied, like a firewall rule and a ban already in
//     force here.
//
// Not exempted from threat lists and blocked countries, which are the
// owner's choice: leaving out a listed range for one mailbox would open the
// server to all of it.
//
// Logins are read as they happen, only from logs no customer can write to:
// the panels' own, the ones a mail or FTP server writes itself and, for what
// goes through syslog, the systemd journal (watcher.FollowLoginJournal).
// Without a journal those last ones protect nobody. Failed logins are
// also taken from syslog files, where a local user can write one: that only
// ends a protection, it never gives one. The addresses are kept
// in /var/lib/infrafence/customer-logins.json (0600).

var (
	customerLoginPath  = "/var/lib/infrafence/customer-logins.json"
	customerLoginStore = customerlogin.NewStore(customerLoginPath)
)

const (
	customerLoginSave = time.Minute
	// panelLogPoll: how often the panels' login logs are read.
	panelLogPoll = 2 * time.Second
	// panelLogRetry: a missing log (no such panel) is looked for this often.
	panelLogRetry = 5 * time.Minute
)

// panelLoginLogs are the logs the panels' services write their logins to.
var panelLoginLogs = map[string]func(line string){
	"/usr/local/cpanel/logs/session_log": func(line string) {
		if l, ok := customerlogin.ParseCPanelSession(line); ok {
			noteCustomerLogin(l)
		}
	},
	"/usr/local/cpanel/logs/login_log": func(line string) {
		if ip, user, ok := customerlogin.ParseCPanelFailure(line); ok {
			noteCustomerFailure(ip, user)
		}
	},
	"/var/log/directadmin/login.log": func(line string) {
		if l, ok := customerlogin.ParseDirectAdmin(line); ok {
			noteCustomerLogin(l)
		} else if ip, user, ok := customerlogin.ParseDirectAdminFailure(line); ok {
			noteCustomerFailure(ip, user)
		}
	},
}

// loadCustomerLogins reads the saved addresses, before the first sync.
func loadCustomerLogins() {
	if err := customerLoginStore.Load(); err != nil {
		log.Printf("[customer-logins] %s is not valid, starting without it: %v", customerLoginPath, err)
	}
	if n := customerLoginStore.Len(); n > 0 {
		log.Printf("[customer-logins] %d address(es) with a recent customer login (saved)", n)
	}
}

// startCustomerLogins follows the login logs. journal: a mail or FTP server
// is on this host.
func startCustomerLogins(journal bool) {
	for path, onLine := range panelLoginLogs {
		go followPanelLog(path, onLine)
	}
	if journal && authlog.JournalAvailable() {
		go followLoginJournal()
	}
	go func() {
		for range time.Tick(customerLoginSave) {
			if err := customerLoginStore.Save(); err != nil {
				log.Printf("[customer-logins] save %s: %v", customerLoginPath, err)
			}
		}
	}()
}

func followPanelLog(path string, onLine func(string)) {
	warned := false
	for {
		if _, err := os.Stat(path); err != nil {
			time.Sleep(panelLogRetry)
			continue
		}
		if watcher.UserControlled(path) {
			if !warned {
				log.Printf("[customer-logins] %s: a site user can write to or replace this log; not read", path)
			}
			warned = true
			time.Sleep(panelLogRetry)
			continue
		}
		log.Printf("[customer-logins] watching %s", path)
		err := logtail.Follow(context.Background(), path, panelLogPoll, onLine)
		log.Printf("[customer-logins] %s: %v — retrying in 5s", path, err)
		time.Sleep(5 * time.Second)
	}
}

func followLoginJournal() {
	delay := 5 * time.Second
	for {
		start := time.Now()
		err := watcher.FollowLoginJournal(context.Background(), func(line string) {
			if l, ok := customerlogin.ParseSyslog(line); ok {
				noteCustomerLogin(l)
			}
		})
		if time.Since(start) >= time.Minute {
			delay = 5 * time.Second
		}
		log.Printf("[customer-logins] journal: %v — retrying in %s", err, delay)
		time.Sleep(delay)
		delay = min(delay*2, 5*time.Minute)
	}
}

// customerLoginHooks are the mail and FTP watchers' hooks.
func customerLoginHooks() watcher.LoginHooks {
	return watcher.LoginHooks{
		OnOwnLine: func(line string) {
			if l, ok := customerlogin.ParseOwnLog(line); ok {
				noteCustomerLogin(l)
			}
		},
		OnFailure: noteCustomerFailure,
		Spare:     customerSpare,
	}
}

func noteCustomerLogin(l customerlogin.Login) {
	// A panel or webmail behind a CDN logs the edge, which relays everyone.
	if watcher.CDNProvider(l.IP) != "" {
		return
	}
	added, refused := customerLoginStore.Login(l)
	switch {
	case added:
		log.Printf("[customer-logins] %s logged in (%s): not banned at the first suspicion for %d days", l.IP, l.Service, int(customerlogin.Window.Hours()/24))
	case refused != "" && guardLogDue("customer "+refused+" "+l.IP):
		log.Printf("[customer-logins] %s logged in (%s) but attacks this server's accounts (%s): not protected", l.IP, l.Service, refused)
	}
}

func noteCustomerFailure(ip, user string) {
	if customerLoginStore.Failure(ip, user) {
		log.Printf("[customer-logins] %s: too many failed logins for accounts that never logged in from it: no longer protected", ip)
	}
}

// customerSpare is the watchers' SpareFunc.
func customerSpare(ip, reason string) map[string]string {
	e, ok := customerLoginStore.Spare(ip, reason, "")
	if !ok {
		return nil
	}
	if guardLogDue("customer banning " + ip) {
		log.Printf("[guard] not banning %s (%s): customer login (%s) on %s", ip, reason, e.Service, e.Last.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return map[string]string{
		"action":        "not_banned",
		"not_banned":    "customer_login",
		"login_service": e.Service,
		"login_at":      e.Last.UTC().Format(time.RFC3339),
	}
}

// customerSpareBan reports whether a ban the dashboard sends is not applied
// here: only one it says no person made (manual is false).
func customerSpareBan(b api.Ban) bool {
	// One in force was decided before the login or in spite of it: the
	// dashboard lists this agent's own bans too.
	if b.Manual == nil || *b.Manual || b.Source == "manual" || banInForce(b.IPAddress) {
		return false
	}
	ip, reason := b.IPAddress, b.Reason
	// An agent's detection shared by the dashboard keeps its own reason;
	// any other text (AutoMode's) says nothing about the kind of attack.
	if !customerlogin.IsAttack(reason) {
		reason = customerlogin.DashboardReason
	}
	e, ok := customerLoginStore.Spare(ip, reason, strconv.FormatInt(b.ID, 10))
	if ok && guardLogDue("customer dashboard "+ip) {
		log.Printf("[guard] not applying the dashboard's ban of %s: customer login (%s) on %s", ip, e.Service, e.Last.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return ok
}
