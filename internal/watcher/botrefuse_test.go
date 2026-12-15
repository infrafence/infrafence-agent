package watcher

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBlockedBotIsKeptOffTheWebNotBanned(t *testing.T) {
	const log = "/var/log/nginx/access.log"
	w, rec := newBotWatcher(t, "allow")
	w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "code", Pattern: "Code", Category: "ai-assistant", Action: "block"}})
	var mu sync.Mutex
	var blocked []string
	w.SetOnBotBlock(func(ip string) string {
		mu.Lock()
		defer mu.Unlock()
		blocked = append(blocked, ip)
		if ip == "203.0.113.4" {
			return "protected"
		}
		return ""
	})
	withUser := func(line, user string) string { return strings.Replace(line, " - - [", " - "+user+" [", 1) }

	w.processLine(log, combinedLine("203.0.113.1", "GET", "/", 200, "Code/1.96"))
	w.processLine(log, combinedLine("203.0.113.1", "GET", "/a", 200, "Code/1.96"))
	w.processLine(log, withUser(combinedLine("203.0.113.2", "POST", "/wp-json/mcp", 200, "Code/1.96"), "editor"))
	w.SetBotsRefusedByWebServer(true)
	w.processLine(log, combinedLine("203.0.113.3", "GET", "/", 403, "Code/1.96"))
	// A 403 of the site's own is not the bot rule's doing.
	w.SetBotsRefusedByWebServer(false)
	w.processLine(log, combinedLine("203.0.113.7", "GET", "/", 403, "Code/1.96"))
	// The firewall cannot act: the request goes on through the other rules.
	w.processLine(log, combinedLine("2001:db8::7", "GET", "/", 200, "Code/1.96"))
	w.processLine(log, combinedLine("203.0.113.4", "GET", "/", 200, "Code/1.96"))
	// A refused login is not an authenticated request.
	w.processLine(log, withUser(combinedLine("203.0.113.5", "GET", "/", 401, "Code/1.96"), "editor"))
	// Not the name: part of a word, or a domain.
	w.processLine(log, combinedLine("203.0.113.6", "GET", "/", 200, "Mozilla/5.0 (compatible; qrcodegenerate/1.0)"))
	waitFor(t, func() bool { e, _ := rec.snapshot(); return len(e) >= 7 })
	time.Sleep(50 * time.Millisecond)

	e, b := rec.snapshot()
	if len(b) != 0 {
		t.Errorf("banned: %v", b)
	}
	got := strings.Join(e, "\n")
	for _, want := range []string{
		"203.0.113.1 bot_detected verified= not_banned=",
		"203.0.113.2 bot_detected verified= not_banned=authenticated",
		"203.0.113.3 bot_detected verified= not_banned=refused_by_web_server",
		"203.0.113.4 bot_detected verified= not_banned=protected",
		"203.0.113.5 bot_detected verified= not_banned=",
		"203.0.113.7 bot_detected verified= not_banned=",
		"2001:db8::7 bot_detected verified= not_banned=ipv6",
	} {
		if strings.Count("\n"+got+"\n", "\n"+want+"\n") != 1 {
			t.Errorf("want one %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "203.0.113.6 bot_detected") {
		t.Errorf("a part of a word matched:\n%s", got)
	}
	mu.Lock()
	n := len(blocked)
	mu.Unlock()
	if n != 4 {
		t.Errorf("blocked %v, want .1, .4, .5 and .7 once each", blocked)
	}

	// Let in again (policy changed), still blocked by the new one: again.
	w.ForgetBotBlocks()
	w.processLine(log, combinedLine("203.0.113.1", "GET", "/b", 200, "Code/1.96"))
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(blocked) == 5 })
}

// In Learning nothing is refused, and the request goes through the rules.
func TestBlockedBotInLearning(t *testing.T) {
	w, rec := newBotWatcher(t, "allow")
	w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "code", Pattern: "Code", Action: "block"}})
	w.SetOnBotBlock(func(string) string { t.Error("blocked in Learning"); return "" })
	w.SetMonitorMode(true)
	w.processLine("/var/log/nginx/access.log", combinedLine("203.0.113.1", "GET", "/", 200, "Code/1.96"))
	waitFor(t, func() bool { e, _ := rec.snapshot(); return len(e) == 1 })
	if e, _ := rec.snapshot(); e[0] != "203.0.113.1 bot_detected verified= not_banned=detect_only" {
		t.Error(e)
	}
}

func TestLogUser(t *testing.T) {
	for line, want := range map[string]string{
		`203.0.113.1 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`:                     "",
		`203.0.113.1 - editor [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`:                "editor",
		`a.example.com:443 203.0.113.1 - editor [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1`:      "editor",
		`203.0.113.1 [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`:                         "",
		`203.0.113.1 - - "GET /a[b HTTP/1.1" 200 1 "-" "x"`:                                               "",
		`203.0.113.1 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x - editor [02/Dec/20"`: "",
	} {
		if e, ok := parseAccessLog(line); !ok || e.user != want {
			t.Errorf("%s: user %q (ok %v), want %q", line, e.user, ok, want)
		}
	}
}
