package watcher

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

const (
	metaUA     = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
	iMessageUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0"
)

func uaLine(ip, uri, ua string) string {
	return ip + ` - - [15/Dec/2026:13:12:13 +0100] "GET ` + uri + ` HTTP/2" 200 31356 "-" "` + ua + `"`
}

func newFacebookWatcher(t *testing.T, action string) (*WebWatcher, *botRecorder) {
	w, rec := newBotWatcher(t, action)
	old := lookupAddr
	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		switch ip {
		case "203.0.113.80":
			return []string{"vps80.hosting.example."}, nil
		case "203.0.113.81":
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		t.Errorf("DNS lookup of %s: its network or User-Agent decides", ip)
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	t.Cleanup(func() { lookupAddr = old })
	w.UpdateBotFingerprints([]BotFingerprintInput{
		{Slug: "facebookbot", Name: "facebookexternalhit", Pattern: "facebookexternalhit", Action: action},
		{Slug: "twitterbot", Name: "Twitterbot", Pattern: "Twitterbot", Action: action},
	})
	return w, rec
}

// checkBotClaim sends several requests: an address that is no impostor is
// never banned.
func checkBotClaim(t *testing.T, w *WebWatcher, rec *botRecorder, ip, ua, want string) {
	t.Helper()
	for range 5 {
		w.processLine("/var/log/nginx/access.log", uaLine(ip, "/contatti/", ua))
		w.mu.Lock()
		w.recentScores = map[string]time.Time{}
		w.mu.Unlock()
	}
	waitFor(t, func() bool { e, _ := rec.snapshot(); return len(e) >= 1 })
	time.Sleep(30 * time.Millisecond)
	e, b := rec.snapshot()
	if e[0] != ip+" "+want {
		t.Errorf("event %q, want %q", e[0], want)
	}
	if !strings.Contains(want, "bot_spoofed") && (len(b) != 0 || len(e) != 1) {
		t.Errorf("events %v, bans %v; want one event and no ban", e, b)
	}
}

func TestFacebookClaims(t *testing.T) {
	for _, c := range []struct{ name, action, ip, ua, want string }{
		{"Meta over IPv6, no PTR", "allow", "2a03:2880:10ff:44::", metaUA, "bot_crawl verified=true not_banned="},
		{"Meta over IPv4, no PTR", "allow", "57.141.2.8", metaUA, "bot_crawl verified=true not_banned="},
		{"impostor", "allow", "203.0.113.80", metaUA, "bot_spoofed verified=false not_banned="},
		{"impostor, short form", "allow", "203.0.113.80", "facebookexternalhit/1.1", "bot_spoofed verified=false not_banned="},
		{"no PTR outside the known networks", "allow", "203.0.113.81", metaUA, "bot_crawl verified=unknown not_banned="},
		{"iMessage", "allow", "198.51.100.7", iMessageUA, "bot_crawl verified= not_banned="},
		{"iMessage, Facebook blocked", "block", "198.51.100.7", iMessageUA, "bot_detected verified= not_banned=link_preview"},
		{"Google Messages", "allow", "198.51.100.8", "GoogleMessages/20.2 facebookexternalhit/1.1 Facebot Twitterbot/1.0", "bot_crawl verified= not_banned="},
		{"LINE", "allow", "198.51.100.9", "facebookexternalhit/1.1;line-poker/1.0", "bot_crawl verified= not_banned="},
		{"Telegram", "allow", "198.51.100.10", "TelegramBot (like TwitterBot)", "bot_crawl verified= not_banned="},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, rec := newFacebookWatcher(t, c.action)
			checkBotClaim(t, w, rec, c.ip, c.ua, c.want)
		})
	}
}

// Meta's own crawler is still refused when the administrator blocks it.
func TestBlockedFacebookCrawlerRefused(t *testing.T) {
	w, rec := newFacebookWatcher(t, "block")
	refused := make(chan string, 10)
	w.SetOnBotBlock(func(ip string) string { refused <- ip; return "" })
	w.processLine("/var/log/nginx/access.log", uaLine("57.141.2.8", "/", metaUA))
	waitFor(t, func() bool { return len(refused) == 1 })
	if _, b := rec.snapshot(); len(b) != 0 {
		t.Errorf("banned: %v", b)
	}
}

// Neither the preview User-Agent nor Meta's network exempts from the other
// rules, whatever the action.
func TestLinkPreviewStillChecked(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		for ip, ua := range map[string]string{"198.51.100.7": iMessageUA, "57.141.2.8": metaUA} {
			if action == "block" && ua == metaUA {
				continue // refused for the crawler itself
			}
			w, rec := newFacebookWatcher(t, action)
			w.processLine("/var/log/nginx/access.log", uaLine(ip, "/?id=1%20UNION%20SELECT%20password%20FROM%20wp_users--", ua))
			waitFor(t, func() bool {
				e, _ := rec.snapshot()
				return strings.Contains(strings.Join(e, "\n"), "sql_injection")
			})
		}
	}
}

// Naming Facebook does not hide a scan from the 404 rule; Meta's own crawler
// is left out of it.
func TestFacebookNameDoesNotHide404Scan(t *testing.T) {
	for _, c := range []struct {
		ip, ua  string
		counted bool
	}{
		{"198.51.100.7", "curl/8.6.0 facebookexternalhit/1.1", true},
		{"203.0.113.81", metaUA, true},
		{"57.141.2.8", metaUA, false},
	} {
		w, rec := newFacebookWatcher(t, "allow")
		for i := range 200 {
			line := strings.Replace(uaLine(c.ip, fmt.Sprintf("/missing-%d", i), c.ua), `" 200 `, `" 404 `, 1)
			w.processLine("/var/log/nginx/access.log", line)
		}
		time.Sleep(100 * time.Millisecond)
		w.mu.Lock()
		n := 0
		for k := range w.attempts {
			if strings.Contains(k, c.ip) {
				n++
			}
		}
		w.mu.Unlock()
		e, _ := rec.snapshot()
		counted := n > 0 || strings.Contains(strings.Join(e, "\n"), "404_flood")
		if counted != c.counted {
			t.Errorf("%s %q: counted=%t, want %t (events %v)", c.ip, c.ua, counted, c.counted, e)
		}
	}
}

func TestInBotNetwork(t *testing.T) {
	for ip, want := range map[string]bool{
		"2a03:2880:f80e:6e::": true, "::ffff:173.252.87.1": true, "57.149.255.255": true,
		"57.140.255.255": false, "57.150.0.0": false, "2a03:2881::1": false, "": false, "x": false,
	} {
		if got := inBotNetwork(ip, "facebookbot"); got != want {
			t.Errorf("inBotNetwork(%q) = %t", ip, got)
		}
	}
	if inBotNetwork("57.141.2.8", "googlebot") {
		t.Error("Meta's network verified as Googlebot")
	}
}

func TestDuckDuckBotClaims(t *testing.T) {
	const ua = "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)"
	for _, c := range []struct{ name, action, ip, want string }{
		{"published address, no PTR", "allow", "20.191.45.212", "bot_crawl verified=true not_banned="},
		{"published address, blocked", "block", "20.191.45.212", "bot_detected verified=true not_banned=verified_crawler"},
		{"address not in the list, no PTR", "allow", "203.0.113.81", "bot_crawl verified=unknown not_banned="},
		{"impostor", "allow", "203.0.113.80", "bot_spoofed verified=false not_banned="},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, rec := newFacebookWatcher(t, c.action)
			w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "duckduckbot", Name: "DuckDuckBot", Pattern: "DuckDuckBot", Action: c.action}})
			checkBotClaim(t, w, rec, c.ip, ua, c.want)
		})
	}
	if n := len(knownBotNetworks["duckduckbot"]); n < 400 {
		t.Errorf("%d DuckDuckBot addresses read", n)
	}
}
