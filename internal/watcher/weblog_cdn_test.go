package watcher

import (
	"fmt"
	"testing"
)

// A site behind a CDN without the visitor's address in its log logs the
// edge: no request, however hostile, bans the edge (it would cut the site
// off for every visitor behind it).
func TestCDNEdgeNeverBanned(t *testing.T) {
	r := &recorder{}
	src := LogPathInfo{Path: "/var/log/nginx/access.log", Server: "nginx"}
	w := r.watcher(src)
	w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "gptbot", Pattern: "GPTBot", IsRegex: true, Category: "ai-crawler", Action: "block"}})
	w.SetCheckIP(func(string) string { return "geoblock_us" })
	for _, edge := range []string{"104.16.1.1", "172.64.0.9", "23.32.1.1", "151.101.1.1", "2606:4700::1", "::ffff:104.16.1.1"} {
		for i, req := range []string{
			`GET /?id=1%27%20union%20select%201,2,3-- HTTP/1.1" 200 1 "-" "Mozilla/5.0`,
			`GET /../../etc/passwd HTTP/1.1" 404 1 "-" "Mozilla/5.0`,
			`GET / HTTP/1.1" 200 1 "-" "GPTBot/1.0`,
		} {
			w.processLine(src.Path, fmt.Sprintf(`%s - - [02/Dec/2026:10:00:0%d +0000] "%s"`, edge, i, req))
		}
	}
	if events, bans := r.settle(); len(bans) != 0 || len(events) != 0 {
		t.Errorf("bans %v, events %v", bans, events)
	}
	// The same requests from an ordinary address are acted on.
	w.processLine(src.Path, `198.51.100.7 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`)
	if _, bans := r.settle(); len(bans) != 1 || bans[0] != "198.51.100.7" {
		t.Errorf("bans %v, want the geoblocked address", bans)
	}
}

// An address field that is not an address bans nothing; a mapped IPv4
// address is used in its canonical form.
func TestCombinedClientIPCanonical(t *testing.T) {
	w := NewWebWatcher(nil, nil, nil, nil)
	for field, want := range map[string]string{
		"203.0.113.5":         "203.0.113.5",
		"::ffff:203.0.113.5":  "203.0.113.5",
		"2001:db8::5":         "2001:db8::5",
		"example.com:443":     "",
		"1.2.3":               "",
		"203.0.113.5:8080":    "",
		"203.0.113.5,1.2.3.4": "",
	} {
		e := accessLogEntry{ip: field, format: formatCombined}
		got, ok := w.clientIP("/var/log/nginx/access.log", "", &e)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", field, got, ok, want)
		}
	}
}

func TestCDNProvider(t *testing.T) {
	for ip, want := range map[string]string{
		"104.16.1.1": "Cloudflare", "2606:4700::1": "Cloudflare", "151.101.1.1": "Fastly",
		"23.32.1.1": "Akamai", "5.134.119.103": "QUIC.cloud", "198.51.100.7": "", "x": "",
	} {
		if got := CDNProvider(ip); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
}
