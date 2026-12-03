package watcher

import (
	"strings"
	"testing"
)

func TestIsStaticResource(t *testing.T) {
	for uri, want := range map[string]bool{
		"/wp-content/themes/x/style.css?ver=6.4":  true,
		"/assets/app.min.js?v=123&x=union+select": true,
		"/img/a.png": true,
		"/wp-content/uploads/2026/12/wso.php?c=id": false,
		"/wp-content/uploads/x/":                   false,
		"/index.php/a.css?id=1 union select 1":     false,
		"/static/../../etc/passwd.css":             false,
		"/media/x.php.jpg":                         false,
		"/static/page":                             false,
		"/x.phtml/a.css":                           false,
		"/cgi-bin/foo.cgi/a.png":                   false,
		"/a.jsp;.css":                              false,
		"/files/report.docx":                       true,
		"/img/plan.png":                            true,
	} {
		if got := isStaticResource(uri); got != want {
			t.Errorf("isStaticResource(%q) = %v", uri, got)
		}
	}
	if isStaticAsset404("/x.php?f=a.js") || !isStaticAsset404("/favicon.ico") || !isStaticAsset404("/a.png?x=1") {
		t.Error("isStaticAsset404")
	}
}

func TestLenientUnescape(t *testing.T) {
	for in, want := range map[string]string{
		"/a%20b":              "/a b",
		"/?id=1%27+or+1=1":    "/?id=1' or 1=1",
		"/?x=%zz&q=%3cscript": "/?x=%zz&q=<script",
		"%":                   "%",
		"%4":                  "%4",
		"%41%4a%4A":           "AJJ",
		"%252f":               "%2f",
	} {
		if got := lenientUnescape(in); got != want {
			t.Errorf("lenientUnescape(%q) = %q, want %q", in, got, want)
		}
	}
}

func eventTypes(events []string, ip string) []string {
	var out []string
	for _, e := range events {
		if f := strings.Fields(e); len(f) >= 2 && f[0] == ip {
			out = append(out, f[1])
		}
	}
	return out
}

// Requests the static-file and decoding shortcuts used to let through.
func TestWAFEvasionsDetected(t *testing.T) {
	r := &recorder{}
	src := LogPathInfo{Path: "/var/log/nginx/access.log", Server: "nginx"}
	w := r.watcher(src)
	for ip, uri := range map[string]string{
		"198.51.100.1": "/wp-content/uploads/x/../../../etc/passwd",
		"198.51.100.2": "/index.php/a.css?id=1%20union%20select%201",
		"198.51.100.3": "/?id=%2e%2e%2f%2e%2e%2fetc%2fpasswd&z=%zz",
	} {
		w.processLine(src.Path, combinedLine(ip, "GET", uri, 200, chromeUA))
	}
	events, _ := r.settle()
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if len(eventTypes(events, ip)) == 0 {
			t.Errorf("%s: nothing detected (%v)", ip, events)
		}
	}
}

// An allowed bot's User-Agent does not exempt a login brute force; a
// crawler's GETs (404s among them) are still not counted.
func TestAllowedBotStillCountedForLogins(t *testing.T) {
	r := &recorder{}
	src := LogPathInfo{Path: "/var/log/nginx/access.log", Server: "nginx"}
	w := r.watcher(src)
	w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "mj12bot", Pattern: "MJ12bot", IsRegex: true, Category: "seo", Action: "allow"}})
	const ua = "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)"
	for i := 0; i < ruleWPLogin.threshold; i++ {
		w.processLine(src.Path, combinedLine("198.51.100.20", "POST", "/wp-login.php", 200, ua))
	}
	for i := 0; i < 3*rule404Flood.threshold; i++ {
		w.processLine(src.Path, combinedLine("198.51.100.21", "GET", "/missing-page", 404, ua))
	}
	w.processLine(src.Path, combinedLine("198.51.100.22", "GET", "/", 200, "MJ12bot () { :; }; /bin/id"))
	r.settle()
	if s, _ := w.scorer.GetScore("198.51.100.20"); s == 0 {
		t.Error("login brute force behind an allowed bot's User-Agent not scored")
	}
	if s, _ := w.scorer.GetScore("198.51.100.21"); s != 0 {
		t.Errorf("a crawler's 404s scored %d", s)
	}
	if s, _ := w.scorer.GetScore("198.51.100.22"); s == 0 {
		t.Error("Shellshock behind an allowed bot's User-Agent not scored")
	}
}

func TestBotUnknownOncePerHour(t *testing.T) {
	r := &recorder{}
	src := LogPathInfo{Path: "/var/log/nginx/access.log", Server: "nginx"}
	w := r.watcher(src)
	for i := 0; i < 50; i++ {
		w.processLine(src.Path, combinedLine("198.51.100.30", "GET", "/", 200, "python-requests/2.31"))
	}
	events, _ := r.settle()
	if n := len(eventTypes(events, "198.51.100.30")); n != 1 {
		t.Errorf("%d bot_unknown events, want 1", n)
	}
}

type alwaysReported struct{}

func (alwaysReported) ShouldSkip(string) bool { return true }

// A ModSecurity report no longer switches the log rules off for the
// address: the score counts and the ban comes; only the event is not
// reported twice.
func TestModsecDedupKeepsScoring(t *testing.T) {
	r := &recorder{}
	src := LogPathInfo{Path: "/var/log/apache2/access.log", Server: "apache"}
	w := r.watcher(src)
	w.SetModsecDedup(alwaysReported{})
	w.processLine(src.Path, combinedLine("198.51.100.40", "GET", "/?id=1%20union%20select%201", 200, chromeUA))
	w.processLine(src.Path, combinedLine("198.51.100.40", "GET", "/wp-config.php.bak/../../etc/passwd", 200, chromeUA))
	w.processLine(src.Path, combinedLine("198.51.100.40", "GET", "/.env", 200, chromeUA))
	events, bans := r.settle()
	if s, _ := w.scorer.GetScore("198.51.100.40"); s < thresholdBlock {
		t.Errorf("score %d", s)
	}
	if len(bans) != 1 || len(eventTypes(events, "198.51.100.40")) != 0 {
		t.Errorf("bans %v events %v", bans, events)
	}
}

func TestRuleDomain(t *testing.T) {
	w := NewWebWatcher(nil, map[string][]string{
		"/var/log/a.log": {"example.com", "www.example.com"},
		"/var/log/b.log": {"*.shop.example.org"},
	}, nil, nil)
	for in, want := range map[string]string{
		"example.com":          "example.com",
		"EXAMPLE.com":          "example.com",
		"Example.Com.":         "example.com",
		"example.com:8443":     "example.com",
		"WWW.example.com":      "www.example.com",
		"a.shop.example.org":   "a.shop.example.org",
		"random-1234.attacker": "",
		"203.0.113.5":          "",
		"":                     "",
	} {
		if got := w.ruleDomain("/var/log/a.log", in); got != want {
			t.Errorf("ruleDomain(%q) = %q, want %q", in, got, want)
		}
	}
	// With no known names, or on a log whose sites are not known, the name
	// is only normalized.
	w2 := NewWebWatcher(nil, nil, nil, nil)
	if got := w2.ruleDomain("/var/log/x.log", "Other.ORG:80"); got != "other.org" {
		t.Errorf("got %q", got)
	}
	if got := w.ruleDomain("/var/log/other_vhosts_access.log", "Unlisted.example.net"); got != "unlisted.example.net" {
		t.Errorf("got %q", got)
	}
}
