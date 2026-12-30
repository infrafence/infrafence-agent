package watcher

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func combinedLine(ip, method, uri string, status int, ua string) string {
	return fmt.Sprintf(`%s - - [02/Dec/2026:10:00:00 +0000] "%s %s HTTP/1.1" %d 1 "-" "%s"`, ip, method, uri, status, ua)
}

// Lines of a log a site user can write raise events, never a ban: not by
// a score, a threshold, a blocked bot, a geoblock or http_flood, and they
// do not add to the counts of the trusted logs.
func TestUntrustedLogNeverBans(t *testing.T) {
	r := &recorder{}
	user := LogPathInfo{Path: "/home/u/logs/access.log", Server: "apache", Untrusted: true}
	host := LogPathInfo{Path: "/var/log/apache2/access.log", Server: "apache"}
	w := r.watcher(user, host)
	var timed []string
	w.SetOnTimedBan(func(ip, _ string, _ time.Duration) { timed = append(timed, ip) })
	w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "gptbot", Pattern: "GPTBot", IsRegex: true, Category: "ai-crawler", Action: "block"}})
	w.UpdateWAFConfig(&WAFConfig{Thresholds: map[string]int{httpFloodType: httpFloodMin}})
	geo := 0
	w.SetCheckIP(func(string) string { geo++; return "" })

	const victim = "203.0.113.9"
	for i := 0; i < 5; i++ {
		w.processLine(user.Path, combinedLine(victim, "GET", "/?id=1%20union%20select%201", 200, chromeUA))
		w.processLine(user.Path, combinedLine(victim, "GET", "/", 200, "GPTBot/1.0"))
	}
	for i := 0; i < 2*httpFloodMin; i++ {
		w.processLine(user.Path, combinedLine(victim, "GET", "/page", 200, chromeUA))
	}
	for i := 0; i < 9; i++ {
		w.processLine(user.Path, combinedLine(victim, "POST", "/wp-login.php", 200, chromeUA))
	}
	// One real request on the host's log does not complete a threshold
	// or a score the forged lines started.
	w.processLine(host.Path, combinedLine(victim, "POST", "/wp-login.php", 200, chromeUA))

	events, bans := r.settle()
	if len(bans) != 0 || len(timed) != 0 || geo != 1 {
		t.Fatalf("bans %v, timed bans %v, geoblock checks %d (want only the host's line)", bans, timed, geo)
	}
	found := false
	for _, e := range events {
		if strings.HasPrefix(e, victim+" sql_injection") {
			found = true
		}
	}
	if !found {
		t.Errorf("no sql_injection event from the untrusted log: %v", events)
	}
	if s, _ := w.scorer.GetScore(victim); s != 0 {
		t.Errorf("score %d from forged lines", s)
	}
	if c := w.flood.ips[victim]; c != nil && max(c.sum[0], c.sum[1]) > 1 {
		t.Errorf("forged lines counted for http_flood: %d", max(c.sum[0], c.sum[1]))
	}
	if w.noBanLine {
		t.Error("noBanLine left set")
	}

	// The same lines on the host's log are scored, and a blocked bot is
	// kept off the web ports.
	refused := make(chan string, 10)
	w.SetOnBotBlock(func(ip string) string { refused <- ip; return "" })
	w.processLine(host.Path, combinedLine("198.51.100.4", "GET", "/?id=1%20union%20select%201", 200, chromeUA))
	w.processLine(host.Path, combinedLine("198.51.100.5", "GET", "/", 200, "GPTBot/1.0"))
	if s, _ := w.scorer.GetScore("198.51.100.4"); s == 0 {
		t.Error("the host's log is not scored")
	}
	if _, bans := r.settle(); len(bans) != 0 || len(refused) != 1 || <-refused != "198.51.100.5" {
		t.Errorf("bans %v, want none and only the blocked bot refused", bans)
	}
}

// An Untrusted log is opened without following a symlink, at its end or
// on the way.
func TestOpenNoSymlinks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(dir, "logs")
	os.Mkdir(logs, 0o755)
	real := filepath.Join(logs, "access.log")
	os.WriteFile(real, []byte("x\n"), 0o644)
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("s\n"), 0o600)
	link := filepath.Join(logs, "link.log")
	os.Symlink(secret, link)
	os.Symlink(logs, filepath.Join(dir, "dirlink"))

	if f, err := openLogFile(real, true); err != nil {
		t.Errorf("regular file: %v", err)
	} else {
		f.Close()
	}
	for _, p := range []string{link, filepath.Join(dir, "dirlink", "access.log"), "relative/x.log", dir + "/logs/../secret"} {
		if f, err := openLogFile(p, true); err == nil {
			f.Close()
			t.Errorf("%s opened", p)
		}
	}
	// Without the check (a root-owned log), a symlink is followed as before.
	if f, err := openLogFile(link, false); err != nil {
		t.Errorf("trusted symlink: %v", err)
	} else {
		f.Close()
	}
}

func TestUserControlled(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	p := filepath.Join(dir, "access.log")
	os.WriteFile(p, nil, 0o644)
	if userControlled(p) {
		t.Errorf("%s: a file of the agent's own user is not user controlled", p)
	}
	ww := filepath.Join(dir, "ww")
	os.Mkdir(ww, 0o755)
	os.Chmod(ww, 0o777)
	os.WriteFile(filepath.Join(ww, "access.log"), nil, 0o644)
	if !userControlled(filepath.Join(ww, "access.log")) {
		t.Error("a log in a world-writable directory is user controlled")
	}
	os.Chmod(ww, 0o777|os.ModeSticky)
	if userControlled(filepath.Join(ww, "access.log")) {
		t.Error("a sticky directory (/tmp) lets no one swap another user's file")
	}
	if trustedLogPath(filepath.Join(dir, "missing.log")) {
		t.Error("a missing file is not trusted")
	}
}

// Forged lines with made-up addresses raise a bounded number of events,
// and do not touch the real threshold counters.
func TestUntrustedLogEventBudget(t *testing.T) {
	r := &recorder{}
	user := LogPathInfo{Path: "/home/u/logs/access.log", Server: "apache", Untrusted: true}
	w := r.watcher(user)
	w.attempts["wp_login:203.0.113.1"] = []time.Time{time.Now()}
	for i := range 500 {
		w.processLine(user.Path, combinedLine(fmt.Sprintf("203.0.%d.%d", i/250, i%250+1), "GET", "/?id=1%20union%20select%201", 200, chromeUA))
		w.processLine(user.Path, combinedLine(fmt.Sprintf("198.18.%d.%d", i/250, i%250+1), "POST", "/wp-login.php", 200, chromeUA))
	}
	events, bans := r.settle()
	if len(bans) != 0 || len(events) > untrustedEventsPerMinute {
		t.Errorf("%d events (at most %d), bans %v", len(events), untrustedEventsPerMinute, bans)
	}
	if len(w.attempts) != 1 {
		t.Errorf("real counters touched: %d", len(w.attempts))
	}
}

// Plesk keeps each site's logs in a directory of its own user, psaadm: such
// a log can ban, but no other owner, mode or place gets the same trust.
func TestPleskLogDir(t *testing.T) {
	savedPath, savedUID := pleskVhostLogs, pleskAdminUID
	t.Cleanup(func() { pleskVhostLogs, pleskAdminUID = savedPath, savedUID })
	for p, want := range map[string]bool{
		"/var/www/vhosts/system/example.com/logs":     true,
		"/var/www/vhosts/example.com/logs":            false,
		"/var/www/vhosts/system/example.com/logs/old": false,
		"/var/www/vhosts/system/logs":                 false,
	} {
		if pleskVhostLogs.MatchString(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
	base := t.TempDir()
	dir := filepath.Join(base, "system", "example.com", "logs")
	os.MkdirAll(dir, 0o700)
	pleskVhostLogs = regexp.MustCompile("^" + regexp.QuoteMeta(base) + "/system/[^/]+/logs$")
	pleskAdminUID = func() int { return os.Geteuid() }
	if !pleskLogDir(dir) {
		t.Error("psaadm's log directory is not trusted")
	}
	if pleskLogDir(filepath.Dir(dir)) {
		t.Error("another directory is trusted")
	}
	os.Chmod(dir, 0o770)
	if pleskLogDir(dir) {
		t.Error("a group-writable directory is trusted")
	}
	os.Chmod(dir, 0o700)
	for _, uid := range []int{os.Geteuid() + 1, -1} {
		pleskAdminUID = func() int { return uid }
		if pleskLogDir(dir) {
			t.Errorf("trusted with psaadm = %d", uid)
		}
	}
}

// Plesk's nginx configuration quotes the log paths, and a site's own logs
// directory holds hard links to the same files: each is read once.
func TestPleskNginxLogs(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	ssl, plain, link := filepath.Join(dir, "proxy_access_ssl_log"), filepath.Join(dir, "proxy_access_log"), filepath.Join(dir, "hardlink_log")
	os.WriteFile(ssl, nil, 0o644)
	os.WriteFile(plain, nil, 0o644)
	if err := os.Link(ssl, link); err != nil {
		t.Fatal(err)
	}
	saved := nginxDump
	t.Cleanup(func() { nginxDump = saved; SetCustomLogPaths(nil) })
	nginxDump = func() ([]byte, error) {
		return []byte(`http {
server {
	server_name "example.com";
	access_log "` + ssl + `";
	location / {
		access_log off;
	}
}
server {
	server_name "example.com";
	access_log '` + plain + `' combined;
}
}
`), nil
	}
	SetCustomLogPaths([]string{link})
	infos, domains := DetectWebLogInfo()
	n := 0
	for _, i := range infos {
		if strings.HasPrefix(i.Path, dir) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d logs, want the HTTPS one once and the HTTP one: %+v", n, infos)
	}
	if d := domains[plain]; len(d) != 1 || d[0] != "example.com" {
		t.Errorf("domains %v", domains)
	}
}
