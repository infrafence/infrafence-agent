package watcher

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/monitor"
)

func fakeWebPeers(t *testing.T, open ...monitor.TCPConn) *webPeerSet {
	saved := webPeers
	t.Cleanup(func() { webPeers = saved })
	webPeers = &webPeerSet{
		open:  func() ([]monitor.TCPConn, error) { return open, nil },
		watch: func(func(net.IP)) error { select {} },
	}
	return webPeers
}

// A line of a log where a site user can put any address bans only an address
// that is connected to the web server.
func TestPeerCheckedLog(t *testing.T) {
	const real, forged = "198.51.100.20", "203.0.113.21"
	fakeWebPeers(t, monitor.TCPConn{RemoteIP: net.ParseIP(real), LocalPort: 443, State: monitor.TCPEstablished})
	r := &recorder{}
	src := LogPathInfo{Path: "/var/www/vhosts/system/a.example/logs/access_ssl_log", Server: "apache", PeerCheck: true}
	w := r.watcher(src)
	var geo []string
	w.SetCheckIP(func(ip string) string { geo = append(geo, ip); return "" })
	w.UpdateBotFingerprints([]BotFingerprintInput{{Slug: "somebot", Pattern: "SomeBot", IsRegex: true, Category: "other", Action: "monitor"}})
	var marked []string
	event := w.onEvent
	w.onEvent = func(ip, typ, sev string, d map[string]string) {
		if d["unauthenticated_source"] != "true" && ip == forged {
			r.mu.Lock()
			marked = append(marked, typ)
			r.mu.Unlock()
		}
		event(ip, typ, sev, d)
	}
	w.processLine(src.Path, combinedLine(forged, "GET", "/", 200, "SomeBot/1.0"))
	for i := 0; i < 2*httpFloodMin; i++ {
		w.processLine(src.Path, combinedLine(forged, "GET", "/page", 200, chromeUA))
	}
	for i := 0; i < 5; i++ {
		w.processLine(src.Path, combinedLine(forged, "GET", "/?id=1%20union%20select%201", 200, chromeUA))
	}
	if s, _ := w.scorer.GetScore(forged); s != 0 {
		t.Errorf("forged address scored %d", s)
	}
	if c := w.flood.ips[forged]; c != nil {
		t.Error("forged address counted for http_flood")
	}
	if w.noBanLine || w.noPeerLine {
		t.Error("line flags left set")
	}
	time.Sleep(webPeerScanEvery)
	w.processLine(src.Path, combinedLine(real, "GET", "/?id=1%20union%20select%201", 200, chromeUA))
	if s, _ := w.scorer.GetScore(real); s == 0 {
		t.Error("connected address not scored")
	}
	events, bans := r.settle()
	if len(bans) != 0 || strings.Join(geo, " ") != real {
		t.Errorf("bans %v, geoblock checks %v (want only the connected address)", bans, geo)
	}
	r.mu.Lock()
	if len(marked) != 0 {
		t.Errorf("events of the unproven address without the mark: %v", marked)
	}
	r.mu.Unlock()
	if !strings.Contains(strings.Join(events, "\n"), forged+" sql_injection") {
		t.Errorf("no event for the unproven address: %v", events)
	}
}

func TestWebPeerSet(t *testing.T) {
	s := fakeWebPeers(t,
		monitor.TCPConn{RemoteIP: net.ParseIP("192.0.2.1"), LocalPort: 80, State: monitor.TCPEstablished},
		monitor.TCPConn{RemoteIP: net.ParseIP("192.0.2.2"), LocalPort: 443, State: monitor.TCPSynRecv},
		monitor.TCPConn{RemoteIP: net.ParseIP("192.0.2.6"), LocalPort: 443, State: monitor.TCPTimeWait},
		monitor.TCPConn{RemoteIP: net.ParseIP("192.0.2.3"), LocalPort: 8443, State: monitor.TCPEstablished})
	if !s.connected("192.0.2.1") {
		t.Error("open connection not found")
	}
	for _, ip := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.6"} {
		s.lastScan = time.Time{}
		if s.connected(ip) {
			t.Errorf("%s connected", ip)
		}
	}
	s.watching, s.lastScan = false, time.Time{} // no events from the kernel
	if !s.connected("192.0.2.6") {
		t.Error("a connection just closed does not count")
	}
	s.addLocked(net.ParseIP("192.0.2.5"), time.Now().Add(-webPeerWindow-time.Second))
	if s.connected("192.0.2.5") {
		t.Error("an old connection still counts")
	}
}

func TestWebClientUnproven(t *testing.T) {
	saved := pleskAdminUID
	t.Cleanup(func() { pleskAdminUID = saved })
	fakeWebPeers(t, monitor.TCPConn{RemoteIP: net.ParseIP("198.51.100.20"), LocalPort: 443, State: monitor.TCPEstablished})
	pleskAdminUID = func() int { return 999 }
	for ip, want := range map[string]bool{"198.51.100.20": false, "::ffff:198.51.100.20": false, "203.0.113.21": true, "10.0.0.1": false, "": false} {
		webPeers.lastScan = time.Time{}
		if WebClientUnproven(ip) != want {
			t.Errorf("%q: %v", ip, !want)
		}
	}
	pleskAdminUID = func() int { return -1 }
	if WebClientUnproven("203.0.113.21") {
		t.Error("checked without Plesk")
	}
}

func destroyMsg(family byte, local, remote uint16, ip net.IP) []byte {
	b := make([]byte, 16+72)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], 20)
	b[16] = family
	binary.BigEndian.PutUint16(b[20:], local)
	binary.BigEndian.PutUint16(b[22:], remote)
	copy(b[40:], ip)
	return b
}

func TestClosedWebPeers(t *testing.T) {
	var got []string
	msg := destroyMsg(2, 443, 5000, net.ParseIP("192.0.2.1").To4())
	msg = append(msg, destroyMsg(10, 80, 5001, net.ParseIP("2001:db8::1"))...)
	msg = append(msg, destroyMsg(10, 80, 5002, net.ParseIP("::ffff:192.0.2.9").To16())...)
	msg = append(msg, destroyMsg(2, 5003, 443, net.ParseIP("192.0.2.2").To4())...) // outgoing
	msg = append(msg, destroyMsg(2, 80, 0, make([]byte, 4))...)                    // listener
	closedWebPeers(msg, func(ip net.IP) { got = append(got, ip.String()) })
	if strings.Join(got, " ") != "192.0.2.1 2001:db8::1 192.0.2.9" {
		t.Errorf("got %v", got)
	}
	for n := range len(msg) { // truncated: no panic
		closedWebPeers(msg[:n], func(net.IP) {})
	}
}

// Plesk's four logs of a site, with the site's own hard link given as a
// custom path first: the trusted name is read, with the domain, and only
// Apache's logs need a connected address.
func TestPleskSiteLogs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: every directory above a trusted log is root's")
	}
	// Not under /tmp, which anyone can write to.
	base, err := os.MkdirTemp("/var/lib", "vhosts-test")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	os.Chmod(base, 0o755)
	base = filepath.Join(base, "vhosts")
	logs := filepath.Join(base, "system", "example.com", "logs")
	site := filepath.Join(base, "example.com", "logs")
	for _, d := range []string{logs, site} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range pleskLogNames {
		os.WriteFile(filepath.Join(logs, n), nil, 0o644)
	}
	alias := filepath.Join(site, "access_ssl_log")
	if err := os.Link(filepath.Join(logs, "access_ssl_log"), alias); err != nil {
		t.Fatal(err)
	}
	os.Chmod(site, 0o777) // any user can write there: Untrusted
	savedPath, savedUID, savedDirs := pleskVhostLogs, pleskAdminUID, pleskSiteLogDirs
	t.Cleanup(func() {
		pleskVhostLogs, pleskAdminUID, pleskSiteLogDirs = savedPath, savedUID, savedDirs
		SetCustomLogPaths(nil)
	})
	pleskVhostLogs = regexp.MustCompile("^" + regexp.QuoteMeta(base) + "/system/[^/]+/logs$")
	pleskAdminUID = func() int { return os.Geteuid() }
	pleskSiteLogDirs = filepath.Join(base, "system", "*", "logs")
	SetCustomLogPaths([]string{alias})
	infos, domains := DetectWebLogInfo()
	got := map[string]LogPathInfo{}
	for _, i := range infos {
		if strings.HasPrefix(i.Path, base) {
			got[strings.TrimPrefix(i.Path, logs+"/")] = i
		}
	}
	if len(got) != 4 {
		t.Fatalf("logs %v", got)
	}
	for _, n := range pleskLogNames {
		i, ok := got[n]
		if !ok || i.PeerCheck == strings.HasPrefix(n, "proxy_") {
			t.Errorf("%s: %+v", n, i)
		}
		if i.Untrusted {
			t.Errorf("%s: untrusted", n)
		}
		if d := domains[filepath.Join(logs, n)]; len(d) != 1 || d[0] != "example.com" {
			t.Errorf("%s: domains %v", n, d)
		}
	}
}
