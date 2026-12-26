package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/customerlogin"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/mesh"
	"github.com/infrafence/infrafence-agent/internal/netstate"
)

// withMeshNode installs a mesh node that is not started (nothing listens):
// what the agent forwards is in its queues.
func withMeshNode(t *testing.T) *mesh.Node {
	t.Helper()
	n, err := mesh.New(mesh.Options{
		NodeID: "agent-1", Listen: "127.0.0.1:0", Peers: []string{"198.51.100.10:27946"},
		Key: bytes.Repeat([]byte{3}, 32), Apply: func(mesh.Ban) string { return "" }, Lift: func(string, time.Time) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	meshNode.Store(n)
	t.Cleanup(func() { meshNode.Store(nil) })
	return n
}

func queued(n *mesh.Node) int { return n.Status().Peers[0].Queued }

func TestMeshRefusal(t *testing.T) {
	withProtState(t)
	savedBanned := meshIsBanned
	t.Cleanup(func() { meshIsBanned = savedBanned; firewall.RestoreAllowList(nil) })
	meshIsBanned = func(ip string) bool { return ip == "203.0.113.99" }
	firewall.RestoreAllowList([]string{"198.51.100.0/24", "2001:db8:1::/48"})
	firewall.AddProtectedIPs("192.0.2.250")

	cases := map[string]string{
		"203.0.113.10":  "",
		"203.0.113.99":  mesh.AlreadyBanned,
		"198.51.100.7":  "allowlisted",
		"2001:db8:1::5": "allowlisted",
		"10.1.2.3":      "protected",
		"127.0.0.1":     "protected",
		"192.0.2.250":   "protected", // the dashboard's or a peer's address
		"157.240.1.1":   "verified_crawler",
		"bogus":         "invalid_ip",
	}
	for ip, want := range cases {
		if got := meshRefusal(nil, ip, "ssh_bruteforce"); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	// A shared exit (Cloudflare WARP) is refused one way or the other.
	if got := meshRefusal(nil, "104.28.1.1", "ssh_bruteforce"); got == "" {
		t.Error("shared exit accepted")
	}

	// Monitor mode: nothing is banned.
	prot.Lock()
	prot.settings.MonitorMode = true
	prot.Unlock()
	if got := meshRefusal(nil, "203.0.113.10", "ssh_bruteforce"); got != "monitor_mode" {
		t.Errorf("monitor mode: %q", got)
	}
}

func TestMeshApplyUsesTheBanPath(t *testing.T) {
	withProtState(t)
	savedBan, savedBanned := meshBan, meshIsBanned
	t.Cleanup(func() { meshBan, meshIsBanned = savedBan, savedBanned })
	banned := map[string]bool{}
	var gotReason string
	var gotTTL time.Duration
	meshBan = func(_ *api.Client, ip, reason string, d time.Duration) {
		banned[ip], gotReason, gotTTL = true, reason, d
	}
	meshIsBanned = func(ip string) bool { return banned[ip] }

	b := mesh.Ban{IP: "203.0.113.20", Reason: "wp_bruteforce", TTL: time.Hour, Origin: "agent-2", Peer: "10.0.0.2:27946"}
	if res := meshApply(nil, nil, b); res != mesh.Applied {
		t.Fatalf("apply: %q", res)
	}
	if gotReason != "mesh:wp_bruteforce" || gotTTL != time.Hour {
		t.Errorf("banned with %q for %s", gotReason, gotTTL)
	}
	if res := meshApply(nil, nil, b); res != mesh.AlreadyBanned {
		t.Errorf("again: %q", res)
	}
	// A slow report to the dashboard does not hold the acknowledgement: the
	// firewall ban is in place before it.
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var mu sync.Mutex
	meshIsBanned = func(ip string) bool { mu.Lock(); defer mu.Unlock(); return banned[ip] }
	meshBan = func(_ *api.Client, ip, _ string, _ time.Duration) {
		mu.Lock()
		banned[ip] = true
		mu.Unlock()
		<-release // the report, stuck
	}
	savedWait := meshApplyWait
	meshApplyWait = 50 * time.Millisecond
	t.Cleanup(func() { meshApplyWait = savedWait })
	start := time.Now()
	if res := meshApply(nil, nil, mesh.Ban{IP: "203.0.113.22", Reason: "x", TTL: time.Minute}); res != mesh.Applied || time.Since(start) > time.Second {
		t.Errorf("slow report: %q after %s", res, time.Since(start))
	}
	// The ban path refused it (its own guards): reported as not applied.
	meshBan = func(*api.Client, string, string, time.Duration) {}
	if res := meshApply(nil, nil, mesh.Ban{IP: "203.0.113.21", Reason: "x", TTL: time.Minute}); res != "not_applied" {
		t.Errorf("refused by the ban path: %q", res)
	}
}

// banAndReportFor forwards the agent's own bans to the peers, never a ban
// from a peer, and reports a peer's ban to the dashboard with its expiry.
func TestBanAndReportForwardsToMesh(t *testing.T) {
	_, reports := withProtState(t)
	n := withMeshNode(t)
	firewall.SetDisabled(true) // bans recorded, the kernel untouched
	t.Cleanup(func() {
		firewall.SetDisabled(false)
		for _, ip := range []string{"203.0.113.30", "203.0.113.31", "104.28.7.7"} {
			_ = firewall.UnbanIP(ip)
		}
	})

	banAndReport(nil, "watcher", "203.0.113.30", "ssh_bruteforce", 5)
	if q := queued(n); q != 1 {
		t.Fatalf("own ban: %d queued", q)
	}
	banAndReportFor(nil, "mesh", "203.0.113.31", "mesh:ssh_bruteforce", 1, time.Hour)
	if q := queued(n); q != 1 {
		t.Fatalf("a peer's ban was forwarded (%d queued)", q)
	}
	if len(*reports) != 2 {
		t.Fatalf("%d reports", len(*reports))
	}
	r := (*reports)[1]
	if r.Reason != "mesh:ssh_bruteforce" || r.ExpiresAt == nil {
		t.Errorf("peer's ban reported as %+v", r)
	}
	// Unban: only what this agent sent.
	meshForwardUnban("203.0.113.31")
	if q := queued(n); q != 1 {
		t.Errorf("unban of a ban not sent from here was forwarded")
	}
	meshForwardUnban("203.0.113.30")
	if q := queued(n); q != 2 {
		t.Errorf("unban not forwarded (%d queued)", q)
	}
	// Country blocks are local policy: not forwarded.
	meshForwardBan("watcher", "203.0.113.32", "geoblock_cn", time.Now().Add(time.Hour), false)
	meshForwardBan("webwatcher", "203.0.113.33", "http_flood", time.Now().Add(time.Hour), true)
	if q := queued(n); q != 2 {
		t.Errorf("geoblock or shared-exit ban forwarded (%d queued)", q)
	}
}

func TestMeshLift(t *testing.T) {
	withProtState(t)
	savedUnban := meshUnban
	t.Cleanup(func() { meshUnban = savedUnban })
	var lifted []string
	meshUnban = func(ip string) error { lifted = append(lifted, ip); return nil }
	savedExpiry := meshBanExpiry
	t.Cleanup(func() { meshBanExpiry = savedExpiry })
	peerEnd := time.Now().Add(time.Hour)
	ends := map[string]time.Time{"203.0.113.40": peerEnd, "203.0.113.41": peerEnd, "203.0.113.42": time.Time{}, "203.0.113.43": peerEnd.Add(24 * time.Hour)}
	meshBanExpiry = func(ip string) (time.Time, bool) { e, ok := ends[ip]; return e, ok }
	prot.Lock()
	prot.outbox["203.0.113.40"] = &pendingBan{IP: "203.0.113.40", Reason: "mesh:ssh_bruteforce"}
	prot.outbox["203.0.113.41"] = &pendingBan{IP: "203.0.113.41", Reason: "ssh_bruteforce"}
	prot.Unlock()
	meshLift("203.0.113.40", peerEnd)
	meshLift("203.0.113.41", peerEnd) // the mesh never removes the agent's own report
	// Banned here since, for longer or for good: not the peer's to lift.
	meshLift("203.0.113.42", peerEnd)
	meshLift("203.0.113.43", peerEnd)
	meshLift("203.0.113.44", peerEnd) // not banned at all
	prot.Lock()
	_, a := prot.outbox["203.0.113.40"]
	_, b := prot.outbox["203.0.113.41"]
	prot.Unlock()
	if a || !b || len(lifted) != 2 {
		t.Errorf("outbox mesh=%v own=%v lifted=%v", a, b, lifted)
	}
}

func TestMeshKeygen(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "mesh.key")
	var so, se bytes.Buffer
	if code := runMesh([]string{"keygen", "--out", out}, "", &so, &se, time.Now()); code != 0 {
		t.Fatalf("keygen: %d %s", code, se.String())
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", st, err)
	}
	data, _ := os.ReadFile(out)
	key, err := mesh.ParseKey(data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(so.String(), strings.TrimSpace(string(data))) || !strings.Contains(so.String(), mesh.KeyID(key)) {
		t.Errorf("output: %s", so.String())
	}
	// Never replaced.
	if code := runMesh([]string{"keygen", "--out", out}, "", &so, &se, time.Now()); code == 0 {
		t.Error("existing key replaced")
	}
	again, _ := os.ReadFile(out)
	if !bytes.Equal(again, data) {
		t.Error("key changed")
	}
	for _, args := range [][]string{{"keygen"}, {"keygen", "--out", "rel.key"}, {"nope"}, {}} {
		if code := runMesh(args, "", &so, &se, time.Now()); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestMeshStatusCommand(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-20 * time.Second)
	path := filepath.Join(t.TempDir(), "status.json")
	st := localStatus{Version: "1.0.54", Mesh: &mesh.Status{Enabled: true, NodeID: "agent-1", Listen: "[::]:27946", KeyID: "0123456789abcdef", ActiveBans: 2,
		Peers: []mesh.PeerStatus{{Peer: "10.0.0.2:27946", NodeID: "agent-2", Addresses: []string{"10.0.0.2"}, Connected: true, LastSeen: &seen, Sent: 4, Received: 3, Applied: 2, Rejected: 1, LastReject: "allowlisted 203.0.113.5"}}}}
	data, _ := json.Marshal(st)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	if code := runMesh([]string{"status"}, path, &so, &se, now); code != 0 {
		t.Fatalf("status: %d %s", code, se.String())
	}
	for _, want := range []string{"node agent-1", "key id 0123456789abcdef", "10.0.0.2:27946 (node agent-2, 10.0.0.2): connected", "last seen 20s ago", "sent 4", "2 applied, 1 rejected", "last rejected: allowlisted 203.0.113.5"} {
		if !strings.Contains(so.String(), want) {
			t.Errorf("missing %q in:\n%s", want, so.String())
		}
	}
	so.Reset()
	if code := runMesh([]string{"status", "--json"}, path, &so, &se, now); code != 0 {
		t.Fatal(code)
	}
	var back mesh.Status
	if err := json.Unmarshal(so.Bytes(), &back); err != nil || back.Peers[0].Applied != 2 {
		t.Fatalf("%v %+v", err, back)
	}

	// Off, and not running.
	data, _ = json.Marshal(localStatus{Version: "1.0.54"})
	_ = os.WriteFile(path, data, 0o600)
	so.Reset()
	if code := runMesh([]string{"status"}, path, &so, &se, now); code != 1 || !strings.Contains(so.String(), "Mesh: off") {
		t.Errorf("off: %d %s", code, so.String())
	}
	if code := runMesh([]string{"status"}, path+".missing", &so, &se, now); code != healthNoStatus {
		t.Errorf("missing status: %d", code)
	}
}

func TestMeshStatusInLocalStatus(t *testing.T) {
	if meshStatusNow() != nil {
		t.Fatal("mesh status while off")
	}
	msg := "mesh.key_file: bad mode"
	meshError.Store(&msg)
	t.Cleanup(func() { meshError.Store(nil) })
	if st := meshStatusNow(); st == nil || st.Enabled || st.Error != msg {
		t.Errorf("%+v", st)
	}
	n := withMeshNode(t)
	if st := meshStatusNow(); st == nil || !st.Enabled || st.KeyID != n.KeyID() {
		t.Errorf("%+v", st)
	}
}

func TestMeshHealth(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	recent, old := now.Add(-time.Minute), now.Add(-10*time.Minute)
	if p := meshProblems(nil, now); p != nil || meshStatusLine(nil) != "" {
		t.Error("problems while off")
	}
	if p := meshProblems(&mesh.Status{Error: "mesh.peers is empty"}, now); len(p) != 1 || !strings.Contains(p[0], "not running: mesh.peers is empty") {
		t.Errorf("%v", p)
	}
	m := &mesh.Status{Enabled: true, ActiveBans: 4, Peers: []mesh.PeerStatus{
		{Peer: "a:1", Connected: true},
		{Peer: "b:1", LastSeen: &recent},
		{Peer: "c:1", LastSeen: &old, LastError: "dial tcp: connection refused"},
		{Peer: "d:1"},
	}}
	p := meshProblems(m, now)
	if len(p) != 2 || !strings.Contains(p[0], "c:1 not heard from for 10m: dial tcp: connection refused") || !strings.Contains(p[1], "d:1 never reached") {
		t.Errorf("%q", p)
	}
	if l := meshStatusLine(m); !strings.Contains(l, "1 of 4 peer(s) connected, 4 ban(s)") {
		t.Errorf("%q", l)
	}
	// The status's health counts them.
	statusProcessRunning = func(int) bool { return true }
	t.Cleanup(func() { statusProcessRunning = processRunning })
	code, h := evaluateStatus(localStatus{UpdatedAt: now, PID: 1, Dashboard: statusDashboard{Online: true}, Protection: statusProtection{Enabled: true}, Mesh: m}, now)
	if code != healthDegraded || len(h.Problems) != 2 {
		t.Errorf("%d %+v", code, h)
	}
}

// A peer's reason never touches a customer's protection here: asking with
// a reason this server would strike or end it on (web_shell) is refused,
// and the protection is still there afterwards.
func TestMeshCustomerLoginNoSideEffects(t *testing.T) {
	withProtState(t)
	saved := customerLoginStore
	customerLoginStore = customerlogin.NewStore(filepath.Join(t.TempDir(), "customer-logins.json"))
	t.Cleanup(func() { customerLoginStore = saved })
	customerLoginStore.Login(customerlogin.Login{IP: "203.0.113.80", User: "bob@example.com", Service: "webmail"})
	for _, reason := range []string{"web_shell", "x", "wp_bruteforce", "mail_brute_force"} {
		if got := meshRefusal(nil, "203.0.113.80", reason); got != "customer_login" {
			t.Errorf("%s: %q", reason, got)
		}
	}
	if _, ok := customerLoginStore.Recent("203.0.113.80"); !ok {
		t.Fatal("a peer's ban ended the customer's protection")
	}
	// And the ban path itself does not ask with the peer's reason.
	if _, ok := customerLoginStore.Spare("203.0.113.80", "mail_brute_force", ""); !ok {
		t.Fatal("protection lost")
	}
}

// Servers this host depends on: resolvers, NTP, gateways, outbound peers.
func TestMeshUpstreams(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	savedNTP, savedDirs, savedRoutes, savedRes, savedLookup, savedSocks := meshNTPFiles, meshNTPDirs, meshRouteFiles, meshResolvers, meshLookupHost, meshSockets
	t.Cleanup(func() {
		meshNTPFiles, meshNTPDirs, meshRouteFiles, meshResolvers, meshLookupHost, meshSockets = savedNTP, savedDirs, savedRoutes, savedRes, savedLookup, savedSocks
		meshUpstreams.Lock()
		meshUpstreams.static, meshUpstreams.out, meshUpstreams.outAt = nil, nil, time.Time{}
		meshUpstreams.Unlock()
	})
	meshNTPFiles = []string{write("chrony.conf", "pool 2.debian.pool.ntp.org iburst\nserver 203.0.113.123 iburst\n# server 203.0.113.124\n"),
		write("timesyncd.conf", "[Time]\nNTP=203.0.113.125 time.example\n")}
	meshNTPDirs = nil
	meshRouteFiles = [2]string{
		write("route", "Iface\tDestination\tGateway\tFlags\neth0\t00000000\tFE7171CB\t0003\neth0\t007171CB\t00000000\t0001\n"),
		write("ipv6_route", "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"),
	}
	meshResolvers = func() map[string]bool { return map[string]bool{"8.8.8.8": true, "2001:4860:4860::8888": true} }
	meshLookupHost = func(_ context.Context, h string) ([]string, error) {
		return map[string][]string{"2.debian.pool.ntp.org": {"203.0.113.126"}, "time.example": {"203.0.113.127"}}[h], nil
	}
	meshSockets = func() []netstate.Conn {
		return []netstate.Conn{
			{LocalPort: 443, State: 0x0A},
			{LocalPort: 443, RemoteIP: net.ParseIP("203.0.113.200"), State: 0x01},   // a client of ours
			{LocalPort: 51000, RemoteIP: net.ParseIP("203.0.113.201"), State: 0x01}, // we connected out
		}
	}
	m := loadMeshUpstreams()
	meshUpstreams.Lock()
	meshUpstreams.static, meshUpstreams.outAt = m, time.Time{}
	meshUpstreams.Unlock()
	cases := map[string]string{
		"8.8.8.8":              "dns_resolver",
		"2001:4860:4860::8888": "dns_resolver",
		"203.0.113.123":        "ntp_server",
		"203.0.113.125":        "ntp_server",
		"203.0.113.126":        "ntp_server",
		"203.0.113.127":        "ntp_server",
		"203.113.113.254":      "gateway",
		"fe80::1":              "gateway",
		"203.0.113.201":        "upstream",
		"203.0.113.200":        "",
		"203.0.113.124":        "",
	}
	for ip, want := range cases {
		if got := meshUpstream(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	withProtState(t)
	if got := meshRefusal(nil, "8.8.8.8", "ssh_bruteforce"); got != "dns_resolver" {
		t.Errorf("refusal of the resolver: %q", got)
	}
}

func TestMeshProtectPeersReplaced(t *testing.T) {
	t.Cleanup(func() { firewall.SetProtectedGroup(meshPeersGroup, nil) })
	meshProtectPeers([]string{"198.51.100.30", "198.51.100.31"})
	if !firewall.IsSafeIP(net.ParseIP("198.51.100.30")) {
		t.Fatal("peer not protected")
	}
	meshProtectPeers([]string{"198.51.100.31"}) // a host name now resolves elsewhere
	if firewall.IsSafeIP(net.ParseIP("198.51.100.30")) || !firewall.IsSafeIP(net.ParseIP("198.51.100.31")) {
		t.Error("old peer address still protected")
	}
}

// Banned here by a detection while a peer's ban is in force: the peer can
// no longer lift it.
func TestLocalDetectionForgetsMeshBan(t *testing.T) {
	withProtState(t)
	firewall.SetDisabled(true)
	t.Cleanup(func() { firewall.SetDisabled(false); _ = firewall.UnbanIP("203.0.113.90") })
	ports := make([]string, 2)
	for i := range ports {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports[i] = ln.Addr().String()
		ln.Close()
	}
	key := bytes.Repeat([]byte{3}, 32)
	var mu sync.Mutex
	var lifted []string
	n, err := mesh.New(mesh.Options{
		NodeID: "agent-1", Listen: ports[0], Peers: ports[1:], Key: key, HelloEvery: 50 * time.Millisecond,
		Apply: func(mesh.Ban) string { return "" },
		Lift:  func(ip string, _ time.Time) { mu.Lock(); lifted = append(lifted, ip); mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := mesh.New(mesh.Options{
		NodeID: "agent-2", Listen: ports[1], Peers: ports[:1], Key: key, HelloEvery: 50 * time.Millisecond,
		Apply: func(mesh.Ban) string { return "" }, Lift: func(string, time.Time) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*mesh.Node{n, peer} {
		if err := x.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(x.Close)
	}
	meshNode.Store(n)
	t.Cleanup(func() { meshNode.Store(nil) })
	peer.Ban("203.0.113.90", "ssh_bruteforce", time.Now().Add(time.Hour))
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if cond() {
				return
			}
		}
		t.Fatalf("timed out: %s", what)
	}
	waitFor("the peer's ban taken", func() bool { return n.Status().ActiveBans == 1 })
	banAndReportFor(nil, "mesh", "203.0.113.90", "mesh:ssh_bruteforce", 1, time.Hour)
	banAndReport(nil, "watcher", "203.0.113.90", "ssh_bruteforce", 5) // already banned: detected here too
	if a := n.Status().ActiveBans; a != 0 {
		t.Fatalf("%d bans from peers after the local detection", a)
	}
	peer.Unban("203.0.113.90")
	waitFor("the peer's unban answered", func() bool { return peer.Status().Peers[0].RefusedBy >= 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(lifted) != 0 {
		t.Errorf("peer lifted a ban detected here: %v", lifted)
	}
}

// Standalone (no dashboard): a peer's ban goes through the same path, its
// report to the dashboard is held without a log line, and nothing is banned
// before the first policy applies.
func TestMeshStandalone(t *testing.T) {
	_, reports := withProtState(t)
	standaloneMode.Store(true)
	t.Cleanup(func() { standaloneMode.Store(false) })
	if got := meshRefusal(nil, "203.0.113.95", "ssh_bruteforce"); got != "monitor_mode" {
		t.Errorf("before the first policy: %q", got)
	}
	prot.Lock()
	prot.settings.Synced = true
	prot.Unlock()
	if got := meshRefusal(nil, "203.0.113.95", "ssh_bruteforce"); got != "" {
		t.Errorf("after the policy: %q", got)
	}

	// The real client in standalone mode: the report is refused at once,
	// held (not logged), and the ban stays in force and in the outbox.
	savedReport := reportBan
	reportBan = func(c *api.Client, req api.BanRequest) error { return c.ReportBan(req) } // the real one
	t.Cleanup(func() { reportBan = savedReport })
	client := api.New("https://dashboard.invalid", "t")
	client.SetStandalone()
	firewall.SetDisabled(true)
	t.Cleanup(func() { firewall.SetDisabled(false); _ = firewall.UnbanIP("203.0.113.95") })
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	start := time.Now()
	banAndReportFor(client, "mesh", "203.0.113.95", "mesh:ssh_bruteforce", 1, time.Hour)
	if time.Since(start) > time.Second || !firewall.IsBanned("203.0.113.95") {
		t.Fatalf("mesh ban in standalone: banned=%v after %s", firewall.IsBanned("203.0.113.95"), time.Since(start))
	}
	if strings.Contains(logs.String(), "failed to report ban") {
		t.Errorf("report failure logged in standalone:\n%s", logs.String())
	}
	if len(*reports) != 0 {
		t.Error("the stub was used, not the standalone client")
	}
	prot.Lock()
	_, kept := prot.outbox["203.0.113.95"]
	prot.Unlock()
	if !kept {
		t.Error("the mesh ban is not kept for the local sync")
	}
}
