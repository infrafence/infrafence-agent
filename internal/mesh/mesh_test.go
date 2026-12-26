package mesh

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var testKey = bytes.Repeat([]byte{7}, 32)

// handle is handleMsg on a connection whose challenge is the message's.
func (n *Node) handle(c []*peer, m *Message) (string, bool) {
	res, fatal, _ := n.handleMsg(c, m, m.Nonce)
	return res, fatal
}

func signed(k keys, m Message) *Message {
	if m.V == 0 {
		m.V = protoVersion
	}
	if m.ID == "" {
		m.ID = newID()
	}
	if m.Hop == 0 {
		m.Hop = 1
	}
	k.sign(&m)
	return &m
}

func TestSignVerify(t *testing.T) {
	k := deriveKeys(testKey)
	m := signed(k, Message{Type: TypeBan, From: "agent-1", TS: 1000, IP: "203.0.113.5", Reason: "ssh_bruteforce", TTL: 3600})
	if !k.verify(m) {
		t.Fatal("a signed message does not verify")
	}
	tamper := []func(*Message){
		func(m *Message) { m.IP = "203.0.113.6" },
		func(m *Message) { m.TTL = 86400 },
		func(m *Message) { m.TS++ },
		func(m *Message) { m.Reason = "wp_bruteforce" },
		func(m *Message) { m.From = "agent-2" },
		func(m *Message) { m.Type = TypeUnban },
		func(m *Message) { m.Hop = 2 },
		func(m *Message) { m.ID = newID() },
		func(m *Message) { m.MAC = m.MAC[:10] },
		func(m *Message) { m.MAC = "zz" + m.MAC[2:] },
	}
	for i, f := range tamper {
		c := *m
		f(&c)
		if k.verify(&c) {
			t.Errorf("tampered message %d verifies", i)
		}
	}
	if deriveKeys(bytes.Repeat([]byte{8}, 32)).verify(m) {
		t.Error("verifies with another key")
	}
	// Moving bytes from one field to the next changes the MAC (lengths are
	// part of the encoding).
	a := signed(k, Message{Type: TypeBan, From: "ab", ID: strings.Repeat("0", 32), Reason: "c"})
	b := *a
	b.From, b.Reason = "a", "bc"
	if k.verify(&b) {
		t.Error("field boundaries are not part of the MAC")
	}
}

func TestKeys(t *testing.T) {
	data, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 65 || data[64] != '\n' {
		t.Fatalf("key file content %d bytes", len(data))
	}
	k, err := ParseKey(data)
	if err != nil || len(k) != 32 {
		t.Fatalf("ParseKey: %v %d", err, len(k))
	}
	other, _ := NewKey()
	k2, _ := ParseKey(other)
	if KeyID(k) == KeyID(k2) || KeyID(k) != KeyID(k) || len(KeyID(k)) != 16 {
		t.Error("key ids")
	}
	if strings.Contains(string(data), KeyID(k)) {
		t.Error("the key id reveals the key")
	}
	for _, bad := range []string{"", "xyz", strings.Repeat("ab", 31), "not hex at all but long enough to be 64 chars long..........."} {
		if _, err := ParseKey([]byte(bad)); err == nil {
			t.Errorf("ParseKey(%q) accepted", bad)
		}
	}
}

// testNode is a Node not started: handle() is called directly.
func testNode(t *testing.T, mod func(*Options)) (*Node, *fakeClock, *recorder) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	rec := &recorder{}
	opt := Options{
		NodeID: "agent-1", Listen: "127.0.0.1:0", Peers: []string{"198.51.100.10:27946", "198.51.100.11:27946"},
		Key: testKey, Apply: rec.apply, Lift: rec.lift, Now: clk.now,
		MaxBansPerMinute: 5, MaxBans: 3,
	}
	if mod != nil {
		mod(&opt)
	}
	n, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range n.peers {
		a := netip.MustParseAddr(p.host)
		p.addrs = []netip.Addr{a}
		n.byAddr[a] = append(n.byAddr[a], p)
	}
	return n, clk, rec
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type recorder struct {
	mu     sync.Mutex
	bans   []Ban
	lifts  []string
	refuse map[string]string
}

func (r *recorder) apply(b Ban) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if why := r.refuse[b.IP]; why != "" {
		return why
	}
	r.bans = append(r.bans, b)
	return Applied
}

func (r *recorder) lift(ip string, _ time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lifts = append(r.lifts, ip)
}

func (r *recorder) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bans), len(r.lifts)
}

func ban(n *Node, clk *fakeClock, ip, reason string, ttl int64) *Message {
	return signed(n.keys, Message{Type: TypeBan, From: "agent-2", TS: clk.now().Unix(), IP: ip, Reason: reason, TTL: ttl})
}

func TestHandleAuthAndReplay(t *testing.T) {
	n, clk, rec := testNode(t, nil)
	c := n.peers[:1]

	m := ban(n, clk, "203.0.113.5", "ssh_bruteforce", 3600)
	if res, fatal := n.handle(c, m); res != "ok" || fatal {
		t.Fatalf("valid ban: %s %v", res, fatal)
	}
	// The same message again (a replay, or a retry): not applied twice.
	if res, _ := n.handle(c, m); res != "duplicate" {
		t.Fatalf("replay: %s", res)
	}
	if b, _ := rec.counts(); b != 1 {
		t.Fatalf("applied %d times", b)
	}

	// Wrong key: refused and the connection closed.
	other := deriveKeys(bytes.Repeat([]byte{9}, 32))
	bad := signed(other, Message{Type: TypeBan, From: "agent-2", TS: clk.now().Unix(), IP: "203.0.113.6", Reason: "x", TTL: 60})
	if res, fatal := n.handle(c, bad); res != "bad_mac" || !fatal {
		t.Fatalf("wrong key: %s %v", res, fatal)
	}
	// No MAC at all.
	nomac := *ban(n, clk, "203.0.113.6", "x", 60)
	nomac.MAC = ""
	if res, _ := n.handle(c, &nomac); res != "bad_mac" {
		t.Fatalf("no mac: %s", res)
	}

	// Clock window: ±120 s accepted, beyond refused.
	for _, skew := range []int64{-120, 120} {
		m := signed(n.keys, Message{Type: TypeHello, From: "agent-2", TS: clk.now().Unix() + skew})
		if res, _ := n.handle(c, m); res != "ok" {
			t.Errorf("skew %d: %s", skew, res)
		}
	}
	for _, skew := range []int64{-121, 121, -86400} {
		m := signed(n.keys, Message{Type: TypeHello, From: "agent-2", TS: clk.now().Unix() + skew})
		if res, _ := n.handle(c, m); res != "stale_clock" {
			t.Errorf("skew %d: %s", skew, res)
		}
	}

	// From itself, a bad hop, a bad version, a bad id.
	if res, fatal := n.handle(c, signed(n.keys, Message{Type: TypeHello, From: "agent-1", TS: clk.now().Unix()})); res != "self" || !fatal {
		t.Errorf("self: %s", res)
	}
	if res, _ := n.handle(c, signed(n.keys, Message{Type: TypeBan, From: "agent-2", TS: clk.now().Unix(), Hop: 2, IP: "203.0.113.9", Reason: "x", TTL: 60})); res != "bad_hop" {
		t.Errorf("hop 2: %s", res)
	}
	if res, _ := n.handle(c, signed(n.keys, Message{V: 2, Type: TypeHello, From: "agent-2", TS: clk.now().Unix()})); res != "bad_version" {
		t.Errorf("version: %s", res)
	}
	if res, _ := n.handle(c, signed(n.keys, Message{Type: TypeHello, From: "agent-2", ID: "short", TS: clk.now().Unix()})); res != "bad_frame" {
		t.Errorf("id: %s", res)
	}
	if res, _ := n.handle(c, signed(n.keys, Message{Type: TypeHello, From: "agent 2\n", TS: clk.now().Unix()})); res != "bad_frame" {
		t.Errorf("from: %s", res)
	}

	// The replay cache forgets ids once they are out of the clock window.
	n.mu.Lock()
	n.pruneReplayLocked(clk.now().Add(10 * time.Minute))
	left := len(n.replay)
	n.mu.Unlock()
	if left != 0 {
		t.Errorf("%d ids kept past the window", left)
	}
}

func TestHandleBanSafety(t *testing.T) {
	n, clk, rec := testNode(t, func(o *Options) {
		o.Accept = []string{"ssh_*", "wp_bruteforce"}
		o.MaxBans = 100
		o.MaxBansPerMinute = 100
	})
	rec.refuse = map[string]string{"203.0.113.50": "allowlisted"}
	c := n.peers[:1]
	cases := []struct{ ip, reason, want string }{
		{"10.0.0.5", "ssh_bruteforce", "reserved_ip"},
		{"192.168.1.1", "ssh_bruteforce", "reserved_ip"},
		{"127.0.0.1", "ssh_bruteforce", "reserved_ip"},
		{"::1", "ssh_bruteforce", "reserved_ip"},
		{"fe80::1", "ssh_bruteforce", "reserved_ip"},
		{"fd00::1", "ssh_bruteforce", "reserved_ip"},
		{"100.64.1.1", "ssh_bruteforce", "reserved_ip"},
		{"169.254.1.1", "ssh_bruteforce", "reserved_ip"},
		{"0.0.0.0", "ssh_bruteforce", "reserved_ip"},
		{"224.0.0.1", "ssh_bruteforce", "reserved_ip"},
		{"198.51.100.11", "ssh_bruteforce", "peer_ip"},
		{"::ffff:198.51.100.10", "ssh_bruteforce", "peer_ip"},
		{"203.0.113.0/24", "ssh_bruteforce", "invalid_ip"},
		{"fe80::1%eth0", "ssh_bruteforce", "invalid_ip"},
		{"203.0.113.7", "http_flood", "reason_not_accepted"},
		{"203.0.113.7", "geoblock_cn", "reason_not_accepted"},
		{"203.0.113.7", "ssh brute\nforce", "invalid_reason"},
		{"203.0.113.50", "ssh_bruteforce", "allowlisted"},
		{"203.0.113.7", "wp_bruteforce", "ok"},
		{"2001:db8::7", "ssh_bruteforce", "ok"},
	}
	for _, tc := range cases {
		if res, _ := n.handle(c, ban(n, clk, tc.ip, tc.reason, 600)); res != tc.want {
			t.Errorf("%s %q: %s, want %s", tc.ip, tc.reason, res, tc.want)
		}
	}
	if res, _ := n.handle(c, ban(n, clk, "203.0.113.8", "ssh_bruteforce", 0)); res != "invalid_ttl" {
		t.Errorf("ttl 0: %s", res)
	}
	// TTL bounded by MaxTTL (24 h).
	if res, _ := n.handle(c, ban(n, clk, "203.0.113.9", "ssh_bruteforce", 1<<40)); res != "ok" {
		t.Fatalf("long ttl: %s", res)
	}
	rec.mu.Lock()
	last := rec.bans[len(rec.bans)-1]
	rec.mu.Unlock()
	if last.TTL != 24*time.Hour || last.Origin != "agent-2" || last.Peer != "198.51.100.10:27946" || last.Reason != "ssh_bruteforce" {
		t.Errorf("applied %+v", last)
	}
	st := n.Status()
	if st.Peers[0].Rejected == 0 || st.Peers[0].Applied != 3 || st.Peers[0].LastReject == "" {
		t.Errorf("status %+v", st.Peers[0])
	}
}

func TestHandleRateAndCap(t *testing.T) {
	n, clk, rec := testNode(t, func(o *Options) { o.MaxBansPerMinute = 5; o.MaxBans = 1000 })
	c := n.peers[:1]
	ok := 0
	for i := range 20 {
		if res, _ := n.handle(c, ban(n, clk, fmt.Sprintf("203.0.113.%d", i+1), "ssh_bruteforce", 600)); res == "ok" {
			ok++
		} else if res != "rate_limited" {
			t.Fatalf("res %s", res)
		}
	}
	if ok != 5 {
		t.Fatalf("%d bans in a burst, want 5", ok)
	}
	// Another peer has its own budget.
	if res, _ := n.handle(n.peers[1:], ban(n, clk, "203.0.113.100", "ssh_bruteforce", 600)); res != "ok" {
		t.Fatalf("second peer: %s", res)
	}
	// Refilled over a minute.
	clk.add(time.Minute)
	if res, _ := n.handle(c, ban(n, clk, "203.0.113.101", "ssh_bruteforce", 600)); res != "ok" {
		t.Fatalf("after a minute: %s", res)
	}

	// A rate-limited ban is not remembered as seen: the sender's retry of
	// the same message is taken once there is room.
	m := ban(n, clk, "203.0.113.150", "ssh_bruteforce", 600)
	for range 10 {
		n.handle(c, ban(n, clk, "203.0.113.151", "ssh_bruteforce", 600))
	}
	if res, _ := n.handle(c, m); res != "rate_limited" {
		t.Fatalf("burst: %s", res)
	}
	clk.add(time.Minute)
	m.TS = clk.now().Unix()
	n.keys.sign(m)
	if res, _ := n.handle(c, m); res != "ok" {
		t.Fatalf("retry: %s", res)
	}

	// Total cap on bans in force.
	n2, clk2, _ := testNode(t, func(o *Options) { o.MaxBansPerMinute = 100; o.MaxBans = 3 })
	c2 := n2.peers[:1]
	for i := range 3 {
		if res, _ := n2.handle(c2, ban(n2, clk2, fmt.Sprintf("203.0.113.%d", i+1), "ssh_bruteforce", 60)); res != "ok" {
			t.Fatalf("ban %d: %s", i, res)
		}
	}
	if res, _ := n2.handle(c2, ban(n2, clk2, "203.0.113.4", "ssh_bruteforce", 60)); res != "cap_reached" {
		t.Fatalf("over the cap: %s", res)
	}
	// Once they expire there is room again.
	clk2.add(2 * time.Minute)
	if res, _ := n2.handle(c2, ban(n2, clk2, "203.0.113.4", "ssh_bruteforce", 60)); res != "ok" {
		t.Fatalf("after expiry: %s", res)
	}
	if st := n2.Status(); st.ActiveBans != 1 {
		t.Errorf("active %d", st.ActiveBans)
	}
	_ = rec
}

func TestHandleUnbanOnlyOwnOrigin(t *testing.T) {
	n, clk, rec := testNode(t, nil)
	c := n.peers[:1]
	if res, _ := n.handle(c, ban(n, clk, "203.0.113.5", "ssh_bruteforce", 600)); res != "ok" {
		t.Fatal(res)
	}
	unban := func(from, ip string) string {
		res, _ := n.handle(c, signed(n.keys, Message{Type: TypeUnban, From: from, TS: clk.now().Unix(), IP: ip}))
		return res
	}
	// Another node cannot lift it, nor anything this node did not get from
	// the mesh.
	if res := unban("agent-3", "203.0.113.5"); res != "not_mesh_ban" {
		t.Errorf("other origin: %s", res)
	}
	if res := unban("agent-2", "203.0.113.77"); res != "not_mesh_ban" {
		t.Errorf("not a mesh ban: %s", res)
	}
	if _, l := rec.counts(); l != 0 {
		t.Fatal("lifted")
	}
	if res := unban("agent-2", "203.0.113.5"); res != "ok" {
		t.Errorf("own origin: %s", res)
	}
	if _, l := rec.counts(); l != 1 {
		t.Fatal("not lifted")
	}
	// Expired, or forgotten (the ban ended here otherwise): not lifted, a
	// ban made here since is not the peer's.
	n.handle(c, ban(n, clk, "203.0.113.6", "ssh_bruteforce", 60))
	n.handle(c, ban(n, clk, "203.0.113.7", "ssh_bruteforce", 600))
	n.Forget("203.0.113.7")
	clk.add(2 * time.Minute)
	if res := unban("agent-2", "203.0.113.6"); res != "not_mesh_ban" {
		t.Errorf("expired: %s", res)
	}
	if res := unban("agent-2", "203.0.113.7"); res != "not_mesh_ban" {
		t.Errorf("forgotten: %s", res)
	}
}

func TestAckAuthenticated(t *testing.T) {
	k := deriveKeys(testKey)
	a := ack{Type: typeAck, ID: newID(), Res: "ok"}
	k.signAck(&a, "n1")
	if !k.verifyAck(&a, "n1") {
		t.Fatal("signed ack does not verify")
	}
	for _, f := range []func(*ack){
		func(a *ack) { a.Res = "bad_mac" },
		func(a *ack) { a.ID = newID() },
		func(a *ack) { a.MAC = "" },
	} {
		c := a
		f(&c)
		if k.verifyAck(&c, "n1") {
			t.Error("forged ack verifies")
		}
	}
	if deriveKeys(bytes.Repeat([]byte{9}, 32)).verifyAck(&a, "n1") {
		t.Error("ack verifies with another key")
	}
}

func TestSendFilters(t *testing.T) {
	n, clk, _ := testNode(t, nil)
	until := clk.now().Add(time.Hour)
	n.Ban("10.0.0.1", "ssh_bruteforce", until)        // private
	n.Ban("203.0.113.5", "geoblock_cn", until)        // local policy
	n.Ban("203.0.113.5", "ssh_bruteforce", clk.now()) // already over
	n.Ban("not-an-ip", "ssh_bruteforce", until)
	n.Unban("203.0.113.5") // never sent
	if q := len(n.peers[0].q); q != 0 {
		t.Fatalf("%d queued", q)
	}
	n.Ban("203.0.113.5", "ssh_bruteforce", until)
	n.Unban("203.0.113.5")
	if q := len(n.peers[0].q); q != 2 {
		t.Fatalf("%d queued, want ban + unban", q)
	}
	// A full queue drops (counted), it never blocks.
	for range queueSize + 10 {
		n.Ban("203.0.113.6", "ssh_bruteforce", until)
	}
	if st := n.Status(); st.Peers[0].Dropped == 0 || st.Peers[0].Queued != queueSize {
		t.Errorf("status %+v", st.Peers[0])
	}
}

// ── In-process mesh on localhost ─────────────────────────────────────

func freePorts(t *testing.T, k int) []string {
	t.Helper()
	var lns []net.Listener
	var out []string
	for range k {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
		out = append(out, ln.Addr().String())
	}
	for _, ln := range lns {
		ln.Close()
	}
	return out
}

func fastTimings(t *testing.T) {
	t.Helper()
	oldBase, oldMax, oldWait := retryBase, retryMax, retryWait
	retryBase, retryMax, retryWait = 20*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { retryBase, retryMax, retryWait = oldBase, oldMax, oldWait })
}

func startNode(t *testing.T, id, listen string, peers []string, key []byte, rec *recorder) *Node {
	t.Helper()
	n, err := New(Options{
		NodeID: id, Listen: listen, Peers: peers, Key: key, Apply: rec.apply, Lift: rec.lift,
		HelloEvery: 100 * time.Millisecond, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func others(addrs []string, i int) []string {
	var out []string
	for j, a := range addrs {
		if j != i {
			out = append(out, a)
		}
	}
	return out
}

func TestMeshThreeNodes(t *testing.T) {
	fastTimings(t)
	addrs := freePorts(t, 3)
	recs := []*recorder{{}, {}, {}}
	var nodes []*Node
	for i := range 3 {
		nodes = append(nodes, startNode(t, fmt.Sprintf("agent-%d", i+1), addrs[i], others(addrs, i), testKey, recs[i]))
	}
	eventually(t, "all peers connected", func() bool {
		for _, n := range nodes {
			for _, p := range n.Status().Peers {
				if !p.Connected || p.LastSeen == nil || p.NodeID == "" {
					return false
				}
			}
		}
		return true
	})

	until := time.Now().Add(time.Hour)
	nodes[0].Ban("203.0.113.42", "ssh_bruteforce", until)
	eventually(t, "the ban on both peers", func() bool {
		b1, _ := recs[1].counts()
		b2, _ := recs[2].counts()
		return b1 == 1 && b2 == 1
	})
	for _, r := range recs[1:] {
		b := r.bans[0]
		if b.IP != "203.0.113.42" || b.Reason != "ssh_bruteforce" || b.Origin != "agent-1" || b.TTL < 59*time.Minute || b.TTL > time.Hour {
			t.Errorf("received %+v", b)
		}
	}
	if b0, _ := recs[0].counts(); b0 != 0 {
		t.Error("the origin applied its own ban from the mesh")
	}
	// Not forwarded again: each peer got it once, from agent-1 only.
	time.Sleep(300 * time.Millisecond)
	for i, r := range recs[1:] {
		if b, _ := r.counts(); b != 1 {
			t.Errorf("peer %d applied it %d times", i+1, b)
		}
	}

	nodes[0].Unban("203.0.113.42")
	eventually(t, "the unban on both peers", func() bool {
		_, l1 := recs[1].counts()
		_, l2 := recs[2].counts()
		return l1 == 1 && l2 == 1
	})
	// A peer's unban of a ban it did not send changes nothing.
	nodes[1].Unban("203.0.113.42")
	time.Sleep(200 * time.Millisecond)
	if _, l := recs[2].counts(); l != 1 {
		t.Error("lifted by a node that did not send it")
	}

	st := nodes[0].Status()
	if st.KeyID != KeyID(testKey) || len(st.Peers) != 2 || st.Peers[0].Sent != 2 {
		t.Errorf("status %+v", st)
	}
}

func TestMeshPeerDownThenUp(t *testing.T) {
	fastTimings(t)
	addrs := freePorts(t, 2)
	recA, recB := &recorder{}, &recorder{}
	a := startNode(t, "agent-1", addrs[0], addrs[1:], testKey, recA)
	a.Ban("203.0.113.43", "wp_bruteforce", time.Now().Add(time.Hour))
	time.Sleep(150 * time.Millisecond) // a few failed connections
	if st := a.Status(); st.Peers[0].Connected || st.Peers[0].LastError == "" {
		t.Errorf("status with the peer down: %+v", st.Peers[0])
	}
	startNode(t, "agent-2", addrs[1], addrs[:1], testKey, recB)
	eventually(t, "the ban delivered once the peer is up", func() bool {
		b, _ := recB.counts()
		return b == 1
	})
	// The dial errors from before are not shown next to "connected".
	eventually(t, "the old dial error cleared", func() bool {
		ps := a.Status().Peers[0]
		return ps.Connected && ps.LastError == ""
	})
}

// A burst over the receiver's rate limit is delivered in full, later: the
// sender keeps what the peer could not take yet.
func TestMeshRateLimitedDelivered(t *testing.T) {
	fastTimings(t)
	addrs := freePorts(t, 2)
	recB := &recorder{}
	a := startNode(t, "agent-1", addrs[0], addrs[1:], testKey, &recorder{})
	nb, err := New(Options{NodeID: "agent-2", Listen: addrs[1], Peers: addrs[:1], Key: testKey, Apply: recB.apply, Lift: recB.lift,
		MaxBansPerMinute: 240, HelloEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := nb.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nb.Close)
	for i := range 250 {
		a.Ban(fmt.Sprintf("203.0.%d.%d", 113+i/200, i%200+1), "ssh_bruteforce", time.Now().Add(time.Hour))
	}
	eventually(t, "every ban delivered", func() bool {
		b, _ := recB.counts()
		return b == 250
	})
}

func TestMeshWrongKeyAndStranger(t *testing.T) {
	fastTimings(t)
	addrs := freePorts(t, 2)
	recA, recB := &recorder{}, &recorder{}
	a := startNode(t, "agent-1", addrs[0], addrs[1:], testKey, recA)
	b := startNode(t, "agent-2", addrs[1], addrs[:1], bytes.Repeat([]byte{1}, 32), recB)
	a.Ban("203.0.113.44", "ssh_bruteforce", time.Now().Add(time.Hour))
	eventually(t, "the wrong key reported", func() bool {
		return strings.Contains(a.Status().Peers[0].LastError, "different mesh key")
	})
	if n, _ := recB.counts(); n != 0 {
		t.Fatal("a ban with the wrong key was applied")
	}
	if st := b.Status(); st.Peers[0].Rejected == 0 {
		t.Errorf("receiver status %+v", st.Peers[0])
	}

	// A connection from an address that is not a peer is closed at once.
	recC := &recorder{}
	ports := freePorts(t, 1)
	c := startNode(t, "agent-3", ports[0], []string{"198.51.100.1:27946"}, testKey, recC)
	conn, err := net.Dial("tcp", c.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("a stranger's connection was kept open")
	}
	if c.Status().RefusedConnections == 0 {
		t.Error("refused connection not counted")
	}
}

func TestMeshOversizedLine(t *testing.T) {
	fastTimings(t)
	ports := freePorts(t, 1)
	n := startNode(t, "agent-1", ports[0], []string{"127.0.0.1:1"}, testKey, &recorder{})
	conn, err := net.Dial("tcp", n.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, `"challenge"`) {
		t.Fatalf("no challenge: %q %v", line, err)
	}
	_, _ = conn.Write(bytes.Repeat([]byte("a"), 3*maxFrame))
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("an oversized line got an answer: %q", line)
	}
}

// Idle connections from a peer's address (another user on that host,
// without the key) never lock the real agent out: the oldest one that sent
// no valid message makes room, and a connection that proved the key is
// never evicted.
func TestMeshConnectionsPerAddress(t *testing.T) {
	fastTimings(t)
	addrs := freePorts(t, 2)
	recB := &recorder{}
	b := startNode(t, "agent-2", addrs[1], addrs[:1], testKey, recB)
	var raw []net.Conn
	dial := func(k int) {
		for range k {
			c, err := net.Dial("tcp", b.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, c)
		}
	}
	t.Cleanup(func() {
		for _, c := range raw {
			c.Close()
		}
	})
	dial(maxConnsPerAddr)
	time.Sleep(50 * time.Millisecond)
	a := startNode(t, "agent-1", addrs[0], addrs[1:], testKey, &recorder{})
	a.Ban("203.0.113.60", "ssh_bruteforce", time.Now().Add(time.Hour))
	eventually(t, "the ban through the idle connections", func() bool { n, _ := recB.counts(); return n == 1 })
	dial(5)
	time.Sleep(50 * time.Millisecond)
	a.Ban("203.0.113.61", "ssh_bruteforce", time.Now().Add(time.Hour))
	eventually(t, "the authenticated connection kept", func() bool { n, _ := recB.counts(); return n == 2 })
	b.mu.Lock()
	in := len(b.inbound)
	b.mu.Unlock()
	if in > maxConnsPerAddr {
		t.Errorf("%d inbound connections from one address", in)
	}
}

// One key-holding peer flooding valid messages is throttled before the
// replay cache, all its connections together; the others are not affected.
func TestHandleFloodPerPeer(t *testing.T) {
	n, clk, _ := testNode(t, func(o *Options) { o.MaxBansPerMinute = 10 })
	busy := 0
	for range 1000 {
		m := signed(n.keys, Message{Type: TypeHello, From: "agent-2", TS: clk.now().Unix()})
		if res, _ := n.handle(n.peers[:1], m); res == "busy" {
			busy++
		}
	}
	if want := 1000 - int(msgRate(10)); busy != want {
		t.Errorf("%d busy, want %d", busy, want)
	}
	n.mu.Lock()
	kept, mine := len(n.replay), n.peers[0].replayN
	n.mu.Unlock()
	if kept != int(msgRate(10)) || mine != kept {
		t.Errorf("replay cache %d (peer %d)", kept, mine)
	}
	m := signed(n.keys, Message{Type: TypeHello, From: "agent-3", TS: clk.now().Unix()})
	if res, _ := n.handle(n.peers[1:], m); res != "ok" {
		t.Errorf("other peer: %s", res)
	}
	// Forgotten after the window, the peer's count with them.
	clk.add(10 * time.Minute)
	n.mu.Lock()
	n.pruneReplayLocked(clk.now())
	mine = n.peers[0].replayN
	n.mu.Unlock()
	if mine != 0 {
		t.Errorf("peer count %d after the window", mine)
	}
}

// A message is good only on the connection whose challenge it carries, and
// an answer to a message that did not verify is never signed.
func TestNonceBinding(t *testing.T) {
	n, clk, rec := testNode(t, nil)
	c := n.peers[:1]
	m := signed(n.keys, Message{Type: TypeBan, From: "agent-2", TS: clk.now().Unix(), IP: "203.0.113.70", Reason: "ssh_bruteforce", TTL: 60, Nonce: newID()})
	if res, fatal, valid := n.handleMsg(c, m, newID()); res != "bad_nonce" || !fatal || valid {
		t.Errorf("other connection: %s %v %v", res, fatal, valid)
	}
	if b, _ := rec.counts(); b != 0 {
		t.Fatal("a replayed ban was applied")
	}
	bad := *m
	bad.MAC = strings.Repeat("0", 64)
	if _, _, valid := n.handleMsg(c, &bad, m.Nonce); valid {
		t.Error("a message with a bad MAC counted as authenticated")
	}
	if res, _, valid := n.handleMsg(c, m, m.Nonce); res != "ok" || !valid {
		t.Errorf("own connection: %s %v", res, valid)
	}
	// The nonce is part of the MAC.
	moved := *m
	moved.Nonce = newID()
	if n.keys.verify(&moved) {
		t.Error("nonce not under the MAC")
	}
}

type skewClock struct {
	mu   sync.Mutex
	skew time.Duration
}

func (c *skewClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return time.Now().Add(c.skew) }

// A ban a peer refuses for the clock is kept and delivered once the clock
// is right, not dropped.
func TestMeshRefusedBanKept(t *testing.T) {
	fastTimings(t)
	addrs := freePorts(t, 2)
	recB := &recorder{}
	clk := &skewClock{skew: 10 * time.Minute}
	a, err := New(Options{NodeID: "agent-1", Listen: addrs[0], Peers: addrs[1:], Key: testKey, Apply: (&recorder{}).apply, Lift: (&recorder{}).lift,
		HelloEvery: 100 * time.Millisecond, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	startNode(t, "agent-2", addrs[1], addrs[:1], testKey, recB)
	a.Ban("203.0.113.71", "ssh_bruteforce", time.Now().Add(time.Hour))
	eventually(t, "the clock refusal reported", func() bool {
		return strings.Contains(a.Status().Peers[0].LastError, "stale_clock")
	})
	if b, _ := recB.counts(); b != 0 {
		t.Fatal("applied with a skewed clock")
	}
	clk.mu.Lock()
	clk.skew = 0
	clk.mu.Unlock()
	eventually(t, "the kept ban delivered", func() bool { b, _ := recB.counts(); return b == 1 })
}

// Close returns while connections keep arriving (none is admitted after it
// swept them).
func TestCloseWithIncomingConnections(t *testing.T) {
	for range 20 {
		ports := freePorts(t, 1)
		n, err := New(Options{NodeID: "agent-1", Listen: ports[0], Peers: []string{"127.0.0.1:1"}, Key: testKey,
			Apply: (&recorder{}).apply, Lift: (&recorder{}).lift})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Start(); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c, err := net.DialTimeout("tcp", ports[0], 100*time.Millisecond); err == nil {
					defer c.Close()
				}
			}
		}()
		time.Sleep(5 * time.Millisecond)
		done := make(chan struct{})
		go func() { n.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("Close hangs")
		}
		close(stop)
	}
}
