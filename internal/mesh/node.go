package mesh

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Ban is a ban received from a peer, for Options.Apply.
type Ban struct {
	IP     string
	Reason string
	TTL    time.Duration
	Origin string // the sender's node id
	Peer   string // the configured peer it came from (host:port)
}

// Results of Options.Apply besides a refusal.
const (
	Applied       = ""
	AlreadyBanned = "already_banned"
)

// Options configure a Node. Apply and Lift are required.
type Options struct {
	NodeID           string
	Listen           string
	Peers            []string
	Key              []byte
	Accept           []string // reason patterns; empty: all
	MaxBansPerMinute int      // per peer
	MaxBans          int      // bans from peers in force at once
	MaxTTL           time.Duration
	// Apply bans an address taken from a peer through the agent's own ban
	// path: Applied, AlreadyBanned, or why it was refused (a short word).
	Apply func(Ban) string
	// Lift removes a ban taken from a peer (that peer lifted it); expires
	// is when the ban taken from it ends, so a ban made here since (longer)
	// is left alone.
	Lift func(ip string, expires time.Time)
	// OnPeerAddrs receives the peers' addresses whenever they are resolved.
	OnPeerAddrs func([]string)
	Logf        func(format string, args ...any)

	// Replaced in tests.
	Now        func() time.Time
	LookupHost func(ctx context.Context, host string) ([]string, error)
	HelloEvery time.Duration
}

// Timings.
var (
	defaultHelloEvery = 30 * time.Second
	idleTimeout       = 3 * defaultHelloEvery // inbound connection silent this long: closed
	authTimeout       = 10 * time.Second      // until the first valid message
	retryWait         = 2 * time.Second       // a ban the peer cannot take yet (its rate limit)
	ioTimeout         = 5 * time.Second
	dialTimeout       = 5 * time.Second
	resolveEvery      = 5 * time.Minute
	retryBase         = time.Second
	retryMax          = time.Minute
)

const (
	queueSize = 1024 // per peer
	// maxReplay bounds the ids remembered; past it new messages are refused
	// (the window is short and the rate per peer bounded, so it is not
	// reached by honest peers).
	maxReplay = 200000
	// maxFramesPerMinute: an inbound connection sending more is closed.
	maxFramesPerMinute = 6000
	maxSentBans        = 50000
	rejectLogEvery     = time.Minute
	// maxConnsPerAddr bounds the inbound connections from one address (more
	// when several peers share it).
	maxConnsPerAddr = 3
	// pruneEvery: the replay cache is swept at most this often.
	pruneEvery = 5 * time.Second
	// minReplayShare: each peer's share of the replay cache, at least.
	minReplayShare = 1000
	// maxAddrsPerPeer: the addresses of one peer's host name kept.
	maxAddrsPerPeer = 16
)

// msgRate is the messages a minute taken from one peer, all its
// connections together, before the replay cache: hellos and its bans, with
// room.
func msgRate(bansPerMinute int) float64 { return float64(2*bansPerMinute + 120) }

// Node is one agent's end of the mesh: a listener for its peers' messages
// and one sender per peer.
type Node struct {
	opt  Options
	keys keys

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	ln     net.Listener

	mu           sync.Mutex
	peers        []*peer
	byAddr       map[netip.Addr][]*peer
	replay       map[string]replayEntry
	lastPrune    time.Time
	received     map[string]meshBan   // address -> ban taken from a peer
	sentBans     map[string]time.Time // address -> end, bans this node sent
	inbound      map[net.Conn]*inConn
	refusedConns uint64
	refusedLog   time.Time
}

type replayEntry struct {
	at time.Time
	p  *peer
}

// inConn is an inbound connection.
type inConn struct {
	addr   netip.Addr
	since  time.Time
	authed bool // a valid message came on it
}

type meshBan struct {
	origin  string
	expires time.Time
}

type peer struct {
	name string // host:port as configured
	host string
	q    chan outMsg

	// Under Node.mu.
	addrs        []netip.Addr
	tokens       float64
	tokensAt     time.Time
	msgTokens    float64
	msgTokensAt  time.Time
	replayN      int
	nodeID       string
	connected    bool
	lastSeen     time.Time
	lastSent     time.Time
	sent         uint64
	dropped      uint64
	refusedBy    uint64
	received     uint64
	applied      uint64
	rejected     uint64
	duplicates   uint64
	lastError    string
	lastReject   string
	rejectLogged time.Time
}

type outMsg struct {
	typ     string
	id      string
	ip      string
	reason  string
	until   time.Time // ban: its end
	created time.Time
}

// New checks the options and returns a Node; Start runs it.
func New(opt Options) (*Node, error) {
	if !validName(opt.NodeID, 64) {
		return nil, fmt.Errorf("mesh: node id %q is not valid", opt.NodeID)
	}
	if len(opt.Key) < MinKeyLen {
		return nil, errors.New("mesh: key too short")
	}
	if opt.Apply == nil || opt.Lift == nil {
		return nil, errors.New("mesh: Apply and Lift are required")
	}
	if len(opt.Peers) == 0 {
		return nil, errors.New("mesh: no peers")
	}
	if opt.MaxBansPerMinute <= 0 {
		opt.MaxBansPerMinute = 60
	}
	if opt.MaxBans <= 0 {
		opt.MaxBans = 2000
	}
	if opt.MaxTTL <= 0 || opt.MaxTTL > 24*time.Hour {
		opt.MaxTTL = 24 * time.Hour
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.LookupHost == nil {
		opt.LookupHost = net.DefaultResolver.LookupHost
	}
	if opt.HelloEvery <= 0 {
		opt.HelloEvery = defaultHelloEvery
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	n := &Node{
		opt:      opt,
		keys:     deriveKeys(opt.Key),
		byAddr:   map[netip.Addr][]*peer{},
		replay:   map[string]replayEntry{},
		received: map[string]meshBan{},
		sentBans: map[string]time.Time{},
		inbound:  map[net.Conn]*inConn{},
	}
	for _, name := range opt.Peers {
		host, _, err := net.SplitHostPort(name)
		if err != nil {
			return nil, fmt.Errorf("mesh: peer %q: %w", name, err)
		}
		n.peers = append(n.peers, &peer{name: name, host: host, q: make(chan outMsg, queueSize),
			tokens: float64(opt.MaxBansPerMinute), msgTokens: msgRate(opt.MaxBansPerMinute)})
	}
	return n, nil
}

// Start listens and starts the senders. The listener failing to bind is an
// error; peers that cannot be resolved or reached are retried.
func (n *Node) Start() error {
	ln, err := net.Listen("tcp", n.opt.Listen)
	if err != nil {
		return fmt.Errorf("mesh: listen %s: %w", n.opt.Listen, err)
	}
	n.ln = ln
	n.ctx, n.cancel = context.WithCancel(context.Background())
	n.resolve(true) // addresses now; host names in resolveLoop (DNS may be down)
	n.wg.Add(2 + len(n.peers))
	go n.acceptLoop()
	go n.resolveLoop()
	for _, p := range n.peers {
		go n.runPeer(p)
	}
	n.opt.Logf("[mesh] listening on %s (node %s, key %s), %d peer(s)", ln.Addr(), n.opt.NodeID, n.keys.id, len(n.peers))
	return nil
}

// Done is closed when the node stops (after Start).
func (n *Node) Done() <-chan struct{} { return n.ctx.Done() }

// Addr is the address the node listens on (after Start).
func (n *Node) Addr() net.Addr { return n.ln.Addr() }

// Close stops the listener, the senders and the open connections.
func (n *Node) Close() {
	if n.cancel == nil {
		return
	}
	n.cancel()
	_ = n.ln.Close()
	n.mu.Lock()
	for c := range n.inbound {
		_ = c.Close()
	}
	n.mu.Unlock()
	n.wg.Wait()
}

// Forget drops a ban taken from a peer that ended here otherwise (lifted
// in the dashboard, made again by this server): the peer can no longer
// lift it.
func (n *Node) Forget(ip string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	n.mu.Lock()
	delete(n.received, addr.Unmap().String())
	n.mu.Unlock()
}

// KeyID is the mesh key's public fingerprint.
func (n *Node) KeyID() string { return n.keys.id }

// ── Sending ──────────────────────────────────────────────────────────

// Ban sends a ban made here to every peer: asynchronously, a full queue
// drops it for that peer (counted), a dead peer gets it when it is back,
// until the ban ends.
func (n *Node) Ban(ip, reason string, until time.Time) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return
	}
	addr = addr.Unmap()
	now := n.opt.Now()
	if reserved(addr) || !validName(reason, 64) || neverShared(reason) || !until.After(now) {
		return
	}
	ip = addr.String()
	n.mu.Lock()
	if len(n.sentBans) >= maxSentBans {
		for k, t := range n.sentBans {
			if !t.After(now) {
				delete(n.sentBans, k)
			}
		}
	}
	if len(n.sentBans) < maxSentBans {
		n.sentBans[ip] = until
	}
	n.mu.Unlock()
	n.enqueue(outMsg{typ: TypeBan, id: newID(), ip: ip, reason: reason, until: until, created: now})
}

// Unban sends the lifting of a ban this node sent and that is still in
// force; anything else is not sent.
func (n *Node) Unban(ip string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	ip = addr.Unmap().String()
	now := n.opt.Now()
	n.mu.Lock()
	until, ok := n.sentBans[ip]
	delete(n.sentBans, ip)
	n.mu.Unlock()
	if !ok || !until.After(now) {
		return
	}
	n.enqueue(outMsg{typ: TypeUnban, id: newID(), ip: ip, until: until, created: now})
}

func (n *Node) enqueue(m outMsg) {
	for _, p := range n.peers {
		select {
		case p.q <- m:
		default:
			n.mu.Lock()
			p.dropped++
			n.mu.Unlock()
		}
	}
}

// expired: a ban past its end, anything else older than MaxTTL.
func (m *outMsg) expired(now time.Time, maxAge time.Duration) bool {
	if m.typ == TypeBan || m.typ == TypeUnban {
		return !m.until.After(now)
	}
	return now.Sub(m.created) > maxAge
}

func (n *Node) message(om *outMsg, now time.Time, nonce string) *Message {
	m := &Message{V: protoVersion, Type: om.typ, From: n.opt.NodeID, ID: om.id, TS: now.Unix(), Hop: 1, IP: om.ip, Reason: om.reason, Nonce: nonce}
	if om.typ == TypeBan {
		m.TTL = int64(om.until.Sub(now) / time.Second)
		if m.TTL < 1 {
			m.TTL = 1
		}
	}
	n.keys.sign(m)
	return m
}

// errRefused: the peer refused the connection's messages (wrong key, clock).
var errRefused = errors.New("refused by the peer")

// errRetry: the peer cannot take the message yet (its rate limit): sent
// again after retryWait.
var errRetry = errors.New("peer busy")

func (n *Node) runPeer(p *peer) {
	defer n.wg.Done()
	var pending *outMsg
	fails := 0
	d := net.Dialer{Timeout: dialTimeout}
	for {
		if n.ctx.Err() != nil {
			return
		}
		conn, err := d.DialContext(n.ctx, "tcp", p.name)
		if err == nil {
			n.setConnected(p, true, nil)
			var progressed bool
			progressed, err = n.serve(p, conn, &pending)
			_ = conn.Close()
			if progressed {
				fails = 0
			}
		}
		if n.ctx.Err() != nil {
			n.setConnected(p, false, nil)
			return
		}
		n.setConnected(p, false, err)
		fails++
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(retryDelay(fails)):
		}
	}
}

// retryDelay doubles from retryBase up to retryMax, with up to 20% added.
func retryDelay(fails int) time.Duration {
	d := retryBase
	for i := 1; i < fails && d < retryMax; i++ {
		d *= 2
	}
	d = min(d, retryMax)
	return d + time.Duration(rand.Float64()*float64(d)/5)
}

// serve sends on one connection until it fails or the node stops; a message
// not acknowledged stays in *pending for the next connection.
func (n *Node) serve(p *peer, conn net.Conn, pending **outMsg) (progressed bool, err error) {
	r := bufio.NewReaderSize(conn, maxFrame)
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	line, err := readLine(r)
	if err != nil {
		return false, fmt.Errorf("no challenge: %w", err)
	}
	var c challenge
	if json.Unmarshal(line, &c) != nil || c.Type != typeChal || !validID(c.Nonce) {
		return false, errors.New("unexpected first line (not an InfraFence mesh peer?)")
	}
	nonce := c.Nonce
	hello := func() error {
		return n.exchange(p, conn, r, &outMsg{typ: TypeHello, id: newID(), created: n.opt.Now()}, nonce)
	}
	if err := hello(); err != nil {
		return false, err
	}
	tick := time.NewTicker(n.opt.HelloEvery)
	defer tick.Stop()
	for {
		if *pending == nil {
			select {
			case <-n.ctx.Done():
				return true, nil
			case om := <-p.q:
				*pending = &om
			case <-tick.C:
				if err := hello(); err != nil {
					return true, err
				}
				continue
			}
		}
		if (*pending).expired(n.opt.Now(), n.opt.MaxTTL) {
			*pending = nil
			continue
		}
		err := n.exchange(p, conn, r, *pending, nonce)
		if errors.Is(err, errRetry) {
			select {
			case <-n.ctx.Done():
				return true, nil
			case <-time.After(retryWait):
			}
			continue
		}
		if err == nil {
			*pending = nil // answered: not sent again
		}
		// Refused (clock, identity) or no valid answer: kept, sent again
		// on the next connection, after the backoff, until it expires.
		if err != nil {
			return true, err
		}
	}
}

// exchange sends one message and reads its ack.
func (n *Node) exchange(p *peer, conn net.Conn, r *bufio.Reader, om *outMsg, nonce string) error {
	now := n.opt.Now()
	m := n.message(om, now, nonce)
	line, err := encodeLine(m)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if _, err := conn.Write(line); err != nil {
		return err
	}
	reply, err := readLine(r)
	if err != nil {
		return fmt.Errorf("no answer: %w", err)
	}
	var a ack
	if err := json.Unmarshal(reply, &a); err != nil || a.Type != typeAck || a.ID != m.ID {
		return errors.New("unexpected answer")
	}
	if !n.keys.verifyAck(&a, nonce) {
		// Forged on the way, or the peer has another key (it signs no
		// answer to a message it cannot verify): the message is kept and
		// sent again.
		n.mu.Lock()
		p.lastError = "answer not authenticated: " + a.Res + refusalHint(a.Res)
		n.mu.Unlock()
		return errors.New("answer not authenticated (a different mesh key?)")
	}
	res := a.Res
	if !validName(res, 32) {
		res = "unknown"
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	p.lastSent = now
	switch res {
	case "rate_limited", "busy":
		return errRetry
	case "ok", "duplicate", AlreadyBanned:
		if om.typ != TypeHello {
			p.sent++
		}
		return nil
	case "bad_mac", "bad_version", "stale_clock", "self", "bad_frame":
		p.refusedBy++
		p.lastError = "refused by the peer: " + res + refusalHint(res)
		return errRefused
	default:
		// The peer refused this ban (its allow list, its limits...).
		p.refusedBy++
		if om.typ != TypeHello {
			p.lastError = "peer did not apply " + om.ip + ": " + res
		}
		return nil
	}
}

func refusalHint(res string) string {
	switch res {
	case "bad_mac":
		return " (the peers do not have the same mesh key: compare `infrafence-agent mesh status` key ids)"
	case "stale_clock":
		return " (the clocks differ by more than 2 minutes: check NTP on both)"
	case "self":
		return " (this node lists itself, or two nodes have the same node id)"
	}
	return ""
}

func (n *Node) setConnected(p *peer, on bool, err error) {
	n.mu.Lock()
	changed := p.connected != on
	p.connected = on
	if on && changed {
		// A dial error from before this connection is no longer current;
		// refusals while connected are recorded after this.
		p.lastError = ""
	}
	if err != nil && !errors.Is(err, errRefused) {
		p.lastError = err.Error()
	}
	n.mu.Unlock()
	if changed {
		if on {
			n.opt.Logf("[mesh] connected to peer %s", p.name)
		} else if err != nil {
			n.opt.Logf("[mesh] connection to peer %s lost: %v", p.name, err)
		}
	}
}

// ── Receiving ────────────────────────────────────────────────────────

func (n *Node) acceptLoop() {
	defer n.wg.Done()
	for {
		conn, err := n.ln.Accept()
		if err != nil {
			if n.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			select {
			case <-n.ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		cands, from, ok := n.peersOf(conn.RemoteAddr())
		n.mu.Lock()
		if n.ctx.Err() != nil { // Close has swept the connections
			n.mu.Unlock()
			_ = conn.Close()
			return
		}
		var evict net.Conn
		admitted := ok
		if ok {
			evict, admitted = n.makeRoomLocked(from, len(cands))
		}
		if !admitted {
			n.refusedConns++
			logIt := n.opt.Now().Sub(n.refusedLog) > rejectLogEvery
			if logIt {
				n.refusedLog = n.opt.Now()
			}
			n.mu.Unlock()
			_ = conn.Close()
			if logIt {
				why := "not a configured peer"
				if ok {
					why = "too many connections"
				}
				n.opt.Logf("[mesh] connection from %s refused: %s", conn.RemoteAddr(), why)
			}
			continue
		}
		if evict != nil {
			delete(n.inbound, evict)
		}
		n.inbound[conn] = &inConn{addr: from, since: time.Now()}
		n.mu.Unlock()
		if evict != nil {
			_ = evict.Close() // the oldest connection without a valid message
		}
		n.wg.Add(1)
		go n.handleConn(conn, cands)
	}
}

// makeRoomLocked decides whether a new connection from addr (shared by
// sharing peers) is taken: within the limits (per address: the larger of
// maxConnsPerAddr and its peers + 1; in all: 2 per peer + 4), or by
// evicting the oldest connection that never sent a valid message, from
// that address first. A connection that proved the key is never evicted.
func (n *Node) makeRoomLocked(addr netip.Addr, sharing int) (net.Conn, bool) {
	perAddr := max(maxConnsPerAddr, sharing+1)
	total := 2*len(n.peers) + 4
	same := 0
	var oldestSame, oldestAny net.Conn
	var tSame, tAny time.Time
	for c, ic := range n.inbound {
		if ic.addr == addr {
			same++
			if !ic.authed && (oldestSame == nil || ic.since.Before(tSame)) {
				oldestSame, tSame = c, ic.since
			}
		}
		if !ic.authed && (oldestAny == nil || ic.since.Before(tAny)) {
			oldestAny, tAny = c, ic.since
		}
	}
	switch {
	case same >= perAddr:
		return oldestSame, oldestSame != nil
	case len(n.inbound) >= total:
		return oldestAny, oldestAny != nil
	}
	return nil, true
}

// peersOf: the configured peers with the connection's address.
func (n *Node) peersOf(a net.Addr) ([]*peer, netip.Addr, bool) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return nil, netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return nil, netip.Addr{}, false
	}
	ip = ip.Unmap()
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.byAddr[ip]
	return c, ip, len(c) > 0
}

func (n *Node) handleConn(conn net.Conn, cands []*peer) {
	defer n.wg.Done()
	defer func() {
		n.mu.Lock()
		delete(n.inbound, conn)
		n.mu.Unlock()
		_ = conn.Close()
	}()
	// The challenge: every message on this connection must carry it under
	// its MAC.
	nonce := newID()
	out, err := encodeLine(challenge{Type: typeChal, Nonce: nonce})
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(ioTimeout))
	if _, err := conn.Write(out); err != nil {
		return
	}
	r := bufio.NewReaderSize(conn, maxFrame)
	frames, windowStart := 0, time.Now()
	authed := false
	for {
		// Until a first valid message, a short deadline: a connection
		// without the key holds no slot for long.
		wait := idleTimeout
		if !authed {
			wait = authTimeout
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		line, err := readLine(r)
		if err != nil {
			return
		}
		if time.Since(windowStart) > time.Minute {
			frames, windowStart = 0, time.Now()
		}
		if frames++; frames > maxFramesPerMinute {
			n.opt.Logf("[mesh] %s sends too many messages: connection closed", conn.RemoteAddr())
			return
		}
		var m Message
		res, fatal, valid := "bad_frame", true, false
		if json.Unmarshal(line, &m) == nil {
			res, fatal, valid = n.handleMsg(cands, &m, nonce)
		}
		if valid && !authed {
			authed = true
			n.mu.Lock()
			if ic := n.inbound[conn]; ic != nil {
				ic.authed = true
			}
			n.mu.Unlock()
		}
		id := m.ID
		if !validID(id) {
			id = ""
		}
		a := ack{Type: typeAck, ID: id, Res: res}
		if valid {
			// Never signed for a message that did not verify: a signed
			// refusal of someone else's message could be relayed to make
			// a sender drop a ban.
			n.keys.signAck(&a, nonce)
		}
		out, err := encodeLine(a)
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(ioTimeout))
		if _, err := conn.Write(out); err != nil || fatal {
			return
		}
	}
}

func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// pick: of the peers sharing an address, the one with this node id, else
// one not identified yet, else the first.
func pick(cands []*peer, from string) *peer {
	for _, p := range cands {
		if p.nodeID == from {
			return p
		}
	}
	for _, p := range cands {
		if p.nodeID == "" {
			return p
		}
	}
	return cands[0]
}

// handleMsg checks and applies one message received on a connection whose
// challenge is nonce: the ack's result, whether the connection is closed
// after it, and whether the message was authenticated (only then is the
// ack signed).
func (n *Node) handleMsg(cands []*peer, m *Message, nonce string) (res string, fatal, valid bool) {
	now := n.opt.Now()
	if m.V != protoVersion {
		return "bad_version", true, false
	}
	if !n.keys.verify(m) {
		n.mu.Lock()
		p := cands[0]
		p.rejected++
		n.noteRejectLocked(p, "bad_mac", "", now)
		n.mu.Unlock()
		return "bad_mac", true, false
	}
	if m.Nonce != nonce {
		// Signed for another connection: a replay.
		return "bad_nonce", true, false
	}
	if !validID(m.ID) || !validName(m.From, 64) {
		return "bad_frame", true, true
	}
	if m.From == n.opt.NodeID {
		return "self", true, true
	}
	skew := now.Unix() - m.TS
	if skew > int64(MaxSkew/time.Second) || -skew > int64(MaxSkew/time.Second) {
		n.mu.Lock()
		p := pick(cands, m.From)
		p.rejected++
		n.noteRejectLocked(p, "stale_clock", "", now)
		n.mu.Unlock()
		return "stale_clock", false, true
	}
	n.mu.Lock()
	p := pick(cands, m.From)
	p.nodeID, p.lastSeen = m.From, now
	if _, seen := n.replay[m.ID]; seen {
		p.duplicates++
		n.mu.Unlock()
		return "duplicate", false, true
	}
	// Bounded per peer, all its connections together, before anything is
	// remembered: one peer cannot fill the replay cache for the others.
	if !n.takeMsgTokenLocked(p, now) {
		n.mu.Unlock()
		return "busy", false, true
	}
	share := max(minReplayShare, maxReplay/len(n.peers))
	if p.replayN >= share || len(n.replay) >= maxReplay {
		n.pruneReplayLocked(now)
		if p.replayN >= share || len(n.replay) >= maxReplay {
			n.mu.Unlock()
			return "busy", false, true
		}
	}
	n.replay[m.ID] = replayEntry{at: now, p: p}
	p.replayN++
	if len(n.replay)%1024 == 0 {
		n.pruneReplayLocked(now)
	}
	n.mu.Unlock()

	if m.Hop != 1 {
		return n.reject(p, "bad_hop", m.IP, now), false, true
	}
	switch m.Type {
	case TypeHello:
		return "ok", false, true
	case TypeBan:
		return n.handleBan(p, m, now), false, true
	case TypeUnban:
		return n.handleUnban(p, m), false, true
	}
	return n.reject(p, "bad_type", "", now), false, true
}

// takeMsgTokenLocked: the per-peer message bucket, msgRate a minute.
func (n *Node) takeMsgTokenLocked(p *peer, now time.Time) bool {
	rate := msgRate(n.opt.MaxBansPerMinute)
	if !p.msgTokensAt.IsZero() {
		p.msgTokens = min(rate, p.msgTokens+now.Sub(p.msgTokensAt).Minutes()*rate)
	}
	p.msgTokensAt = now
	if p.msgTokens < 1 {
		return false
	}
	p.msgTokens--
	return true
}

// pruneReplayLocked forgets ids older than the clock window (twice, for the
// skew both ways), at most every pruneEvery.
func (n *Node) pruneReplayLocked(now time.Time) {
	if !n.lastPrune.IsZero() && now.Sub(n.lastPrune) < pruneEvery && now.After(n.lastPrune) {
		return
	}
	n.lastPrune = now
	for id, e := range n.replay {
		if now.Sub(e.at) > 2*MaxSkew+time.Minute {
			n.forgetIDLocked(id)
		}
	}
}

func (n *Node) forgetIDLocked(id string) {
	if e, ok := n.replay[id]; ok {
		delete(n.replay, id)
		e.p.replayN--
	}
}

func (n *Node) reject(p *peer, res, ip string, now time.Time) string {
	n.mu.Lock()
	p.rejected++
	n.noteRejectLocked(p, res, ip, now)
	n.mu.Unlock()
	return res
}

func (n *Node) noteRejectLocked(p *peer, res, ip string, now time.Time) {
	p.lastReject = strings.TrimSpace(res + " " + ip)
	if now.Sub(p.rejectLogged) > rejectLogEvery {
		p.rejectLogged = now
		n.opt.Logf("[mesh] from peer %s: refused %s", p.name, p.lastReject)
	}
}

func (n *Node) handleBan(p *peer, m *Message, now time.Time) string {
	addr, err := netip.ParseAddr(m.IP)
	if err != nil || addr.Zone() != "" {
		return n.reject(p, "invalid_ip", "", now)
	}
	addr = addr.Unmap()
	ip := addr.String()
	n.mu.Lock()
	p.received++
	n.mu.Unlock()
	switch {
	case reserved(addr):
		return n.reject(p, "reserved_ip", ip, now)
	case n.isPeerAddr(addr):
		return n.reject(p, "peer_ip", ip, now)
	case !validName(m.Reason, 64):
		return n.reject(p, "invalid_reason", ip, now)
	case !n.accepts(m.Reason):
		return n.reject(p, "reason_not_accepted", ip, now)
	case m.TTL <= 0:
		return n.reject(p, "invalid_ttl", ip, now)
	}
	ttl := n.opt.MaxTTL
	if m.TTL < int64(ttl/time.Second) {
		ttl = time.Duration(m.TTL) * time.Second
	}

	n.mu.Lock()
	if !n.takeTokenLocked(p, now) {
		// Sent again later: the id must not count as seen.
		n.forgetIDLocked(m.ID)
		n.noteRejectLocked(p, "rate_limited", ip, now)
		n.mu.Unlock()
		return "rate_limited"
	}
	if _, has := n.received[ip]; !has && n.activeLocked(now) >= n.opt.MaxBans {
		p.rejected++
		n.noteRejectLocked(p, "cap_reached", ip, now)
		n.mu.Unlock()
		return "cap_reached"
	}
	n.mu.Unlock()

	res := n.opt.Apply(Ban{IP: ip, Reason: m.Reason, TTL: ttl, Origin: m.From, Peer: p.name})
	switch res {
	case Applied:
		n.mu.Lock()
		p.applied++
		n.received[ip] = meshBan{origin: m.From, expires: now.Add(ttl)}
		n.mu.Unlock()
		return "ok"
	case AlreadyBanned:
		return AlreadyBanned
	}
	if !validName(res, 32) {
		res = "refused"
	}
	return n.reject(p, res, ip, now)
}

func (n *Node) handleUnban(p *peer, m *Message) string {
	addr, err := netip.ParseAddr(m.IP)
	if err != nil || addr.Zone() != "" {
		return n.reject(p, "invalid_ip", "", n.opt.Now())
	}
	ip := addr.Unmap().String()
	n.mu.Lock()
	b, ok := n.received[ip]
	if !ok || b.origin != m.From || !b.expires.After(n.opt.Now()) {
		n.mu.Unlock()
		return "not_mesh_ban" // never lifts a ban this node made or got elsewhere
	}
	delete(n.received, ip)
	n.mu.Unlock()
	n.opt.Lift(ip, b.expires)
	n.opt.Logf("[mesh] %s lifted: peer %s (node %s) lifted it", ip, p.name, m.From)
	return "ok"
}

// takeTokenLocked: the per-peer token bucket, MaxBansPerMinute a minute.
func (n *Node) takeTokenLocked(p *peer, now time.Time) bool {
	rate := float64(n.opt.MaxBansPerMinute)
	if !p.tokensAt.IsZero() {
		p.tokens = min(rate, p.tokens+now.Sub(p.tokensAt).Minutes()*rate)
	}
	p.tokensAt = now
	if p.tokens < 1 {
		return false
	}
	p.tokens--
	return true
}

// activeLocked counts the bans from peers still in force (expired ones are
// forgotten).
func (n *Node) activeLocked(now time.Time) int {
	for ip, b := range n.received {
		if !b.expires.After(now) {
			delete(n.received, ip)
		}
	}
	return len(n.received)
}

func (n *Node) accepts(reason string) bool {
	if neverShared(reason) {
		return false
	}
	if len(n.opt.Accept) == 0 {
		return true
	}
	for _, pat := range n.opt.Accept {
		if ok, _ := path.Match(pat, reason); ok {
			return true
		}
	}
	return false
}

// neverShared: reasons that are this server's own policy, not an attack
// (country blocks).
func neverShared(reason string) bool {
	return strings.HasPrefix(reason, "geoblock_")
}

// reserved: addresses a peer's ban never applies to: loopback, private,
// link-local, multicast, unspecified and shared (100.64.0.0/10).
func reserved(a netip.Addr) bool {
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1]&0xc0 == 64 || b[0] == 0 || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return true
		}
	}
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast()
}

func (n *Node) isPeerAddr(a netip.Addr) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.byAddr[a]) > 0
}

// ── Peer addresses ───────────────────────────────────────────────────

func (n *Node) resolveLoop() {
	defer n.wg.Done()
	n.resolve(false)
	t := time.NewTicker(resolveEvery)
	defer t.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
			n.resolve(false)
		}
	}
}

// resolve looks the peers' hosts up (literalsOnly: only the peers given as
// addresses); one that fails keeps its last addresses.
func (n *Node) resolve(literalsOnly bool) {
	type res struct {
		p     *peer
		addrs []netip.Addr
	}
	var got []res
	for _, p := range n.peers {
		if a, err := netip.ParseAddr(p.host); err == nil {
			got = append(got, res{p, []netip.Addr{a.Unmap()}})
			continue
		}
		if literalsOnly {
			continue
		}
		ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
		hosts, err := n.opt.LookupHost(ctx, p.host)
		cancel()
		if err != nil {
			n.mu.Lock()
			p.lastError = "resolve: " + err.Error()
			n.mu.Unlock()
			continue
		}
		var addrs []netip.Addr
		for _, h := range hosts {
			if a, err := netip.ParseAddr(h); err == nil && len(addrs) < maxAddrsPerPeer {
				addrs = append(addrs, a.Unmap())
			}
		}
		got = append(got, res{p, addrs})
	}
	n.mu.Lock()
	for _, r := range got {
		r.p.addrs = r.addrs
	}
	n.byAddr = map[netip.Addr][]*peer{}
	var all []string
	for _, p := range n.peers {
		for _, a := range p.addrs {
			if len(n.byAddr[a]) == 0 {
				all = append(all, a.String())
			}
			n.byAddr[a] = append(n.byAddr[a], p)
		}
	}
	n.mu.Unlock()
	if n.opt.OnPeerAddrs != nil && len(all) > 0 {
		n.opt.OnPeerAddrs(all)
	}
}

// ── Status ───────────────────────────────────────────────────────────

// Status is the mesh part of the local status (status.json).
type Status struct {
	Enabled            bool   `json:"enabled"`
	NodeID             string `json:"node_id"`
	Listen             string `json:"listen"`
	KeyID              string `json:"key_id"`
	ActiveBans         int    `json:"active_bans"`
	RefusedConnections uint64 `json:"refused_connections,omitempty"`
	Error              string `json:"error,omitempty"`
	// LicenceWarning: the licence the mesh started with expires soon, has
	// expired or is no longer valid; LicenceProblem when it is no longer
	// valid (not only soon). Filled in by the agent: the mesh keeps
	// running either way.
	LicenceWarning string       `json:"licence_warning,omitempty"`
	LicenceProblem bool         `json:"licence_problem,omitempty"`
	Peers          []PeerStatus `json:"peers,omitempty"`
}

// PeerStatus is one peer: what was sent to it and taken from it.
type PeerStatus struct {
	Peer      string     `json:"peer"`
	NodeID    string     `json:"node_id,omitempty"`
	Addresses []string   `json:"addresses,omitempty"`
	Connected bool       `json:"connected"`
	LastSeen  *time.Time `json:"last_seen,omitempty"` // last valid message from it
	LastSent  *time.Time `json:"last_sent,omitempty"` // last message it acknowledged
	Sent      uint64     `json:"sent"`
	Queued    int        `json:"queued"`
	Dropped   uint64     `json:"dropped,omitempty"`
	RefusedBy uint64     `json:"refused_by_peer,omitempty"`
	Received  uint64     `json:"received"`
	Applied   uint64     `json:"applied"`
	Rejected  uint64     `json:"rejected"`
	Dupes     uint64     `json:"duplicates,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	// LastReject: the last message from it not applied, and why.
	LastReject string `json:"last_reject,omitempty"`
}

func tp(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// Status returns the node's status now.
func (n *Node) Status() Status {
	now := n.opt.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	st := Status{Enabled: true, NodeID: n.opt.NodeID, Listen: n.opt.Listen, KeyID: n.keys.id,
		ActiveBans: n.activeLocked(now), RefusedConnections: n.refusedConns}
	if n.ln != nil {
		st.Listen = n.ln.Addr().String()
	}
	for _, p := range n.peers {
		ps := PeerStatus{Peer: p.name, NodeID: p.nodeID, Connected: p.connected, LastSeen: tp(p.lastSeen),
			LastSent: tp(p.lastSent), Sent: p.sent, Queued: len(p.q), Dropped: p.dropped, RefusedBy: p.refusedBy,
			Received: p.received, Applied: p.applied, Rejected: p.rejected, Dupes: p.duplicates,
			LastError: p.lastError, LastReject: p.lastReject}
		for _, a := range p.addrs {
			ps.Addresses = append(ps.Addresses, a.String())
		}
		sort.Strings(ps.Addresses)
		st.Peers = append(st.Peers, ps)
	}
	return st
}
