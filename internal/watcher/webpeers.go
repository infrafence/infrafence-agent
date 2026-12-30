package watcher

import (
	"encoding/binary"
	"log"
	"net"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/monitor"
)

// On a Plesk server nginx passes requests to Apache on 127.0.0.1, and Apache
// takes the client's address from X-Forwarded-For for anything that comes
// from there (mod_remoteip, RemoteIPInternalProxy 127.0.0.1). A site's own
// PHP can open the same connection and write any address in the log. A line
// of such a log (LogPathInfo.PeerCheck) may ban only an address that has, or
// had moments ago, a TCP connection to the web server, which a site user can't
// make up. What remains: a user who can read /proc/net/tcp could still name
// somebody who is connected at that very moment.

const (
	// webPeerWindow: how long after its connection closed an address still
	// counts as connected. Only the time a request takes to reach the log
	// and be read: the longer, the more visitors a forged line could name.
	webPeerWindow = 30 * time.Second
	// webPeerScanEvery bounds how often the open connections are read.
	webPeerScanEvery = 250 * time.Millisecond
	maxWebPeers      = 100000
)

// webPeerSet holds the addresses connected to ports 80 and 443. No site user
// can hold these ports, nor connect out from them.
type webPeerSet struct {
	mu       sync.Mutex // never held while the connections are read
	seen     map[string]time.Time
	lastScan time.Time
	watching bool // the connections that end are followed
	started  sync.Once
	// open returns the open connections; watch calls fn with the address of
	// each connection that ends, until it fails (variables for the tests).
	open  func() ([]monitor.TCPConn, error)
	watch func(fn func(net.IP)) error
}

var webPeers = &webPeerSet{open: monitor.InboundTCP, watch: watchClosedWebPeers}

func webPort(p uint16) bool { return p == 80 || p == 443 }

// start follows the connections that end, in the background.
func (s *webPeerSet) start() {
	s.started.Do(func() {
		s.mu.Lock()
		s.watching = true
		s.mu.Unlock()
		go func() {
			err := s.watch(func(ip net.IP) {
				s.mu.Lock()
				s.addLocked(ip, time.Now())
				s.mu.Unlock()
			})
			s.mu.Lock()
			s.watching = false
			s.mu.Unlock()
			// The open connections are still read: fewer bans, never a wrong one.
			log.Printf("[webwatcher] closed connections can't be followed (%v): requests over very short connections raise events, not bans", err)
		}()
	})
}

func (s *webPeerSet) addLocked(ip net.IP, now time.Time) {
	if s.seen == nil {
		s.seen = make(map[string]time.Time)
	}
	key := ip.String()
	if _, ok := s.seen[key]; !ok && len(s.seen) >= maxWebPeers {
		for k, t := range s.seen {
			if now.Sub(t) > webPeerWindow {
				delete(s.seen, k)
			}
		}
		if len(s.seen) >= maxWebPeers {
			return
		}
	}
	s.seen[key] = now
}

// connected reports whether ip (in its canonical form) is connected to the
// web server, or was within webPeerWindow.
func (s *webPeerSet) connected(ip string) bool {
	s.start()
	now := time.Now()
	s.mu.Lock()
	ok, scan := s.recentLocked(ip, now), now.Sub(s.lastScan) >= webPeerScanEvery
	if ok || !scan {
		s.mu.Unlock()
		return ok
	}
	s.lastScan = now
	s.mu.Unlock()

	conns, err := s.open()
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now = time.Now()
	for _, c := range conns {
		// Not half-open ones: the source of a lone SYN can be forged. Not
		// those in TIME_WAIT (a minute) when their end was seen as it came.
		if webPort(c.LocalPort) && c.State != monitor.TCPSynRecv && !(s.watching && c.State == monitor.TCPTimeWait) {
			s.addLocked(c.RemoteIP, now)
		}
	}
	return s.recentLocked(ip, now)
}

func (s *webPeerSet) recentLocked(ip string, now time.Time) bool {
	t, ok := s.seen[ip]
	return ok && now.Sub(t) <= webPeerWindow
}

// WebClientUnproven reports whether ip, the client of a request in Apache's
// logs, may have been made up by a site user: on a Plesk server, a public
// address that is not connected to the web server.
func WebClientUnproven(ip string) bool {
	ip = normIP(ip)
	return ip != "" && pleskAdminUID() >= 0 && !isPrivateIP(ip) && !webPeers.connected(ip)
}

// closedWebPeers calls fn with the remote address of each connection to a web
// port in b, the netlink messages of one read from the kernel's "socket
// destroyed" groups (struct nlmsghdr, then struct inet_diag_msg).
func closedWebPeers(b []byte, fn func(net.IP)) {
	const (
		header    = 16
		diagMsg   = 72
		byFamily  = 20 // SOCK_DIAG_BY_FAMILY
		afInet    = 2
		afInet6   = 10
		localPort = 4
		remPort   = 6
		remAddr   = 24
	)
	for len(b) >= header {
		n := int(binary.NativeEndian.Uint32(b))
		if n < header || n > len(b) {
			return
		}
		if m := b[header:n]; binary.NativeEndian.Uint16(b[4:]) == byFamily && len(m) >= diagMsg &&
			webPort(binary.BigEndian.Uint16(m[localPort:])) && binary.BigEndian.Uint16(m[remPort:]) != 0 {
			switch m[0] {
			case afInet:
				fn(append(net.IP(nil), m[remAddr:remAddr+4]...))
			case afInet6:
				fn(append(net.IP(nil), m[remAddr:remAddr+16]...))
			}
		}
		b = b[min((n+3)&^3, len(b)):]
	}
}
