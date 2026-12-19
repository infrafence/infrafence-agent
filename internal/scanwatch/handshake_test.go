package scanwatch

import (
	"net/netip"
	"testing"
	"time"
)

// handshakeServer: SSH, web (443 on IPv4, 80 on IPv6) and SMTP listening,
// with the connections of client given.
func handshakeServer(t *testing.T, v4, v6 []sock) string {
	t.Helper()
	root := t.TempDir()
	writeTable(t, root, "tcp", append([]sock{
		{procV4("0.0.0.0", 22), procV4("0.0.0.0", 0), tcpListen},
		{procV4("0.0.0.0", 25), procV4("0.0.0.0", 0), tcpListen},
		{procV4("0.0.0.0", 443), procV4("0.0.0.0", 0), tcpListen},
	}, v4...))
	writeTable(t, root, "tcp6", append([]sock{{procV6("::", 80), procV6("::", 0), tcpListen}}, v6...))
	return root
}

func closedPorts(n int) []uint16 {
	var out []uint16
	for p := 0; p < n; p++ {
		out = append(out, uint16(1000+p))
	}
	return out
}

// A scan from forged addresses has no completed connection: its source is
// unverified, and never banned.
func TestScanWithoutHandshakeIsUnverified(t *testing.T) {
	// The client's SYNs to open ports were answered, never completed
	// (SYN_RECV, NEW_SYN_RECV); the server's own connection to the client
	// (from an ephemeral port) is outgoing.
	root := handshakeServer(t, []sock{
		{procV4(server, 22), procV4(client, 40001), tcpSynRecv},
		{procV4(server, 443), procV4(client, 40002), tcpNewSynRecv},
		{procV4(server, 45000), procV4(client, 443), 0x01},
	}, nil)
	l := NewLocal(root)
	start := time.Now()
	got := session(l, client, closedPorts(Threshold), start)
	if len(got) != 1 {
		t.Fatalf("scan not reported: %+v", got)
	}
	n := l.HandshakePorts(netip.MustParseAddr(client), start.Add(time.Minute))
	s := got[0]
	s.HandshakePorts = n
	if n != 0 || s.Verified() || s.Details()["handshake_ports"] != "0" {
		t.Fatalf("handshakes %d, verified %v, details %v", n, s.Verified(), s.Details())
	}
}

// An address with completed connections to enough open ports (IPv4 and
// IPv4-mapped IPv6 alike, open or closing) is verified; to fewer, not.
func TestScanWithHandshakesIsVerified(t *testing.T) {
	root := handshakeServer(t, []sock{
		{procV4(server, 22), procV4(client, 40001), 0x01},  // established
		{procV4(server, 443), procV4(client, 40002), 0x08}, // CLOSE_WAIT
	}, []sock{
		{procV6("::ffff:"+server, 80), procV6("::ffff:"+client, 40003), 0x06}, // TIME_WAIT
	})
	l := NewLocal(root)
	start := time.Now()
	session(l, client, closedPorts(Threshold), start)
	addr := netip.MustParseAddr(client)
	if n := l.HandshakePorts(addr, start.Add(2*time.Minute)); n != 3 {
		t.Fatalf("handshake ports %d, want 3", n)
	}
	if !(Scan{Scope: "address", HandshakePorts: 3}).Verified() || (Scan{Scope: "address", HandshakePorts: 2}).Verified() ||
		(Scan{Scope: "network", HandshakePorts: 9}).Verified() {
		t.Fatal("Verified")
	}
	// Forgotten after the window.
	l.PruneHandshakes(start.Add(Window + 2*time.Minute))
	if n := l.HandshakePorts(addr, start.Add(Window+2*time.Minute)); n != 0 {
		t.Fatalf("after the window: %d", n)
	}
}
