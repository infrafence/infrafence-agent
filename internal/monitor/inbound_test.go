package monitor

import (
	"os"
	"path/filepath"
	"testing"
)

// Only connections to a port the host listens on are a client's; the
// host's own attempts (SYN_SENT, state 02) to another server are not.
func TestInboundTCP(t *testing.T) {
	dir := t.TempDir()
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100000A:0016 076433C6:D431 03 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0100000A:A000 096433C6:0050 02 00000000:00000000 00:00000000 00000000  1000        0 3 1 0000000000000000 20 4 30 10 -1
   3: 0100000A:A001 096433C6:0051 01 00000000:00000000 00:00000000 00000000  1000        0 4 1 0000000000000000 20 4 30 10 -1
`
	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100000A:01BB 0000000000000000FFFF00000A6433C6:C350 01 00000000:00000000 00:00000000 00000000     0        0 6 1 0000000000000000 20 4 30 10 -1
`
	_ = os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcp), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tcp6"), []byte(tcp6), 0o644)
	old := procNetTCPPaths
	procNetTCPPaths = []string{filepath.Join(dir, "tcp"), filepath.Join(dir, "tcp6")}
	t.Cleanup(func() { procNetTCPPaths = old })

	conns, err := InboundTCP()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint8{}
	for _, c := range conns {
		got[c.RemoteIP.String()] = c.State
	}
	if len(got) != 2 || got["198.51.100.7"] != TCPSynRecv || got["198.51.100.10"] != TCPEstablished {
		t.Fatalf("got %v", got)
	}
}
