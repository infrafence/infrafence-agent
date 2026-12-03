package monitor

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// TCP states of /proc/net/tcp (include/net/tcp_states.h).
const (
	TCPEstablished = 0x01
	TCPSynSent     = 0x02 // our own connection attempt, not a client's
	TCPSynRecv     = 0x03
	TCPTimeWait    = 0x06
	TCPListen      = 0x0A
)

type TCPConn struct {
	LocalIP    net.IP
	RemoteIP   net.IP
	LocalPort  uint16
	RemotePort uint16
	State      uint8
}

// UDPFlow is a UDP socket entry from /proc/net/udp. UDP is connectionless,
// so State reflects the kernel's internal socket state rather than a real
// connection — kept for completeness but not meaningful the way TCP's is.
type UDPFlow struct {
	LocalIP    net.IP
	RemoteIP   net.IP
	LocalPort  uint16
	RemotePort uint16
	State      uint8
	UID        uint32 // owner of the socket
	Inode      uint64 // socket inode, to find the owning process
}

// procNetEntry is the shared row shape of /proc/net/tcp and /proc/net/udp —
// both kernel files use the identical "sl local_address rem_address st ..."
// column layout, only the socket semantics differ.
type procNetEntry struct {
	LocalIP    net.IP
	RemoteIP   net.IP
	LocalPort  uint16
	RemotePort uint16
	State      uint8
	UID        uint32
	Inode      uint64
}

// parseProcNet parses a /proc/net/{tcp,udp}-formatted file at path.
func parseProcNet(path string) ([]procNetEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	lines := strings.Split(string(data), "\n")
	var entries []procNetEntry

	for i, line := range lines {
		if i == 0 {
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		localIP, localPort, err := parseHexAddr(fields[1])
		if err != nil {
			continue
		}

		remoteIP, remotePort, err := parseHexAddr(fields[2])
		if err != nil {
			continue
		}

		state, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			continue
		}

		e := procNetEntry{
			LocalIP:    localIP,
			RemoteIP:   remoteIP,
			LocalPort:  localPort,
			RemotePort: remotePort,
			State:      uint8(state),
		}
		// "sl local rem st tx:rx tr:when retrnsmt uid timeout inode ..."
		if len(fields) >= 10 {
			if uid, err := strconv.ParseUint(fields[7], 10, 32); err == nil {
				e.UID = uint32(uid)
			}
			if ino, err := strconv.ParseUint(fields[9], 10, 64); err == nil {
				e.Inode = ino
			}
		}
		entries = append(entries, e)
	}

	return entries, nil
}

// ParseProcNetTCP reads active TCP connections from /proc/net/tcp.
func ParseProcNetTCP() ([]TCPConn, error) {
	entries, err := parseProcNet("/proc/net/tcp")
	if err != nil {
		return nil, err
	}

	conns := make([]TCPConn, 0, len(entries))
	for _, e := range entries {
		conns = append(conns, TCPConn{
			LocalIP:    e.LocalIP,
			RemoteIP:   e.RemoteIP,
			LocalPort:  e.LocalPort,
			RemotePort: e.RemotePort,
			State:      e.State,
		})
	}
	return conns, nil
}

// procNetTCPPaths are read by InboundTCP; replaced in tests.
var procNetTCPPaths = []string{"/proc/net/tcp", "/proc/net/tcp6"}

// InboundTCP returns the IPv4 and IPv6 TCP connections clients made to this
// host: those whose local port is one the host listens on. A connection
// the host (or any local user) opens to another server is left out, so a
// local user can't make a remote address look like a scanner or a flood
// by connecting to it.
func InboundTCP() ([]TCPConn, error) {
	var all []procNetEntry
	for i, path := range procNetTCPPaths {
		entries, err := parseProcNet(path)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			continue // no IPv6
		}
		all = append(all, entries...)
	}
	listening := map[uint16]bool{}
	for _, e := range all {
		if e.State == TCPListen {
			listening[e.LocalPort] = true
		}
	}
	var conns []TCPConn
	for _, e := range all {
		if e.State == TCPListen || !listening[e.LocalPort] {
			continue
		}
		conns = append(conns, TCPConn{
			LocalIP: e.LocalIP, RemoteIP: e.RemoteIP,
			LocalPort: e.LocalPort, RemotePort: e.RemotePort, State: e.State,
		})
	}
	return conns, nil
}

// ParseProcNetUDP reads UDP socket entries from /proc/net/udp.
func ParseProcNetUDP() ([]UDPFlow, error) {
	entries, err := parseProcNet("/proc/net/udp")
	if err != nil {
		return nil, err
	}

	flows := make([]UDPFlow, 0, len(entries))
	for _, e := range entries {
		flows = append(flows, UDPFlow{
			LocalIP:    e.LocalIP,
			RemoteIP:   e.RemoteIP,
			LocalPort:  e.LocalPort,
			RemotePort: e.RemotePort,
			State:      e.State,
			UID:        e.UID,
			Inode:      e.Inode,
		})
	}
	return flows, nil
}

func parseHexAddr(s string) (net.IP, uint16, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return nil, 0, fmt.Errorf("invalid addr: %s", s)
	}

	ipHex := parts[0]
	if len(ipHex) != 8 && len(ipHex) != 32 {
		return nil, 0, fmt.Errorf("invalid ip hex: %s", ipHex)
	}

	ipBytes, err := hex.DecodeString(ipHex)
	if err != nil {
		return nil, 0, err
	}

	// /proc/net/tcp uses little-endian for IPv4; /proc/net/tcp6 four
	// little-endian 32-bit words.
	var ip net.IP
	if len(ipBytes) == 4 {
		ip = net.IPv4(ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0])
	} else {
		ip = make(net.IP, 16)
		for w := 0; w < 4; w++ {
			for i := 0; i < 4; i++ {
				ip[w*4+i] = ipBytes[w*4+3-i]
			}
		}
	}

	port, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return nil, 0, err
	}

	return ip, uint16(port), nil
}

func IsPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4[0] == 10 {
		return true
	}
	if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	return false
}
