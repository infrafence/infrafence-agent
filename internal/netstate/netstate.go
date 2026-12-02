// Package netstate reads what the host's network looks like right now:
// listening TCP ports, established connections, the ports sshd uses and the
// ports web servers listen on. Read only; used to refuse firewall changes
// that would cut the owner off or take a site down.
package netstate

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/monitor"
)

const (
	stateEstablished = 0x01
	stateListen      = 0x0A
)

// Conn is one TCP socket from /proc/net/tcp{,6}.
type Conn struct {
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
	State      int
	Inode      uint64
}

// procRoot is replaced in tests.
var procRoot = "/proc"

// Sockets returns every IPv4 and IPv6 TCP socket of the host.
func Sockets() []Conn {
	var out []Conn
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		data, err := os.ReadFile(procRoot + "/" + f)
		if err != nil {
			continue
		}
		out = append(out, parseProcNet(string(data))...)
	}
	return out
}

func parseProcNet(data string) []Conn {
	var out []Conn
	for i, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 {
			continue
		}
		lip, lport, ok1 := parseAddr(f[1])
		rip, rport, ok2 := parseAddr(f[2])
		st, err := strconv.ParseUint(f[3], 16, 8)
		if !ok1 || !ok2 || err != nil {
			continue
		}
		var inode uint64
		if len(f) > 9 {
			inode, _ = strconv.ParseUint(f[9], 10, 64)
		}
		out = append(out, Conn{LocalIP: lip, LocalPort: lport, RemoteIP: rip, RemotePort: rport, State: int(st), Inode: inode})
	}
	return out
}

// parseAddr decodes "0100007F:0050": the address is stored as 32-bit words
// in host byte order (little endian on every platform the agent ships for).
func parseAddr(s string) (net.IP, int, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0, false
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip, int(p), true
}

// IsPublic reports whether ip is a routable public address (IPv4-mapped
// IPv6 is read as IPv4).
func IsPublic(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// Shared address space (carrier-grade NAT) and "this network".
		if v4[0] == 100 && v4[1]&0xC0 == 64 || v4[0] == 0 {
			return false
		}
	}
	return true
}

// Listening reports whether anything listens on TCP port.
func Listening(port int) bool {
	for _, c := range Sockets() {
		if c.State == stateListen && c.LocalPort == port {
			return true
		}
	}
	return false
}

// PublicInbound returns the public addresses with an established connection
// to port: to a port the host listens on (/proc/net/tcp), or tracked by
// conntrack with port as the original destination, which also covers a
// published container port (Docker DNAT, no listener on the host).
func PublicInbound(port int) []string {
	out := publicInbound(Sockets(), port)
	seen := map[string]bool{}
	for _, ip := range out {
		seen[ip] = true
	}
	for _, ip := range conntrackInbound(port) {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

// InboundClients is PublicInbound for several ports at once, for sampling
// the clients of a service: for each port, the public addresses connected
// to it, read once from the socket table and the conntrack table. A
// connection closing or just closed counts too (CLOSE_WAIT, LAST_ACK,
// TIME_WAIT...), so a client that queries for a second and leaves is still
// seen by a sample a minute apart. The conntrack table is
// /proc/net/nf_conntrack (no process started); withTool also runs
// `conntrack -L` when that file does not exist (timeout of 10 s). Either is
// read line by line, keeping only the lines for these ports, at most
// maxConntrackLines lines. conns has, per port, the established connections
// alone, as the client's "address:port" (JoinHostPort), so a caller can
// tell how long a connection has been open.
func InboundClients(ports []int, withTool bool) (clients, conns map[int][]string) {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	var ct, ctConns map[int][]string
	if r, done := conntrackReader(withTool); r != nil {
		ct, ctConns = parseConntrackClients(r, want, localAddrs())
		done()
	}
	return inboundClients(Sockets(), ports, ct, ctConns)
}

// Socket and conntrack states of a connection to a service: established, or
// closing / just closed.
var clientSockStates = map[int]bool{0x01: true, 0x04: true, 0x05: true, 0x06: true, 0x07: true, 0x08: true, 0x09: true, 0x0B: true}
var clientCTStates = map[string]bool{"ESTABLISHED": true, "FIN_WAIT": true, "CLOSE_WAIT": true, "LAST_ACK": true, "TIME_WAIT": true, "CLOSE": true}

func inboundClients(socks []Conn, ports []int, ct, ctConns map[int][]string) (map[int][]string, map[int][]string) {
	listening := map[int]bool{}
	for _, c := range socks {
		if c.State == stateListen {
			listening[c.LocalPort] = true
		}
	}
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	set := map[int]map[string]bool{}
	connSet := map[int]map[string]bool{}
	add := func(set map[int]map[string]bool, p int, v string) {
		if set[p] == nil {
			set[p] = map[string]bool{}
		}
		set[p][v] = true
	}
	for _, c := range socks {
		if want[c.LocalPort] && listening[c.LocalPort] && clientSockStates[c.State] && IsPublic(c.RemoteIP) {
			add(set, c.LocalPort, c.RemoteIP.String())
			if c.State == stateEstablished {
				add(connSet, c.LocalPort, net.JoinHostPort(c.RemoteIP.String(), strconv.Itoa(c.RemotePort)))
			}
		}
	}
	for p, ips := range ct {
		if want[p] {
			for _, ip := range ips {
				add(set, p, ip)
			}
		}
	}
	for p, keys := range ctConns {
		if want[p] {
			for _, k := range keys {
				add(connSet, p, k)
			}
		}
	}
	flat := func(set map[int]map[string]bool) map[int][]string {
		out := map[int][]string{}
		for p, vs := range set {
			for v := range vs {
				out[p] = append(out[p], v)
			}
			sort.Strings(out[p])
		}
		return out
	}
	return flat(set), flat(connSet)
}

// maxConntrackLines bounds what InboundClients reads of the conntrack table.
const maxConntrackLines = 1 << 20

// conntrackReader is replaced in tests: the conntrack table as a stream,
// and what to call when done with it (nil without one).
var conntrackReader = func(withTool bool) (io.Reader, func()) {
	if f, err := os.Open(procRoot + "/net/nf_conntrack"); err == nil {
		return f, func() { f.Close() }
	}
	if !withTool {
		return nil, nil
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cmd := exec.CommandContext(ctx, "conntrack", "-L", "-p", "tcp")
	stdout, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		return nil, nil
	}
	return stdout, func() {
		_, _ = io.Copy(io.Discard, stdout) // let it finish (the context bounds it)
		_ = cmd.Wait()
		cancel()
	}
}

// parseConntrackClients reads a conntrack table line by line: the public
// sources of TCP flows (established or closing) whose original destination
// port is one of ports. Flows the host started itself are not inbound.
// conns: the established flows, as the source's "address:port".
func parseConntrackClients(r io.Reader, ports map[int]bool, local map[string]bool) (out, conns map[int][]string) {
	out = map[int][]string{}
	conns = map[int][]string{}
	seen := map[int]map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for n := 0; n < maxConntrackLines && sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		state, isTCP, established := false, false, false
		var src, sport, dport string
		for _, w := range f {
			switch {
			case w == "tcp":
				isTCP = true
			case clientCTStates[w]:
				state = true
				established = established || w == "ESTABLISHED"
			case strings.HasPrefix(w, "src=") && src == "":
				src = w[4:]
			case strings.HasPrefix(w, "sport=") && sport == "":
				sport = w[6:]
			case strings.HasPrefix(w, "dport=") && dport == "":
				dport = w[6:]
			}
		}
		if !state || !isTCP {
			continue
		}
		p, err := strconv.Atoi(dport)
		if err != nil || !ports[p] {
			continue
		}
		ip := net.ParseIP(src)
		if ip == nil || !IsPublic(ip) || local[ip.String()] {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if seen[p] == nil {
			seen[p] = map[string]bool{}
		}
		if !seen[p][ip.String()] {
			seen[p][ip.String()] = true
			out[p] = append(out[p], ip.String())
		}
		if _, err := strconv.Atoi(sport); established && err == nil {
			conns[p] = append(conns[p], net.JoinHostPort(ip.String(), sport))
		}
	}
	return out, conns
}

// conntrackTable is replaced in tests: the established TCP entries as
// /proc/net/nf_conntrack or `conntrack -L` prints them ("" when neither is
// available).
var conntrackTable = func() string {
	if b, err := os.ReadFile(procRoot + "/net/nf_conntrack"); err == nil {
		return string(b)
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "conntrack", "-L", "-p", "tcp", "--state", "ESTABLISHED").Output()
	return string(out)
}

// conntrackInbound returns the public sources of established TCP flows whose
// original destination port is port. Flows the host started itself (source
// is one of its addresses) are not inbound.
func conntrackInbound(port int) []string {
	return parseConntrackInbound(conntrackTable(), port, localAddrs())
}

func parseConntrackInbound(table string, port int, local map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		established := false
		var src, dport string
		for _, w := range f {
			switch {
			case w == "ESTABLISHED":
				established = true
			case strings.HasPrefix(w, "src=") && src == "":
				src = w[4:]
			case strings.HasPrefix(w, "dport=") && dport == "":
				dport = w[6:]
			}
		}
		if !established || !containsField(f, "tcp") || dport != strconv.Itoa(port) {
			continue
		}
		ip := net.ParseIP(src)
		if ip == nil || !IsPublic(ip) || local[ip.String()] || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		out = append(out, ip.String())
	}
	return out
}

func containsField(f []string, v string) bool {
	for _, x := range f {
		if x == v {
			return true
		}
	}
	return false
}

// localAddrs is replaced in tests.
var localAddrs = func() map[string]bool {
	out := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out[n.IP.String()] = true
		}
	}
	return out
}

// ListensPublicIPv6 reports whether something listens on TCP port on an
// IPv6 address other than loopback ([::] included).
func ListensPublicIPv6(port int) bool {
	for _, c := range Sockets() {
		if c.State == stateListen && c.LocalPort == port && len(c.LocalIP) == net.IPv6len &&
			c.LocalIP.To4() == nil && !c.LocalIP.IsLoopback() {
			return true
		}
	}
	return false
}

// HasPublicIPv6 reports whether an interface of this host has a public IPv6
// address. Without one nothing reaches the host over IPv6 from the
// internet, whatever listens on [::].
func HasPublicIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // unknown: assume it has one
	}
	return hasPublicIPv6(addrs)
}

func hasPublicIPv6(addrs []net.Addr) bool {
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if ok && n.IP.To4() == nil && len(n.IP) == net.IPv6len && IsPublic(n.IP) {
			return true
		}
	}
	return false
}

func publicInbound(socks []Conn, port int) []string {
	listening := false
	for _, c := range socks {
		if c.State == stateListen && c.LocalPort == port {
			listening = true
			break
		}
	}
	if !listening {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range socks {
		if c.State == stateEstablished && c.LocalPort == port && IsPublic(c.RemoteIP) && !seen[c.RemoteIP.String()] {
			seen[c.RemoteIP.String()] = true
			out = append(out, c.RemoteIP.String())
		}
	}
	sort.Strings(out)
	return out
}

var (
	sshMu      sync.Mutex
	sshPorts   []int
	sshChecked time.Time
)

// sshdT is replaced in tests.
var sshdT = func() string {
	for _, bin := range []string{"sshd", "/usr/sbin/sshd"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, bin, "-T").Output()
		cancel()
		if err == nil && len(out) > 0 {
			return string(out)
		}
	}
	return ""
}

// listeners is replaced in tests.
var listeners = monitor.DetectListeningServices

// SSHPorts returns every port sshd uses: each "port" line of `sshd -T`, any
// port an sshd process listens on, the Listen addresses of the ssh.socket /
// sshd.socket units (socket activation: sshd itself does not listen), and the
// local port of every SSH session open right now (the sockets of sshd
// processes, and SSH_CONNECTION in the environment of the session's
// processes). When none can be read it returns 22, so callers never treat
// the default SSH port as free. Cached for a minute (sshd -T is a process
// start).
func SSHPorts() []int {
	sshMu.Lock()
	defer sshMu.Unlock()
	if sshPorts != nil && time.Since(sshChecked) < time.Minute {
		return append([]int(nil), sshPorts...)
	}
	set := map[int]bool{}
	for _, line := range strings.Split(sshdT(), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], "port") {
			if p, err := strconv.Atoi(f[1]); err == nil && p > 0 && p < 65536 {
				set[p] = true
			}
		}
	}
	for _, s := range listeners() {
		if s.Process == "sshd" || strings.HasPrefix(s.Process, "sshd") {
			set[s.Port] = true
		}
	}
	for _, p := range parseSocketListen(sshSocketListen()) {
		set[p] = true
	}
	declared := maps.Clone(set)
	for _, p := range sshSessionPorts(declared) {
		set[p] = true
	}
	if len(set) == 0 {
		// Not cached: the next call reads sshd again.
		return []int{22}
	}
	sshPorts = sortedKeys(set)
	sshChecked = time.Now()
	return append([]int(nil), sshPorts...)
}

// sshSocketListen is replaced in tests: the Listen= lines of the SSH
// socket units.
var sshSocketListen = func() string {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "systemctl", "show", "ssh.socket", "sshd.socket", "-p", "Listen").Output()
	return string(out)
}

// parseSocketListen reads "Listen=[::]:2222 (Stream)" lines (one per
// address; "Listen=" for a unit that does not exist).
func parseSocketListen(out string) []int {
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "Listen=")
		if !ok {
			continue
		}
		for _, item := range strings.Fields(v) {
			if strings.HasPrefix(item, "(") {
				continue
			}
			if i := strings.LastIndex(item, ":"); i >= 0 {
				item = item[i+1:]
			}
			if p, err := strconv.Atoi(item); err == nil && p > 0 && p < 65536 {
				ports = append(ports, p)
			}
		}
	}
	return ports
}

// maxProcs bounds the /proc walk for SSH sessions.
const maxProcs = 20000

// sshSessionPorts is replaced in tests.
var sshSessionPorts = func(declared map[int]bool) []int { return sessionPorts(procRoot, Sockets(), declared) }

// sshdSocketInodes returns the inodes of the sockets held by OpenSSH server
// processes: comm "sshd*" and a binary sshdBinary accepts (a process can
// name itself "sshd", it cannot run from those directories unless root put
// it there).
func sshdSocketInodes(root string) map[uint64]bool {
	inodes := map[uint64]bool{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return inodes
	}
	n := 0
	for _, e := range entries {
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		if n++; n > maxProcs {
			break
		}
		dir := root + "/" + pid
		if !rootSSHD(root, dir) {
			continue
		}
		fds, _ := os.ReadDir(dir + "/fd")
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			if v, ok := strings.CutPrefix(link, "socket:["); ok {
				if i, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64); err == nil {
					inodes[i] = true
				}
			}
		}
	}
	return inodes
}

// sessionPorts returns the local ports of the SSH sessions open right now:
// established sockets held by an OpenSSH server process
// (sshdSocketInodes), and the server port of SSH_CONNECTION in the
// environment of a process when it is one sshd is declared to listen on
// (declared). Any process can set SSH_CONNECTION: the variable alone must
// not make another port (6379, say) an SSH port that is never closed.
func sessionPorts(root string, socks []Conn, declared map[int]bool) []int {
	inodes := sshdSocketInodes(root)
	set := map[int]bool{}
	if entries, err := os.ReadDir(root); err == nil {
		n := 0
		for _, e := range entries {
			pid := e.Name()
			if pid == "" || pid[0] < '0' || pid[0] > '9' {
				continue
			}
			if n++; n > maxProcs {
				break
			}
			if p := sshConnectionPort(root + "/" + pid + "/environ"); p > 0 && declared[p] {
				set[p] = true
			}
		}
	}
	for _, c := range socks {
		if c.State == stateEstablished && c.Inode != 0 && inodes[c.Inode] {
			set[c.LocalPort] = true
		}
	}
	return sortedKeys(set)
}

// sshConnectionPort returns the server port of SSH_CONNECTION
// ("client_ip client_port server_ip server_port") in an environ file, or 0.
func sshConnectionPort(path string) int {
	_, _, port := sshConnection(path)
	return port
}

// sshConnection returns the client address and port and the server port of
// SSH_CONNECTION in an environ file (nil, 0, 0 without one).
func sshConnection(path string) (net.IP, int, int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, 0
	}
	defer f.Close()
	buf := make([]byte, 64*1024)
	n, _ := io.ReadFull(f, buf)
	for _, kv := range strings.Split(string(buf[:n]), "\x00") {
		if v, ok := strings.CutPrefix(kv, "SSH_CONNECTION="); ok {
			if f := strings.Fields(v); len(f) == 4 {
				cp, err1 := strconv.Atoi(f[1])
				p, err2 := strconv.Atoi(f[3])
				if err1 == nil && err2 == nil && p > 0 && p < 65536 {
					return net.ParseIP(f[0]), cp, p
				}
			}
		}
	}
	return nil, 0, 0
}

// SSHSessionAddrs returns the public client addresses of the SSH sessions
// logged in right now (SSHSessions).
func SSHSessionAddrs() []string {
	addrs, _ := SSHSessions()
	return addrs
}

// SSHSessions returns the public client addresses of the SSH sessions
// logged in right now. Only authenticated sessions count, never a
// connection still authenticating (a brute force holds many of those):
//
//   - SSH_CONNECTION in the environment of a process (sshd sets it only for
//     the session's processes, after authentication) naming a connection
//     an OpenSSH server process holds (any process can set the variable);
//   - the client of an established connection to an SSH port held by a
//     logged-in OpenSSH process (loggedInSockAddrs), which also covers a
//     session without a shell (ssh -N, port forwarding).
//
// seen is false when no OpenSSH server process is visible at all (another
// SSH server such as dropbear, sshd in a container of its own, a /proc the
// agent cannot read): the caller cannot tell a logged-in client from one
// still authenticating, and must treat every connection to an SSH port as
// a session.
func SSHSessions() (addrs []string, seen bool) {
	set := map[string]bool{}
	for _, a := range sessionAddrs(procRoot, Sockets()) {
		set[a] = true
	}
	logged, seen := loggedInSockAddrs(procRoot, Sockets(), SSHPorts(), passwdUsers())
	for _, a := range logged {
		set[a] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out, seen
}

// SSHLoggedIn returns the public clients of the established connections
// held by logged-in OpenSSH processes (loggedInSockAddrs): what the kernel
// and sshd's own processes say, nothing a local account can write. seen is
// false when no OpenSSH server process is visible at all.
func SSHLoggedIn() (addrs []string, seen bool) {
	return loggedInSockAddrs(procRoot, Sockets(), SSHPorts(), passwdUsers())
}

// sessionAddrs returns the public clients named by SSH_CONNECTION in the
// environment of a process, when that exact connection (client address and
// port, server port) is an established socket held by an OpenSSH server
// process: any process can set the variable, so on its own it names no
// session.
func sessionAddrs(root string, socks []Conn) []string {
	type tuple struct {
		ip           string
		cport, sport int
	}
	inodes := sshdSocketInodes(root)
	held := map[tuple]bool{}
	for _, c := range socks {
		if c.State == stateEstablished && c.Inode != 0 && inodes[c.Inode] && IsPublic(c.RemoteIP) {
			held[tuple{c.RemoteIP.String(), c.RemotePort, c.LocalPort}] = true
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	set := map[string]bool{}
	n := 0
	for _, e := range entries {
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		if n++; n > maxProcs {
			break
		}
		if ip, cport, sport := sshConnection(root + "/" + pid + "/environ"); ip != nil && held[tuple{ip.String(), cport, sport}] {
			set[ip.String()] = true
		}
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// reLoggedInTitle is the title OpenSSH gives a process after
// authentication: "sshd: alice@pts/0", "sshd-session: root@notty", or
// "sshd: alice" for a session without a channel (ssh -N). Before
// authentication every sshd process carries a bracketed role ("sshd: root
// [priv]", "sshd: unknown [net]", "sshd: [accepted]", "[preauth]", the
// listener's "[listener]"), which this never matches; the monitor keeps
// "[priv]" for the whole session.
var reLoggedInTitle = regexp.MustCompile(`^sshd(?:-session)?: ([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}\$?)(@(?:pts/\d+|notty|tty\d*))?$`)

// loggedInTitle reports whether title is a logged-in title for a user of
// users. The bare form ("sshd: alice") needs the user to exist: sshd
// truncates a long title, and "sshd: <long name chosen by an attacker>
// [priv]" cut before " [priv]" must not pass for a session.
func loggedInTitle(title string, users map[string]bool) bool {
	m := reLoggedInTitle.FindStringSubmatch(title)
	if m == nil {
		return false
	}
	return m[2] != "" || users[m[1]]
}

// maxTitle is how much of /proc/<pid>/cmdline procTitle reads.
const maxTitle = 4096

// procTitle returns the process title: /proc/<pid>/cmdline up to the first
// NUL (setproctitle writes it over argv). A title filling the whole read
// is unknown ("").
func procTitle(dir string) string {
	f, err := os.Open(dir + "/cmdline")
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, maxTitle)
	n, _ := io.ReadFull(f, buf)
	t, _, cut := strings.Cut(string(buf[:n]), "\x00")
	if !cut && n == maxTitle {
		return ""
	}
	return strings.TrimSpace(t)
}

// isSSHD reports whether the process in dir is an OpenSSH server process:
// comm "sshd*" and a binary sshdBinary accepts.
func isSSHD(dir string) bool {
	comm, err := os.ReadFile(dir + "/comm")
	return err == nil && strings.HasPrefix(strings.TrimSpace(string(comm)), "sshd") && sshdBinary(readExe(dir))
}

// rootSSHD reports whether the process in dir is root's OpenSSH server: an
// OpenSSH process running as root, or one whose parent is (a session's
// unprivileged child, under its root monitor). An sshd a local user starts
// from the system's binary runs as that user, and so does its parent: its
// sessions are not the server's.
func rootSSHD(root, dir string) bool {
	if !isSSHD(dir) {
		return false
	}
	uid, ppid, ok := procCreds(dir)
	if !ok {
		return false
	}
	if uid == 0 {
		return true
	}
	parent := root + "/" + strconv.Itoa(ppid)
	puid, _, ok := procCreds(parent)
	return ok && puid == 0 && ppid > 1 && isSSHD(parent)
}

// procCreds returns the real uid and the parent pid of a process
// (/proc/<pid>/status); replaced in tests.
var procCreds = func(dir string) (uid, ppid int, ok bool) {
	b, err := os.ReadFile(dir + "/status")
	if err != nil {
		return 0, 0, false
	}
	gotUID, gotPPid := false, false
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(line, ":")
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		switch k {
		case "Uid":
			uid, err = strconv.Atoi(f[0])
			gotUID = err == nil
		case "PPid":
			ppid, err = strconv.Atoi(f[0])
			gotPPid = err == nil
		}
	}
	return uid, ppid, gotUID && gotPPid
}

// sshdBinary reports whether exe (the target of /proc/<pid>/exe) is an
// OpenSSH server binary installed by the system: a process can name itself
// "sshd", it cannot run from these root-owned directories unless root put
// it there. " (deleted)" follows a binary replaced by an upgrade.
func sshdBinary(exe string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	switch filepath.Base(exe) {
	case "sshd", "sshd-session", "sshd-auth":
	default:
		return false
	}
	for _, dir := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/usr/lib/openssh/", "/usr/lib/ssh/", "/usr/libexec/openssh/", "/usr/libexec/", "/usr/local/sbin/", "/usr/local/libexec/"} {
		if strings.HasPrefix(exe, dir) && !strings.Contains(exe[len(dir):], "/") {
			return true
		}
	}
	return false
}

// passwdFile is replaced in tests.
var passwdFile = "/etc/passwd"

// passwdUsers returns the user names of /etc/passwd.
func passwdUsers() map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(passwdFile)
	if err != nil {
		return out
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4<<20))
	for _, line := range strings.Split(string(b), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok && name != "" {
			out[name] = true
		}
	}
	return out
}

// readExe is replaced in tests.
var readExe = func(dir string) string {
	exe, _ := os.Readlink(dir + "/exe")
	return exe
}

// loggedInSockAddrs returns the public clients of the established
// connections to an SSH port held by logged-in OpenSSH processes: comm
// "sshd*", the binary one of sshdBinary, a logged-in title. seen reports
// whether any OpenSSH server process was found.
func loggedInSockAddrs(root string, socks []Conn, sshPorts []int, users map[string]bool) (addrs []string, seen bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, false
	}
	ports := map[int]bool{}
	for _, p := range sshPorts {
		ports[p] = true
	}
	inodes := map[uint64]bool{}
	n := 0
	for _, e := range entries {
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		if n++; n > maxProcs {
			break
		}
		dir := root + "/" + pid
		if !rootSSHD(root, dir) {
			continue
		}
		seen = true
		if !loggedInTitle(procTitle(dir), users) {
			continue
		}
		fds, _ := os.ReadDir(dir + "/fd")
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			if v, ok := strings.CutPrefix(link, "socket:["); ok {
				if i, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64); err == nil {
					inodes[i] = true
				}
			}
		}
	}
	set := map[string]bool{}
	for _, c := range socks {
		if c.State == stateEstablished && c.Inode != 0 && inodes[c.Inode] && ports[c.LocalPort] && IsPublic(c.RemoteIP) {
			set[c.RemoteIP.String()] = true
		}
	}
	for a := range set {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	return addrs, seen
}

// webProcesses are the process names (/proc/<pid>/comm) of web servers and
// the proxies that front them.
var webProcesses = map[string]bool{
	"nginx": true, "apache2": true, "httpd": true, "lshttpd": true, "litespeed": true,
	"openlitespeed": true, "lsws": true, "caddy": true, "traefik": true, "haproxy": true,
	"envoy": true, "varnishd": true, "h2o": true, "lighttpd": true, "openresty": true,
	"cpsrvd": true, "sw-cp-serverd": true, "directadmin": true, "miniserv.pl": true,
}

// panelPorts are 80, 443 and the ports of hosting control panels (cPanel/WHM,
// Plesk, DirectAdmin, HestiaCP/VestaCP, Webmin) and common web alternates,
// protected whenever anything listens on them.
var panelPorts = map[int]bool{
	80: true, 443: true, 2082: true, 2083: true, 2086: true, 2087: true, 2095: true, 2096: true,
	2222: true, 8443: true, 8880: true, 8083: true, 10000: true, 8080: true, 8081: true,
}

// WebPorts returns the ports a web server or panel listens on, plus the
// panelPorts whenever anything listens on them (a container's proxy).
func WebPorts() []int { return WebPortsFrom(listeners()) }

// WebPortsFrom is WebPorts for an already collected list of listeners.
func WebPortsFrom(list []monitor.ListeningService) []int {
	set := map[int]bool{}
	for _, s := range list {
		if webProcesses[s.Process] || panelPorts[s.Port] {
			set[s.Port] = true
		}
	}
	return sortedKeys(set)
}

func sortedKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
