package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/mesh"
	"github.com/infrafence/infrafence-agent/internal/sharedexit"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

// Peer mesh (internal/mesh, docs/mesh.md): bans shared directly with other
// agents on the same network, with no dashboard. Off unless "mesh" is
// enabled in the config; then nothing listens and nothing changes.
//
// A ban from a peer goes through banAndReportFor like the agent's own, with
// source "mesh" and reason "mesh:<the peer's reason>", after every check that
// protects an address here (meshApply). The agent's own automatic bans are
// sent to the peers (meshForwardBan); a ban from a peer never is.

// meshReasonPrefix marks the bans taken from a peer (dashboard, logs).
const meshReasonPrefix = "mesh:"

var (
	meshNode atomic.Pointer[mesh.Node]
	// meshError: why the configured mesh did not start (status).
	meshError atomic.Pointer[string]
)

// startMesh starts the mesh when the config enables it; the returned func
// stops it. A configuration problem, or no licence for the mesh
// (meshlicence.go), is logged and the agent runs without it.
func startMesh(cfg *config.Config, client *api.Client, webW *watcher.WebWatcher) func() {
	s, err := cfg.MeshSettings()
	if s == nil && err == nil {
		return func() {}
	}
	fail := func(err error) func() {
		msg := err.Error()
		meshError.Store(&msg)
		log.Printf("[mesh] NOT started: %v", err)
		return func() {}
	}
	if err != nil {
		return fail(err)
	}
	lw := newMeshLicenceWatch()
	if refuse, _, _ := meshLicenceGate(lw.statusFor(time.Now())); refuse != "" {
		return fail(errors.New(refuse))
	}
	key, err := mesh.ParseKey(s.Key)
	if err != nil {
		return fail(fmt.Errorf("mesh.key_file: %w", err))
	}
	n, err := mesh.New(mesh.Options{
		NodeID:           meshNodeID(cfg.AgentID),
		Listen:           s.Listen,
		Peers:            s.Peers,
		Key:              key,
		Accept:           s.Accept,
		MaxBansPerMinute: s.MaxBansPerMinute,
		MaxBans:          s.MaxBans,
		MaxTTL:           s.MaxTTL,
		Apply:            func(b mesh.Ban) string { return meshApply(client, webW, b) },
		Lift:             meshLift,
		// A peer is never banned here, by the mesh or by a detection.
		OnPeerAddrs: meshProtectPeers,
		Logf:        log.Printf,
	})
	if err != nil {
		return fail(err)
	}
	if err := n.Start(); err != nil {
		return fail(err)
	}
	meshNode.Store(n)
	lw.check(time.Now())
	setMeshLicenceWatch(lw)
	go lw.run(n.Done())
	go refreshMeshUpstreams(n.Done())
	return func() {
		meshNode.Store(nil)
		setMeshLicenceWatch(nil)
		n.Close()
		firewall.SetProtectedGroup(meshPeersGroup, nil)
	}
}

// meshPeersGroup is the firewall's protected group of the peers' addresses.
const meshPeersGroup = "mesh-peers"

// meshProtectPeers protects the peers' addresses as resolved now from every
// ban here, replacing the previous set: an address a peer's host name no
// longer has is not protected any more (internal/mesh keeps at most 16 per
// name). Literal addresses in mesh.peers never change.
func meshProtectPeers(ips []string) {
	before := firewall.ProtectedGroup(meshPeersGroup)
	firewall.SetProtectedGroup(meshPeersGroup, ips)
	if after := firewall.ProtectedGroup(meshPeersGroup); !slices.Equal(before, after) {
		log.Printf("[mesh] peer addresses protected from bans: %s", strings.Join(after, " "))
	}
}

// meshNodeID names this agent to its peers: its agent id, or the host name
// when it has none.
func meshNodeID(agentID int64) string {
	if agentID > 0 {
		return "agent-" + strconv.FormatInt(agentID, 10)
	}
	h, _ := os.Hostname()
	var b strings.Builder
	for _, c := range h {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			b.WriteRune(c)
		}
	}
	id := b.String()
	if len(id) > 60 {
		id = id[:60]
	}
	if id == "" {
		id = "node"
	}
	return "host-" + id
}

// meshApplyWait bounds how long a peer's ban waits for the ban path before
// it is acknowledged (the peer gives up after 5 seconds).
var meshApplyWait = 2 * time.Second

// Replaced in tests.
var (
	meshBan = func(client *api.Client, ip, reason string, d time.Duration) {
		banAndReportFor(client, "mesh", ip, reason, 1, d)
	}
	meshIsBanned = firewall.IsBanned
	meshUnban    = firewall.UnbanIP
)

// meshMonitorMode: Learning (monitor) mode or a suspended agent: nothing
// is banned. A standalone agent that has not applied a policy yet holds in
// monitor mode too (holdUntilPolicy, standalone.go).
func meshMonitorMode() bool {
	prot.Lock()
	defer prot.Unlock()
	return prot.settings.MonitorMode || (standaloneMode.Load() && !prot.settings.Synced)
}

// meshRefusal is why a peer's ban of ip is not applied here ("" applies
// it): every protection the agent's own bans respect, and a few more,
// since the peer saw an address that this server may know better.
func meshRefusal(webW *watcher.WebWatcher, ip, reason string) string {
	p := net.ParseIP(ip)
	switch {
	case p == nil:
		return "invalid_ip"
	case protectionDisabled():
		return "protection_off"
	case meshMonitorMode():
		return "monitor_mode"
	case firewall.IsSafeIP(p):
		// Reserved, this server's own, the dashboard's, the peers'.
		return "protected"
	case firewall.IsAllowListed(ip), panelAllowed(ip):
		return "allowlisted"
	}
	if _, ok := sshLoginGuard(ip); ok {
		return "ssh_login"
	}
	// Any recent customer login, whatever the peer's reason: asking Spare
	// with a reason chosen elsewhere would count strikes or end the
	// protection (internal/customerlogin).
	if _, ok := customerLoginStore.Recent(ip); ok {
		return "customer_login"
	}
	if watcher.CDNProvider(ip) != "" {
		return "cdn"
	}
	if why := meshUpstream(p); why != "" {
		// A server this one depends on: a ban would cut its DNS, time or
		// connections for up to 24 hours on a peer's word.
		return why
	}
	if sharedexit.Service(ip) != "" {
		// One abuser's address is many people's minutes later.
		return "shared_exit"
	}
	if webW.VerifiedBotIP(ip) {
		return "verified_crawler"
	}
	if meshIsBanned(ip) {
		return mesh.AlreadyBanned
	}
	return ""
}

// meshApply applies a peer's ban.
func meshApply(client *api.Client, webW *watcher.WebWatcher, b mesh.Ban) string {
	if why := meshRefusal(webW, b.IP, b.Reason); why != "" {
		if why == "monitor_mode" {
			log.Printf("[mesh] monitor mode: %s not banned (%s from %s)", b.IP, b.Reason, b.Origin)
		}
		return why
	}
	log.Printf("[mesh] ban of %s from %s (node %s): %s for %s", b.IP, b.Peer, b.Origin, b.Reason, b.TTL)
	// The firewall ban comes first, the report to the dashboard after it
	// (up to its timeout while the dashboard is unreachable): the peer's
	// acknowledgement does not wait for the report.
	done, ban := make(chan struct{}), meshBan
	go func() {
		defer close(done)
		ban(client, b.IP, meshReasonPrefix+b.Reason, b.TTL)
	}()
	select {
	case <-done:
	case <-time.After(meshApplyWait):
		// Still in the ban path: taken as applied, so it counts toward
		// the limits and the peer can lift it.
		return mesh.Applied
	}
	if !meshIsBanned(b.IP) {
		return "not_applied"
	}
	return mesh.Applied
}

// meshBanExpiry is the end of the ban of ip in force here (ok false: none).
var meshBanExpiry = func(ip string) (time.Time, bool) {
	for _, b := range firewall.Bans() {
		if b.IP == ip {
			return b.Expires, true
		}
	}
	return time.Time{}, false
}

// meshLift lifts a ban taken from a peer that the peer lifted, and drops it
// from the outbox if the dashboard has not been told yet. A ban in force
// that ends later than the peer's (or never) was made here since, by a
// detection or the dashboard: it stays.
func meshLift(ip string, expires time.Time) {
	end, ok := meshBanExpiry(ip)
	if !ok {
		return
	}
	if end.IsZero() || end.After(expires.Add(time.Minute)) {
		log.Printf("[mesh] %s not lifted: banned here until %s, beyond the peer's ban", ip, fmtBanEnd(end))
		return
	}
	if err := meshUnban(ip); err != nil {
		log.Printf("[mesh] unban %s: %v", ip, err)
	}
	prot.Lock()
	if p, ok := prot.outbox[ip]; ok && strings.HasPrefix(p.Reason, meshReasonPrefix) {
		delete(prot.outbox, ip)
	}
	prot.Unlock()
	scheduleProtectionSave()
}

// meshForwardBan sends a ban the agent made to the peers: its own
// detections only, not the peers' (no forwarding), not a shared exit's
// short ban.
func meshForwardBan(source, ip, reason string, until time.Time, shared bool) {
	n := meshNode.Load()
	if n == nil || source == "mesh" || shared || strings.HasPrefix(reason, meshReasonPrefix) {
		return
	}
	n.Ban(ip, reason, until)
}

func fmtBanEnd(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

// meshForwardUnban sends the lifting of a ban this agent sent (the
// dashboard lifted it here), and forgets one taken from a peer.
func meshForwardUnban(ip string) {
	if n := meshNode.Load(); n != nil {
		n.Unban(ip)
		n.Forget(ip)
	}
}

// meshForget: the dashboard banned ip here itself; a peer can no longer
// lift it.
func meshForget(ip string) {
	if n := meshNode.Load(); n != nil {
		n.Forget(ip)
	}
}

// meshStatusNow is the mesh part of status.json: nil when it is off.
func meshStatusNow() *mesh.Status {
	if n := meshNode.Load(); n != nil {
		st := n.Status()
		st.LicenceWarning, st.LicenceProblem = meshLicenceState()
		return &st
	}
	if e := meshError.Load(); e != nil {
		return &mesh.Status{Error: *e}
	}
	return nil
}

// ── infrafence-agent mesh ────────────────────────────────────────────

func cmdMesh(args []string) {
	os.Exit(runMesh(args, statusFilePath(), os.Stdout, os.Stderr, time.Now()))
}

const meshUsage = "usage: infrafence-agent mesh status [--json] | mesh keygen --out <file>"

func runMesh(args []string, statusPath string, stdout, stderr io.Writer, now time.Time) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, meshUsage)
		return 2
	}
	switch args[0] {
	case "status":
		return runMeshStatus(args[1:], statusPath, stdout, stderr, now)
	case "keygen":
		return runMeshKeygen(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, meshUsage)
	return 2
}

func runMeshKeygen(args []string, stdout, stderr io.Writer) int {
	out := ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--out" && i+1 < len(args):
			out = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--out="):
			out = strings.TrimPrefix(args[i], "--out=")
		default:
			fmt.Fprintln(stderr, meshUsage)
			return 2
		}
	}
	if out == "" || !filepath.IsAbs(out) {
		fmt.Fprintln(stderr, "--out needs an absolute path, e.g. /etc/infrafence/mesh.key")
		return 2
	}
	key, err := mesh.NewKey()
	if err != nil {
		fmt.Fprintf(stderr, "generate the key: %v\n", err)
		return 1
	}
	// Never over an existing key: peers would stop understanding each other.
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(stderr, "%s already exists: not replaced\n", out)
		} else {
			fmt.Fprintf(stderr, "create %s: %v\n", out, err)
		}
		return 1
	}
	_, werr := f.Write(key)
	if werr == nil {
		werr = f.Chmod(0o600) // whatever the umask
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(out)
		fmt.Fprintf(stderr, "write %s: %v\n", out, werr)
		return 1
	}
	parsed, _ := mesh.ParseKey(key)
	fmt.Fprintf(stdout, "Mesh key written to %s (mode 0600, key id %s).\n", out, mesh.KeyID(parsed))
	fmt.Fprintln(stdout, "Copy this file to every peer over a secure channel (scp), owned by root with mode 0600,")
	fmt.Fprintln(stdout, "and set mesh.key_file to it. Every peer shows the same key id in `infrafence-agent mesh status`.")
	return 0
}

func runMeshStatus(args []string, path string, stdout, stderr io.Writer, now time.Time) int {
	asJSON := false
	for _, a := range args {
		switch a {
		case "--json", "-json":
			asJSON = true
		default:
			fmt.Fprintln(stderr, meshUsage)
			return 2
		}
	}
	data, err := os.ReadFile(path)
	var st localStatus
	if err == nil {
		err = json.Unmarshal(data, &st)
	}
	if err != nil {
		msg := fmt.Sprintf("no status at %s: %v", path, err)
		if errors.Is(err, os.ErrNotExist) {
			msg = fmt.Sprintf("no status at %s: the agent is not running, or is older than this command", path)
		} else if errors.Is(err, os.ErrPermission) {
			msg = fmt.Sprintf("cannot read %s: run as root", path)
		}
		fmt.Fprintln(stderr, msg)
		return healthNoStatus
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		m := st.Mesh
		if m == nil {
			m = &mesh.Status{}
		}
		_ = enc.Encode(m)
	} else {
		printMeshStatus(stdout, st.Mesh, now)
	}
	if st.Mesh == nil || !st.Mesh.Enabled {
		return 1
	}
	return 0
}

func printMeshStatus(w io.Writer, m *mesh.Status, now time.Time) {
	if m == nil {
		fmt.Fprintln(w, "Mesh: off (set \"mesh\": {\"enabled\": true, ...} in the config; see docs/mesh.md)")
		return
	}
	if !m.Enabled {
		fmt.Fprintf(w, "Mesh: NOT running: %s\n", m.Error)
		return
	}
	at := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return fmt.Sprintf("%s ago", fmtAge(now.Sub(*t)))
	}
	fmt.Fprintf(w, "Mesh: node %s on %s, key id %s; %d ban(s) from peers in force\n", m.NodeID, m.Listen, m.KeyID, m.ActiveBans)
	if m.LicenceWarning != "" {
		fmt.Fprintf(w, "  WARNING: %s\n", statusText(m.LicenceWarning, 2*statusTextMax))
	}
	if m.RefusedConnections > 0 {
		fmt.Fprintf(w, "  %d connection(s) refused (not a configured peer)\n", m.RefusedConnections)
	}
	for _, p := range m.Peers {
		state := "disconnected"
		if p.Connected {
			state = "connected"
		}
		id := p.NodeID
		if id == "" {
			id = "?"
		}
		fmt.Fprintf(w, "  %s (node %s, %s): %s; last seen %s, last ack %s\n", p.Peer, id, strings.Join(p.Addresses, " "), state, at(p.LastSeen), at(p.LastSent))
		fmt.Fprintf(w, "    sent %d (%d queued, %d dropped, %d refused by it); received %d: %d applied, %d rejected, %d duplicates\n",
			p.Sent, p.Queued, p.Dropped, p.RefusedBy, p.Received, p.Applied, p.Rejected, p.Dupes)
		if p.LastError != "" {
			fmt.Fprintf(w, "    last error: %s\n", statusText(p.LastError, statusTextMax))
		}
		if p.LastReject != "" {
			fmt.Fprintf(w, "    last rejected: %s\n", statusText(p.LastReject, statusTextMax))
		}
	}
}

// meshPeerStaleAfter: a peer neither connected nor heard from for this long
// is a problem in the status.
const meshPeerStaleAfter = 3 * time.Minute

// meshProblems are the mesh's problems for the status's health.
func meshProblems(m *mesh.Status, now time.Time) []string {
	if m == nil {
		return nil
	}
	if !m.Enabled {
		return []string{"mesh configured but not running: " + statusText(m.Error, statusTextMax)}
	}
	var out []string
	if m.LicenceProblem && m.LicenceWarning != "" {
		out = append(out, statusText(m.LicenceWarning, 2*statusTextMax))
	}
	for _, p := range m.Peers {
		if p.Connected || (p.LastSeen != nil && now.Sub(*p.LastSeen) < meshPeerStaleAfter) {
			continue
		}
		why := "never reached"
		if p.LastSeen != nil {
			why = "not heard from for " + fmtAge(now.Sub(*p.LastSeen))
		}
		if p.LastError != "" {
			why += ": " + statusText(p.LastError, statusTextMax)
		}
		out = append(out, fmt.Sprintf("mesh peer %s %s", p.Peer, why))
	}
	return out
}

// meshStatusLine is the mesh line of "infrafence-agent status".
func meshStatusLine(m *mesh.Status) string {
	if m == nil {
		return ""
	}
	if !m.Enabled {
		return "NOT running (see infrafence-agent mesh status)"
	}
	up := 0
	for _, p := range m.Peers {
		if p.Connected {
			up++
		}
	}
	line := fmt.Sprintf("%d of %d peer(s) connected, %d ban(s) from peers in force (infrafence-agent mesh status)", up, len(m.Peers), m.ActiveBans)
	if m.LicenceWarning != "" {
		line += "  WARNING: licence, see mesh status"
	}
	return line
}
