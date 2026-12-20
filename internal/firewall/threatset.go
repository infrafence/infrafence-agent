package firewall

import (
	"errors"
	"log"
	"net"
	"strings"
)

const (
	threatSetName = "infrafence-threat"
	// Refuse anything broader than a /8: no legitimate blocklist entry should
	// be, and a malformed one must not take out a large part of the internet.
	minThreatPrefix = 8
	// For IPv6, where registries hand whole providers a /19 to a /32.
	minThreatPrefix6 = 19
)

// ErrNoIpset means inbound threat-feed blocking needs ipset, which is missing.
// Individual iptables rules don't scale to thousands of feed entries.
var ErrNoIpset = errors.New("ipset not available")

// ApplyThreatSet replaces the inbound threat-feed blocklist (addresses and
// CIDRs, IPv4 and IPv6) atomically. Entries that cover an IP the agent must never block —
// reserved, local, protected (API server) or in keep (the org whitelist) —
// are skipped and counted.
func ApplyThreatSet(entries []string, keep []string) (applied, skipped int, err error) {
	if !HasIpset() {
		return 0, 0, ErrNoIpset
	}
	if Disabled() {
		return 0, 0, ErrDisabled
	}

	cidrs, cidrs6, skipped := filterThreatNets(entries, keep)
	if err := replaceNetSet(threatSetName, cidrs); err != nil {
		return 0, skipped, err
	}
	if len(cidrs6) > 0 && !perIPBans6() {
		if err := replaceNetSet(threatSet6Name, cidrs6); err != nil {
			log.Printf("[threat-feed] IPv6 entries not blocked: %v", err)
			cidrs6 = nil
		}
	}
	fw.Lock()
	fw.threat, fw.threat6 = cidrs, cidrs6
	fw.Unlock()
	if _, err := Ensure(); err != nil {
		return 0, skipped, err
	}
	if !IPv6InForce() || perIPBans6() {
		return len(cidrs), skipped, nil
	}
	return len(cidrs) + len(cidrs6), skipped, nil
}

// ClearThreatSet stops inbound threat-feed blocking (e.g. in monitor mode)
// without touching the rest of the firewall.
func ClearThreatSet() {
	fw.Lock()
	active := fw.threat != nil || fw.threat6 != nil
	fw.threat, fw.threat6 = nil, nil
	fw.Unlock()
	if !active || !HasIpset() {
		return
	}
	if _, err := Ensure(); err != nil {
		log.Printf("[threat-feed] remove blocklist rule: %v", err)
	}
	_ = flushIpset(threatSetName)
	_ = flushIpset(threatSet6Name)
}

// InThreatSet reports whether ip is in the inbound threat-feed blocklist
// the agent enforces (empty while it does not block threat feeds).
func InThreatSet(ip string) bool {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return false
	}
	fw.Lock()
	defer fw.Unlock()
	nets := fw.threat
	if p.To4() == nil {
		nets = fw.threat6
	}
	for _, c := range nets {
		if n := parseNet(c); n != nil && n.Contains(p) {
			return true
		}
	}
	return false
}

// filterThreatNets keeps the entries that are safe to block, by family.
func filterThreatNets(entries []string, keep []string) (cidrs, cidrs6 []string, skipped int) {
	var keepNets []*net.IPNet
	for _, k := range keep {
		if n := parseNet(k); n != nil {
			keepNets = append(keepNets, n)
		}
	}
	for _, e := range entries {
		n := parseNet(e)
		if n == nil {
			continue
		}
		ones, bits := n.Mask.Size()
		least := minThreatPrefix
		if bits == 128 {
			least = minThreatPrefix6
		}
		if ones < least || coversSafeIP(n, keepNets) {
			skipped++
			continue
		}
		if bits == 128 {
			cidrs6 = append(cidrs6, n.String())
		} else {
			cidrs = append(cidrs, n.String())
		}
	}
	return cidrs, cidrs6, skipped
}

func parseNet(s string) *net.IPNet {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	}
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n
	}
	return nil
}

// coversSafeIP reports whether n contains an IP the agent must never block,
// or overlaps a whitelisted network.
func coversSafeIP(n *net.IPNet, keep []*net.IPNet) bool {
	if isReservedIP(n.IP) {
		return true
	}
	localIPsOnce.Do(func() { localIPs = collectLocalIPs() })
	for s := range localIPs {
		if ip := net.ParseIP(s); ip != nil && n.Contains(ip) && !isReservedIP(ip) {
			return true
		}
	}
	for _, s := range protectedList() {
		if ip := net.ParseIP(s); ip != nil && n.Contains(ip) {
			return true
		}
	}
	for _, k := range keep {
		if n.Contains(k.IP) || k.Contains(n.IP) {
			return true
		}
	}
	return false
}
