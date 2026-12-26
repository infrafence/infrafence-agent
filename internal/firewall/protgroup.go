package firewall

import (
	"net"
	"sort"
)

// Protected groups: sets of addresses that must never be banned, like
// AddProtectedIPs, but owned by one component that replaces its whole set
// when it changes (the mesh's peers, re-resolved every few minutes), so an
// address it no longer has stops being protected. Under protMu.
var protectedGroups = map[string]map[string]bool{}

// SetProtectedGroup replaces the addresses protected under name (nil or
// empty: none).
func SetProtectedGroup(name string, ips []string) {
	set := map[string]bool{}
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil {
			set[p.String()] = true
		}
	}
	protMu.Lock()
	defer protMu.Unlock()
	if len(set) == 0 {
		delete(protectedGroups, name)
		return
	}
	protectedGroups[name] = set
}

// ProtectedGroup lists the addresses protected under name, sorted.
func ProtectedGroup(name string) []string {
	protMu.RLock()
	defer protMu.RUnlock()
	var out []string
	for ip := range protectedGroups[name] {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// inProtectedGroupLocked: ip (canonical) is in a group. protMu held.
func inProtectedGroupLocked(ip string) bool {
	for _, g := range protectedGroups {
		if g[ip] {
			return true
		}
	}
	return false
}
