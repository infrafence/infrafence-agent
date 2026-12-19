package firewall

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
)

// CIDRProvider is a function that returns CIDRs for a given country code.
// This avoids importing geoip in the firewall package.
type CIDRProvider func(countryCode string) ([]string, error)

// GeoBlocker manages ipset-based country blocking.
// Each blocked country gets its own ipset hash:net set, dropped from the
// INFRAFENCE chain (see chain.go).
type GeoBlocker struct {
	mu              sync.Mutex
	activeCountries map[string]bool // currently blocked country codes (uppercase)
	cidrProvider    CIDRProvider
	// exempt returns the addresses left out of every country set: the
	// sources of the SSH sessions open when a set is loaded.
	exempt func() []string
	// reload: the sets of the active countries are loaded again at the
	// next ApplyCountryBlocks (a new country database).
	reload bool
	// logged is the last problem logged per country ("" key: ipset
	// missing): every sync retries, the log says it once.
	logged map[string]string
}

// logOnce logs msg unless it is the last one logged for key.
func (g *GeoBlocker) logOnce(key, msg string) {
	if g.logged[key] == msg {
		return
	}
	g.logged[key] = msg
	log.Print(msg)
}

// SetExempt sets the addresses a country set never holds (see exempt).
func (g *GeoBlocker) SetExempt(fn func() []string) {
	g.mu.Lock()
	g.exempt = fn
	g.mu.Unlock()
}

// Reload makes the next ApplyCountryBlocks load the sets of the countries
// already blocked again, from the current database (each set is swapped
// whole, so the block never lapses).
func (g *GeoBlocker) Reload() {
	g.mu.Lock()
	g.reload = true
	g.mu.Unlock()
}

// NewGeoBlocker creates a GeoBlocker with the given CIDR provider.
// panelURL is the InfraFence panel URL — its IPs are added to the protected
// IPs, which the INFRAFENCE chain never blocks.
func NewGeoBlocker(provider CIDRProvider, panelURL string) *GeoBlocker {
	gb := &GeoBlocker{
		activeCountries: make(map[string]bool),
		cidrProvider:    provider,
		logged:          make(map[string]string),
	}
	if panelURL != "" {
		if u, err := url.Parse(panelURL); err == nil && u.Hostname() != "" {
			if ips, err := net.LookupHost(u.Hostname()); err == nil {
				AddProtectedIPs(ips...)
			}
		}
	}
	return gb
}

// ApplyCountryBlocks synchronizes the ipset country blocks with the desired list.
func (g *GeoBlocker) ApplyCountryBlocks(countries []string) {
	if Disabled() {
		return // protection is off; re-applied by the first sync after Enable
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	if !HasIpset() {
		if len(countries) > 0 {
			g.logOnce("", fmt.Sprintf("[geoblock] WARNING: %d countries configured for blocking but ipset is not installed — country blocks NOT applied at kernel level (falling back to reactive per-IP blocking)", len(countries)))
		}
		return
	}

	desired := make(map[string]bool, len(countries))
	for _, cc := range countries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if cc != "" && len(cc) == 2 {
			desired[cc] = true
		}
	}
	for cc := range g.activeCountries {
		if !desired[cc] {
			g.removeCountry(cc)
		}
	}
	var exempt []string
	exemptRead := false
	for cc := range desired {
		if !g.activeCountries[cc] || g.reload {
			if !exemptRead && g.exempt != nil {
				exempt, exemptRead = g.exempt(), true
			}
			g.addCountry(cc, exempt)
		}
	}
	g.reload = false
}

// addCountry loads the country's CIDRs, without the exempt addresses, into
// its sets (one per family: the IPv6 one is the IPv4 name with a 6 at the
// end) and adds them to the chains. A country already blocked keeps its
// sets when loading the new ones fails. The IPv6 networks are left out,
// and the IPv4 ones blocked all the same, where nothing can be blocked
// over IPv6 or ip6tables cannot use sets.
func (g *GeoBlocker) addCountry(cc string, exempt []string) {
	setName, set6 := ipsetSetName(cc), ipsetSetName(cc)+"6"
	active := g.activeCountries[cc]

	cidrs, err := g.cidrProvider(cc)
	if err != nil {
		g.logOnce(cc, fmt.Sprintf("[geoblock] %s not blocked yet: %v", cc, err))
		return
	}
	if len(cidrs) == 0 {
		g.logOnce(cc, fmt.Sprintf("[geoblock] no CIDRs found for %s — skipping", cc))
		return
	}
	if kept, n := excludeAddrs(cidrs, exempt); n > 0 {
		log.Printf("[geoblock] %s: %d address(es) with an SSH session open now left out", cc, n)
		cidrs = kept
	}
	v4, v6 := splitFamilies(cidrs)

	if err := replaceNetSet(setName, v4); err != nil {
		log.Printf("[geoblock] failed to load set %s with %d CIDRs: %v", setName, len(v4), err)
		if !active {
			_ = destroyIpset(setName)
		}
		return
	}
	if len(v6) > 0 && (!ip6tablesInstalled() || perIPBans6()) {
		v6 = nil
	}
	if len(v6) > 0 {
		if err := replaceNetSet(set6, v6); err != nil {
			log.Printf("[geoblock] %s: IPv6 networks not blocked, IPv4 is not affected: %v", cc, err)
			v6 = nil
		}
	}
	fw.Lock()
	fw.geo[setName] = v4
	had6 := fw.geo[set6] != nil
	if len(v6) > 0 {
		fw.geo[set6] = v6
	} else {
		delete(fw.geo, set6)
	}
	fw.Unlock()
	if _, err := Ensure(); err != nil {
		log.Printf("[geoblock] failed to add %s to the %s chain: %v", setName, chainName, err)
		if !active {
			fw.Lock()
			delete(fw.geo, setName)
			delete(fw.geo, set6)
			fw.Unlock()
			_ = destroyIpset(setName)
			_ = destroyIpset(set6)
		}
		return
	}
	if had6 && len(v6) == 0 {
		_ = destroyIpset(set6) // no rule refers to it any more
	}

	g.activeCountries[cc] = true
	delete(g.logged, cc)
	n6 := 0
	if len(v6) > 0 && IPv6InForce() {
		n6 = ipsetEntryCount(set6)
	}
	log.Printf("[geoblock] ✓ blocked %s: %d IPv4 CIDRs loaded into %s, %d IPv6 into %s", cc, ipsetEntryCount(setName), setName, n6, set6)
}

// splitFamilies returns the IPv4 and the IPv6 networks of cidrs.
func splitFamilies(cidrs []string) (v4, v6 []string) {
	for _, c := range cidrs {
		if n := parseNet(c); n != nil && n.IP.To4() == nil {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	return v4, v6
}

// removeCountry removes the country from the chains, then destroys its sets.
func (g *GeoBlocker) removeCountry(cc string) {
	setName, set6 := ipsetSetName(cc), ipsetSetName(cc)+"6"

	fw.Lock()
	delete(fw.geo, setName)
	delete(fw.geo, set6)
	fw.Unlock()
	// The chain must stop referencing the set before it can be destroyed.
	if _, err := Ensure(); err != nil {
		log.Printf("[geoblock] warning: failed to remove %s from the %s chain: %v", setName, chainName, err)
	}
	_ = flushIpset(setName)
	if err := destroyIpset(setName); err != nil {
		log.Printf("[geoblock] warning: failed to destroy set %s: %v", setName, err)
	}
	if ipsetExists(set6) {
		_ = flushIpset(set6)
		if err := destroyIpset(set6); err != nil {
			log.Printf("[geoblock] warning: failed to destroy set %s: %v", set6, err)
		}
	}

	delete(g.activeCountries, cc)
	log.Printf("[geoblock] ✓ unblocked %s: sets %s and %s removed", cc, setName, set6)
}

// ActiveCountries returns the list of currently blocked countries.
func (g *GeoBlocker) ActiveCountries() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	result := make([]string, 0, len(g.activeCountries))
	for cc := range g.activeCountries {
		result = append(result, cc)
	}
	return result
}

// SetWhitelistedIPs exempts the whitelist from every InfraFence block (geo
// included) through the chain's allow list. It does not open anything in
// the host firewall for those IPs.
func (g *GeoBlocker) SetWhitelistedIPs(ips []string) {
	SetAllowList(ips)
}

// Cleanup removes all geoblock ipset sets and chain rules (used on shutdown).
func (g *GeoBlocker) Cleanup() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for cc := range g.activeCountries {
		g.removeCountry(cc)
	}
}

// excludeAddrs returns cidrs without the addresses in ips, IPv4 and IPv6
// (a network holding one is split into the smaller networks around it),
// and how many of those addresses were in cidrs.
func excludeAddrs(cidrs, ips []string) (out []string, excluded int) {
	var ex []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, ip := range ips {
		if a, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
			if a = a.Unmap().WithZone(""); !seen[a] {
				seen[a] = true
				ex = append(ex, a)
			}
		}
	}
	if len(ex) == 0 {
		return cidrs, 0
	}
	out = make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		n, err := netip.ParsePrefix(c)
		if err != nil {
			out = append(out, c)
			continue
		}
		if a := n.Addr(); a.Is4In6() && n.Bits() >= 96 {
			n = netip.PrefixFrom(a.Unmap(), n.Bits()-96)
		}
		n = n.Masked()
		for _, a := range ex {
			if n.Contains(a) {
				excluded++
			}
		}
		out = appendWithout(out, n, ex)
	}
	return out, excluded
}

// appendWithout appends the network n, split around the addresses in ex.
func appendWithout(out []string, n netip.Prefix, ex []netip.Addr) []string {
	hit := false
	for _, a := range ex {
		if n.Contains(a) {
			hit = true
			break
		}
	}
	if !hit {
		return append(out, n.String())
	}
	if n.IsSingleIP() {
		return out // the address itself
	}
	low := netip.PrefixFrom(n.Addr(), n.Bits()+1)
	b := n.Addr().As16()
	bit := n.Bits() + 128 - n.Addr().BitLen()
	b[bit/8] |= 0x80 >> (bit % 8)
	high := netip.AddrFrom16(b)
	if n.Addr().Is4() {
		high = high.Unmap()
	}
	out = appendWithout(out, low, ex)
	return appendWithout(out, netip.PrefixFrom(high, n.Bits()+1), ex)
}
