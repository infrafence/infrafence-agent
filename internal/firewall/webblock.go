package firewall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Addresses kept off the web ports only: the bots the dashboard blocks,
// where the web server's configuration is not the agent's to change
// (internal/watcher/botrefuse.go). Not bans: mail, SSH, FTP and the panel
// stay open to them, they are not reported as bans, they end by themselves
// and a restart forgets them.
//
// The rules are in INFRAFENCE-PORTS, behind the allow list and the private
// sources, and match the port the client asked for (--ctorigdstport), so a
// published container port counts too:
//
//	-p tcp -m set --match-set infrafence-webblock src -m conntrack --ctorigdstport 80 --ctdir ORIGINAL -j DROP
//
// for TCP 80 and 443 and UDP 443 (HTTP/3); without ipset, the same per
// address. Only packets of connections the address opened (ctdir): answers
// to the server's own requests to it still arrive. They are added with the first blocked address: a server that
// blocks no bot has none.
//
// IPv6 addresses get the same rules in the IPv6 INFRAFENCE-PORTS (ports6.go),
// with the set infrafence-webblock6. Each family fails on its own: when the
// rules or the set of one are refused, the other keeps working.
const (
	webBlockSetName  = "infrafence-webblock"
	webBlockSet6Name = "infrafence-webblock6"
	// Past these the addresses that end first make room.
	webBlockCapIpset    = 20000
	webBlockCapIptables = 100
	// The kernel drops an entry by itself when the agent is not there to do
	// it: a little later than the agent would.
	webBlockSetTimeout = 65 * time.Minute
	// webBlockRetry: rules the firewall refused are tried again after this.
	webBlockRetry = time.Hour
)

var errWebBlock = errors.New("the firewall refused the web block rules")

var webBlockPorts = []struct {
	proto string
	port  int
}{{"tcp", 80}, {"tcp", 443}, {"udp", 443}}

// webBlockRules returns the INFRAFENCE-PORTS rules of the blocked IPv4
// addresses.
func (s *fwState) webBlockRules(ipset bool) (rules []string) {
	if !s.webBlockUsed || ipset && !s.webBlockSet {
		return nil
	}
	return webBlockRulesOf(ipset, webBlockSetName, s.webBlockIPs(false), "/32")
}

// webBlockRules6 is webBlockRules for the IPv6 chain.
func (s *fwState) webBlockRules6(ipset bool) (rules []string) {
	if !s.webBlockUsed6 || ipset && !s.webBlockSet6 {
		return nil
	}
	return webBlockRulesOf(ipset, webBlockSet6Name, s.webBlockIPs(true), "/128")
}

func webBlockRulesOf(ipset bool, set string, ips []string, host string) (rules []string) {
	add := func(match string) {
		for _, p := range webBlockPorts {
			rules = append(rules, fmt.Sprintf("-A %s %s -p %s -m conntrack --ctorigdstport %d --ctdir ORIGINAL -j DROP", portsChainName, match, p.proto, p.port))
		}
	}
	if ipset {
		add("-m set --match-set " + set + " src")
		return rules
	}
	for _, ip := range ips {
		add("-s " + ip + host)
	}
	return rules
}

// webBlockIPs returns the blocked addresses of one family.
func (s *fwState) webBlockIPs(v6 bool) []string {
	ips := make([]string, 0, len(s.webBlocks))
	for ip := range s.webBlocks {
		if isV6(ip) == v6 {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	return ips
}

// isV6 reports whether ip, as the agent writes it, is an IPv6 address.
func isV6(ip string) bool { return strings.Contains(ip, ":") }

// WebBlock keeps ip off the web ports until expires.
func WebBlock(ip string, expires time.Time) error {
	p := net.ParseIP(ip)
	if p == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}
	if isSafeIP(p) {
		return fmt.Errorf("refusing to block safe IP: %s", ip)
	}
	v6 := p.To4() == nil
	if v6 && !ip6tablesInstalled() {
		return fmt.Errorf("nothing can be blocked over IPv6 on this server: %s", ip)
	}
	ip = p.String()
	// Without sets of its family (ip6tables without ipset, see main6.go),
	// each address is a rule.
	ipset := HasIpset() && !(v6 && perIPBans6())
	fw.Lock()
	if fw.disabled {
		fw.Unlock()
		return ErrDisabled
	}
	failedAt, set, setName := fw.webBlockFailedAt, &fw.webBlockSet, webBlockSetName
	if v6 {
		failedAt, set, setName = fw.webBlock6FailedAt, &fw.webBlockSet6, webBlockSet6Name
	}
	if !failedAt.IsZero() && banNow().Sub(failedAt) < webBlockRetry {
		fw.Unlock()
		return errWebBlock
	}
	limit := webBlockCapIptables
	if ipset {
		limit = webBlockCapIpset
	}
	// One rule each: the room counts the addresses of the family only.
	pool := func(k string) bool { return ipset || isV6(k) == v6 }
	gone, n := "", 0
	for k := range fw.webBlocks {
		if pool(k) {
			n++
		}
	}
	if _, known := fw.webBlocks[ip]; !known && n >= limit {
		for k, t := range fw.webBlocks {
			if pool(k) && (gone == "" || t.Before(fw.webBlocks[gone])) {
				gone = k
			}
		}
		delete(fw.webBlocks, gone)
	}
	first := !*set
	fw.webBlocks[ip] = expires
	if v6 {
		fw.webBlockUsed6 = true
	} else {
		fw.webBlockUsed = true
	}
	if ipset && !first {
		defer fw.Unlock()
		if gone != "" {
			_ = ipsetDel(webBlockSetOf(gone), gone)
		}
		return ipsetAdd(setName, ip)
	}
	fw.Unlock()
	if _, err := Ensure(); err != nil {
		return err
	}
	fw.Lock()
	defer fw.Unlock()
	inForce := fw.peInForce
	if v6 {
		inForce = fw.v6InForce
	}
	if _, held := fw.webBlocks[ip]; !held || !inForce || ipset && !*set {
		return errWebBlock
	}
	return nil
}

// webBlockSetOf returns the web block set that holds ip.
func webBlockSetOf(ip string) string {
	if isV6(ip) {
		return webBlockSet6Name
	}
	return webBlockSetName
}

// failWebBlocksLocked gives the IPv4 web blocks up for webBlockRetry.
func (s *fwState) failWebBlocksLocked(err error) {
	log.Printf("[firewall] blocked bots cannot be kept off the web ports, tried again in %s: %v", webBlockRetry, err)
	s.webBlockFailedAt = banNow()
	s.dropWebBlocksOf(false)
	s.webBlockUsed, s.webBlockSet = false, false
}

// failWebBlocks6Locked gives the IPv6 web blocks up for webBlockRetry; the
// IPv4 ones are not affected.
func (s *fwState) failWebBlocks6Locked(err error) {
	log.Printf("[firewall] blocked bots cannot be kept off the web ports over IPv6 (IPv4 is not affected), tried again in %s: %v", webBlockRetry, err)
	s.webBlock6FailedAt = banNow()
	s.dropWebBlocksOf(true)
	s.webBlockUsed6, s.webBlockSet6 = false, false
}

func (s *fwState) dropWebBlocksOf(v6 bool) {
	for ip := range s.webBlocks {
		if isV6(ip) == v6 {
			delete(s.webBlocks, ip)
		}
	}
}

// ExpireWebBlocks lets in the addresses whose block ended at or before now.
func ExpireWebBlocks(now time.Time) int {
	return dropWebBlocks(func(t time.Time) bool { return !t.After(now) })
}

// ClearWebBlocks lets every address in again (the bot policy changed, or
// the server went to Learning).
func ClearWebBlocks() {
	if n := dropWebBlocks(func(time.Time) bool { return true }); n > 0 {
		log.Printf("[firewall] %d blocked bot address(es) let in again", n)
	}
}

func dropWebBlocks(ended func(time.Time) bool) int {
	ipset, rules6 := HasIpset(), perIPBans6()
	fw.Lock()
	var gone []string
	for ip, t := range fw.webBlocks {
		if ended(t) {
			gone = append(gone, ip)
			delete(fw.webBlocks, ip)
		}
	}
	off := fw.disabled
	if len(gone) > 0 && !off && ipset {
		if err := ipsetBatchDel(webBlockSetName, gone); err != nil {
			log.Printf("[firewall] %v", err)
		}
		if fw.webBlockSet6 {
			if err := ipsetBatchDel(webBlockSet6Name, gone); err != nil {
				log.Printf("[firewall] %v", err)
			}
		}
	}
	fw.Unlock()
	v6Gone := false
	for _, ip := range gone {
		v6Gone = v6Gone || isV6(ip)
	}
	if len(gone) > 0 && !off && (!ipset || rules6 && v6Gone) {
		if _, err := Ensure(); err != nil {
			log.Printf("[firewall] web blocks: %v", err)
		}
	}
	return len(gone)
}

// ensureWebBlockSet keeps the set the IPv4 rules match. One that should not
// be there yet (left by an earlier run) is emptied when it is first used.
func (s *fwState) ensureWebBlockSet(exists bool, count func(string) (int, bool)) (repaired string) {
	if !s.webBlockUsed {
		return ""
	}
	return ensureWebBlockSetOf(webBlockSetName, s.webBlockIPs(false), &s.webBlockSet, s.failWebBlocksLocked, exists, count)
}

// ensureWebBlockSet6 is ensureWebBlockSet for the IPv6 set.
func (s *fwState) ensureWebBlockSet6() (repaired string) {
	if !s.webBlockUsed6 {
		return ""
	}
	var entries map[string]int
	count := func(name string) (int, bool) {
		if entries == nil {
			entries = setEntries()
		}
		n, ok := entries[name]
		return n, ok
	}
	return ensureWebBlockSetOf(webBlockSet6Name, s.webBlockIPs(true), &s.webBlockSet6, s.failWebBlocks6Locked, ipsetExists(webBlockSet6Name), count)
}

// ensureWebBlockSetOf keeps the set name holding ips; made: the set was
// made by this run, fail: gives the family's web blocks up.
func ensureWebBlockSetOf(name string, ips []string, made *bool, fail func(error), exists bool, count func(string) (int, bool)) (repaired string) {
	first := !*made
	if exists && first {
		// Nothing of this run matches it yet; one a boot or an earlier
		// version made may have no timeout.
		if destroyIpset(name) == nil {
			exists = false
		} else {
			_ = flushIpset(name)
		}
	} else if exists {
		if n, ok := count(name); !ok || n >= len(ips) {
			return ""
		}
	}
	if !exists {
		if out, err := run("ipset", "create", name, "hash:ip", "family", setFamily(name), "maxelem", "65536",
			"timeout", strconv.Itoa(int(webBlockSetTimeout/time.Second))); err != nil {
			fail(fmt.Errorf("ipset create %s: %s (%w)", name, out, err))
			return ""
		}
	}
	if len(ips) > 0 {
		if err := refillSet(name, ips); err != nil {
			if first {
				// A set of another type under our name, in use: nobody
				// would be blocked.
				fail(err)
				return ""
			}
			log.Printf("[firewall] web block set: %v", err)
		}
	}
	*made = true
	if first {
		return ""
	}
	return "set:" + name
}
