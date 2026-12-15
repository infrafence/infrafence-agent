package firewall

import (
	"fmt"
	"log"
	"net"
	"sort"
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
//	-p tcp -m set --match-set infrafence-webblock src -m conntrack --ctorigdstport 80 -j DROP
//
// for TCP 80 and 443 and UDP 443 (HTTP/3); without ipset, the same per
// address. They are added with the first blocked address: a server that
// blocks no bot has none. IPv4 only, like the bans.
const (
	webBlockSetName = "infrafence-webblock"
	// Past these the addresses that end first make room.
	webBlockCapIpset    = 20000
	webBlockCapIptables = 100
)

var webBlockPorts = []struct {
	proto string
	port  int
}{{"tcp", 80}, {"tcp", 443}, {"udp", 443}}

// webBlockRules returns the INFRAFENCE-PORTS rules of the blocked addresses.
func (s *fwState) webBlockRules(ipset bool) (rules []string) {
	if !s.webBlockUsed {
		return nil
	}
	add := func(match string) {
		for _, p := range webBlockPorts {
			rules = append(rules, fmt.Sprintf("-A %s %s -p %s -m conntrack --ctorigdstport %d -j DROP", portsChainName, match, p.proto, p.port))
		}
	}
	if ipset {
		add("-m set --match-set " + webBlockSetName + " src")
		return rules
	}
	for _, ip := range s.webBlockIPs() {
		add("-s " + ip + "/32")
	}
	return rules
}

func (s *fwState) webBlockIPs() []string {
	ips := make([]string, 0, len(s.webBlocks))
	for ip := range s.webBlocks {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips
}

// WebBlock keeps ip off the web ports until expires.
func WebBlock(ip string, expires time.Time) error {
	p := net.ParseIP(ip)
	if p == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}
	if isSafeIP(p) {
		return fmt.Errorf("refusing to block safe IP: %s", ip)
	}
	if p.To4() == nil {
		return fmt.Errorf("web blocks are IPv4 only: %s", ip)
	}
	ip = p.String()
	ipset := HasIpset()
	fw.Lock()
	if fw.disabled {
		fw.Unlock()
		return ErrDisabled
	}
	limit := webBlockCapIptables
	if ipset {
		limit = webBlockCapIpset
	}
	gone := ""
	if _, known := fw.webBlocks[ip]; !known && len(fw.webBlocks) >= limit {
		for k, t := range fw.webBlocks {
			if gone == "" || t.Before(fw.webBlocks[gone]) {
				gone = k
			}
		}
		delete(fw.webBlocks, gone)
	}
	first := !fw.webBlockUsed
	fw.webBlocks[ip] = expires
	fw.webBlockUsed = true
	if ipset && !first {
		defer fw.Unlock()
		if !fw.peInForce {
			return errPortsEgress
		}
		if gone != "" {
			_ = ipsetDel(webBlockSetName, gone)
		}
		return ipsetAdd(webBlockSetName, ip)
	}
	fw.Unlock()
	if _, err := Ensure(); err != nil {
		return err
	}
	return webBlocksInForce()
}

// webBlocksInForce: iptables may have refused the rules (no conntrack
// match); the chains then go on without them.
func webBlocksInForce() error {
	fw.Lock()
	defer fw.Unlock()
	if !fw.peInForce {
		return errPortsEgress
	}
	return nil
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
	ipset := HasIpset()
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
	}
	fw.Unlock()
	if len(gone) > 0 && !off && !ipset {
		if _, err := Ensure(); err != nil {
			log.Printf("[firewall] web blocks: %v", err)
		}
	}
	return len(gone)
}

// ensureWebBlockSet keeps the set the rules match. One that should not be
// there yet (left by an earlier run) is emptied when it is first used.
func (s *fwState) ensureWebBlockSet(exists bool, count func(string) (int, bool)) (repaired string) {
	if !s.webBlockUsed {
		return ""
	}
	ips := s.webBlockIPs()
	first := !s.webBlockSet
	if !exists {
		if err := createIpsetHashIP(webBlockSetName); err != nil {
			log.Printf("[firewall] web block set: %v", err)
			return ""
		}
	} else if first {
		_ = flushIpset(webBlockSetName)
	} else if n, ok := count(webBlockSetName); !ok || n >= len(ips) {
		return ""
	}
	s.webBlockSet = true
	if len(ips) > 0 {
		if err := refillSet(webBlockSetName, ips); err != nil {
			log.Printf("[firewall] web block set: %v", err)
		}
	}
	if first {
		return ""
	}
	return "set:" + webBlockSetName
}
