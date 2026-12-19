package firewall

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// INFRAFENCE, INFRAFENCE-RULES and INFRAFENCE-EGRESS over IPv6: the same
// chain names in ip6tables, with their own sets of family inet6 (the IPv4
// names with a 6 at the end: allow, bans, threat feeds, countries, egress).
// Closed ports have their own jump (ports6.go), so they stay in force where
// a set cannot be loaded. Without sets of family inet6 (no ipset, or an
// ip6tables that cannot use them) bans and egress blocks are one rule each,
// and threat feeds and countries are not blocked over IPv6.
//
// Unlike IPv4, IPv6 stops working when some ICMPv6 is dropped: neighbour
// discovery finds the router and the other hosts, and "packet too big" is
// how a connection learns its packet size. Both chains let those messages,
// loopback and private sources pass first, whatever is banned.
//
// A failure here is logged and never stops what is done over IPv4.
const (
	allowSet6Name  = "infrafence-allow6"
	banSet6Name    = "infrafence-bans6"
	threatSet6Name = "infrafence-threat6"
	egressSet6Name = "infrafence-egress6"
)

// setsRetryEvery is how often inet6 sets are tried again once refused.
const setsRetryEvery = time.Hour

// rulesRetryEvery is how often refused dashboard rules are tried again.
const rulesRetryEvery = 10 * time.Minute

// vitalICMP6 are the ICMPv6 types never dropped: packet too big, router and
// neighbour discovery.
var vitalICMP6 = []int{2, 133, 134, 135, 136}

// ourChains6 are rebuilt together by syncChains6.
var ourChains6 = []string{chainName, rulesChainName, egressChainName}

// main6State is what was last applied to ip6tables (see fwState.applied).
type main6State struct {
	desired string
	applied map[string][]string
	// failedRules: dashboard rules ip6tables refused (left out until they
	// change, or rulesRetryEvery after failedAt: the refusal may have
	// passed); keyed on the rules alone, so bans that change in the
	// meantime do not have them tried again each time.
	failedRules string
	failedAt    time.Time
	inForce     bool
	loaded      bool // the bans were put in the set since the last reset
	tried       bool // ensureMain6 ran since the last reset
	// perIP: the host has ipset but ip6tables cannot use it (no inet6 sets
	// in an old kernel), so each ban is a rule, until setsRetry.
	perIP     bool
	setsRetry time.Time
	logged    string // last problem logged
	// egressSetErr is the last failure to fill infrafence-egress6.
	egressSetErr error
}

// setFamily is the family of one of the agent's sets, by its name.
func setFamily(name string) string {
	if strings.HasSuffix(strings.TrimSuffix(name, "-tmp"), "6") {
		return "inet6"
	}
	return "inet"
}

// banSetOf returns the ban set that holds ip.
func banSetOf(ip net.IP) string {
	if ip.To4() == nil {
		return banSet6Name
	}
	return banSetName
}

// iptablesOf returns the command that filters ip's family.
func iptablesOf(ip net.IP) string {
	if ip.To4() == nil {
		return "ip6tables"
	}
	return "iptables"
}

// perIPBans6 reports whether IPv6 bans are rules in the chain though the
// host has ipset.
func perIPBans6() bool {
	fw.Lock()
	defer fw.Unlock()
	return fw.main6.perIP
}

// ip6tablesInstalled is replaced in tests.
var ip6tablesInstalled = sync.OnceValue(func() bool {
	_, err := exec.LookPath("ip6tables")
	return err == nil
})

// v6Bans are the IPv6 bans, and how many are older than banSettle.
func (s *fwState) v6Bans() (ips []string, settled int) {
	cutoff := banNow().Add(-banSettle)
	for ip, b := range s.bans {
		if p := net.ParseIP(ip); p != nil && p.To4() == nil {
			ips = append(ips, ip)
			if b.added.Before(cutoff) {
				settled++
			}
		}
	}
	sort.Strings(ips)
	return ips, settled
}

// alwaysPass6 are the first rules of both chains.
func alwaysPass6(chain string) []string {
	rules := []string{fmt.Sprintf("-A %s -i lo -j RETURN", chain)}
	for _, n := range privateSources6 {
		rules = append(rules, fmt.Sprintf("-A %s -s %s -j RETURN", chain, n))
	}
	for _, t := range vitalICMP6 {
		rules = append(rules, fmt.Sprintf("-A %s -p ipv6-icmp -m icmp6 --icmpv6-type %d -j RETURN", chain, t))
	}
	return rules
}

// desiredRules6 returns the contents of the chains. INFRAFENCE jumps to
// INFRAFENCE-EGRESS first, for the containers' traffic in DOCKER-USER (their
// sources may be private).
func (s *fwState) desiredRules6(ipset bool) (main, user, egress []string) {
	main = append([]string{fmt.Sprintf("-A %s -j %s", chainName, egressChainName)}, alwaysPass6(chainName)...)
	if !ipset || s.main6.egressSetErr == nil {
		// A set that could not be made would have the whole chain refused.
		egress = egressRulesOf(ipset, egressSet6Name, s.egressOf(true), "/128")
	}
	allow := s.allowEntries6()
	if ipset {
		if len(allow) > 0 {
			main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j RETURN", chainName, allowSet6Name))
		}
		main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j DROP", chainName, banSet6Name))
		if len(s.threat6) > 0 {
			main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j DROP", chainName, threatSet6Name))
		}
		for _, set := range s.geoSets("inet6") {
			main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j DROP", chainName, set))
		}
	} else {
		for _, a := range allow {
			main = append(main, fmt.Sprintf("-A %s -s %s -j RETURN", chainName, a))
		}
		bans, _ := s.v6Bans()
		if len(bans) > iptablesBanCap { // with ipset for IPv4 there can be more
			sort.Slice(bans, func(i, j int) bool { return s.bans[bans[i]].added.After(s.bans[bans[j]].added) })
			bans = bans[:iptablesBanCap]
			sort.Strings(bans)
		}
		for _, b := range bans {
			main = append(main, fmt.Sprintf("-A %s -s %s/128 -j DROP", chainName, b))
		}
	}
	exempt := false
	for _, r := range s.userRules {
		if args := ruleArgs6(unmapped(r)); args != nil {
			// A block for everyone was made thinking of IPv4, where an
			// allow rule may come before it: it spares the whitelist and
			// the administrators' SSH addresses (SetRuleExempt).
			if !exempt && forEveryone6(args) {
				exempt = true
				for _, a := range s.ruleExempt6(allow) {
					user = append(user, fmt.Sprintf("-A %s -s %s -j RETURN", rulesChainName, a))
				}
			}
			user = append(user, "-A "+rulesChainName+" "+strings.Join(args, " "))
		}
	}
	if len(user) > 0 {
		user = append(alwaysPass6(rulesChainName), user...)
	}
	return main, user, egress
}

// ruleExemptFn returns the addresses a block for everyone spares over IPv6
// besides the allow list; set once at startup.
var ruleExemptFn atomic.Pointer[func() []string]

// SetRuleExempt sets the addresses a dashboard rule that blocks everyone
// spares over IPv6, besides the allow list: the SSH sessions open and the
// SSH logins the agent protects. fn is called without the firewall lock.
func SetRuleExempt(fn func() []string) {
	if fn == nil {
		ruleExemptFn.Store(nil)
		return
	}
	ruleExemptFn.Store(&fn)
}

// forEveryone6 reports whether an IPv6 dashboard rule applies to every
// source: none, or ::/0.
func forEveryone6(args []string) bool {
	src := ruleSource(args)
	if src == "" {
		return true
	}
	n := parseNet(src)
	if n == nil {
		return false
	}
	ones, _ := n.Mask.Size()
	return ones == 0
}

// ruleExemptSnapshot reads the addresses of SetRuleExempt when a rule needs
// them, before Ensure takes the lock: reading SSH sessions walks /proc.
func ruleExemptSnapshot() []string {
	fn := ruleExemptFn.Load()
	if fn == nil {
		return nil
	}
	fw.Lock()
	need := false
	for _, r := range fw.userRules {
		if args := ruleArgs6(unmapped(r)); args != nil && forEveryone6(args) {
			need = true
			break
		}
	}
	fw.Unlock()
	if !need {
		return nil
	}
	return (*fn)()
}

// ruleExempt6 returns allow and the IPv6 addresses of the last snapshot of
// SetRuleExempt's addresses not in it.
func (s *fwState) ruleExempt6(allow []string) []string {
	out := append([]string(nil), allow...)
	seen := map[string]bool{}
	for _, a := range allow {
		seen[a] = true
	}
	var extra []string
	for _, ip := range s.ruleExempt {
		p := net.ParseIP(strings.TrimSpace(ip))
		if p == nil || p.To4() != nil || isReservedIP(p) {
			continue // private sources pass anyway
		}
		if n := p.String() + "/128"; !seen[n] {
			seen[n] = true
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// ruleSource returns the -s argument of a dashboard rule ("" for none).
func ruleSource(args []string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-s" {
			return args[i+1]
		}
	}
	return ""
}

// ruleIs4 reports whether a dashboard rule belongs in iptables: every rule
// but those with an IPv6 source, which iptables-restore refuses together
// with every other rule of the chain.
func ruleIs4(args []string) bool { return !strings.Contains(ruleSource(args), ":") }

// safeArgs reports whether every argument of a dashboard rule is one word
// of printable characters: a rule goes into iptables-restore's input as a
// line, where a space or a line break would add arguments or lines.
func safeArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	for _, a := range args {
		if a == "" {
			return false
		}
		for _, r := range a {
			if r <= ' ' || r == 0x7f {
				return false
			}
		}
	}
	return true
}

// unmapped returns a dashboard rule with an IPv4 address written as IPv6
// (::ffff:203.0.113.5) in its IPv4 form: the packets are IPv4.
func unmapped(args []string) []string {
	src := ruleSource(args)
	ip := net.ParseIP(src)
	if !strings.Contains(src, ":") || ip == nil || ip.To4() == nil {
		return args
	}
	out := append([]string(nil), args...)
	for i := range out {
		if out[i] == src {
			out[i] = ip.To4().String()
		}
	}
	return out
}

// ruleArgs6 returns a dashboard rule's ip6tables arguments, nil when it is
// not for IPv6. A rule with an IPv6 source is. One without a source is when
// it blocks; when it allows it stays IPv4 only: the rule was made when
// nothing was opened over IPv6, and must not open a port there by itself.
// ICMP is another protocol over IPv6, so a rule for all ICMP is IPv4 only.
func ruleArgs6(args []string) []string {
	if !safeArgs(args) {
		return nil
	}
	src := ruleSource(args)
	if src == "" {
		if args[len(args)-1] != "DROP" {
			return nil
		}
		for _, a := range args {
			if a == "icmp" {
				return nil
			}
		}
	} else if !strings.Contains(src, ":") || parseNet(src) == nil {
		return nil // one unusable address would have every rule refused
	}
	out := append([]string(nil), args...)
	for i := range out {
		if out[i] == "icmp" {
			out[i] = "ipv6-icmp"
		}
	}
	return out
}

// ensureSets6 is ensureSets for the IPv6 sets.
func (s *fwState) ensureSets6() (repaired []string, err error) {
	existing := map[string]bool{}
	if out, err := run("ipset", "list", "-n"); err == nil {
		for _, n := range strings.Fields(out) {
			existing[n] = true
		}
	}
	var entries map[string]int
	count := func(name string) (int, bool) {
		if entries == nil {
			entries = setEntries()
		}
		n, ok := entries[name]
		return n, ok
	}
	bans, settled := s.v6Bans()
	if !existing[banSet6Name] {
		if err := createIpsetHashIP(banSet6Name); err != nil {
			return nil, err
		}
		if s.main6.loaded {
			repaired = append(repaired, "set:"+banSet6Name)
		}
		s.main6.loaded = false
	}
	if !s.main6.loaded {
		if err := ipsetBatchAdd(banSet6Name, bans); err != nil {
			return repaired, err
		}
		s.main6.loaded = true
	} else if n, ok := count(banSet6Name); ok && n < len(bans) {
		if err := ipsetBatchAdd(banSet6Name, bans); err != nil {
			return repaired, err
		}
		if n < settled {
			repaired = append(repaired, "set-contents:"+banSet6Name)
		}
	}
	if allow := s.allowEntries6(); len(allow) > 0 {
		if err := replaceNetSet(allowSet6Name, allow); err != nil {
			return repaired, err
		}
	}
	if len(s.threat6) > 0 {
		if what := netSetRepair(threatSet6Name, s.threat6, existing[threatSet6Name], count); what != "" {
			repaired = append(repaired, what)
		}
	}
	if egress := s.egressOf(true); len(egress) > 0 || existing[egressSet6Name] {
		// A failure leaves these blocks out of force (PortsEgress), not
		// the bans.
		s.main6.egressSetErr = syncHashIPSet(egressSet6Name, egress)
		if err := s.main6.egressSetErr; err != nil {
			log.Printf("[firewall] IPv6 egress set: %v", err)
		} else if !existing[egressSet6Name] && s.main6.loaded {
			repaired = append(repaired, "set:"+egressSet6Name)
		}
	}
	return repaired, nil
}

// ensureMain6 keeps the IPv6 chains, sets and jumps in place. Call it after
// ensurePorts6: the closed ports come before the dashboard's rules.
func (s *fwState) ensureMain6(ipset bool) (repaired []string) {
	s.main6.tried = true
	if !hasIp6tables() {
		s.main6.inForce = false
		return nil
	}
	had := s.main6.inForce
	failed := func(err error) []string {
		s.main6.inForce = false
		if msg := err.Error(); msg != s.main6.logged {
			s.main6.logged = msg
			log.Printf("[firewall] IPv6: bans and rules are not in force over IPv6, IPv4 is not affected: %v", err)
		}
		return repaired
	}
	if ipset && !banNow().Before(s.main6.setsRetry) {
		r, err := s.ensureSets6()
		if err == nil {
			var c []string
			c, err = s.syncChains6(true)
			r = append(r, c...)
		}
		repaired = append(repaired, r...)
		s.main6.perIP = err != nil
		if err != nil {
			log.Printf("[firewall] IPv6: ipset cannot be used, one rule per ban instead: %v", err)
			s.main6.setsRetry = banNow().Add(setsRetryEvery)
		}
	}
	if !ipset || s.main6.perIP {
		r, err := s.syncChains6(false)
		repaired = append(repaired, r...)
		if err != nil {
			return failed(err)
		}
	}
	r, err := ensureJumpAheadOf("ip6tables", "INPUT", jumpComment, chainName)
	if had {
		repaired = append(repaired, r...)
	}
	if err != nil {
		return failed(err)
	}
	r, err = ensureRulesJump6()
	if had {
		repaired = append(repaired, r...)
	}
	if err != nil {
		return failed(err)
	}
	r, err = ensureJumpAheadOf("ip6tables", "OUTPUT", egressComment, egressChainName)
	if had {
		repaired = append(repaired, r...)
	}
	if err != nil {
		return failed(err)
	}
	r = ensureDockerJump6()
	if had {
		repaired = append(repaired, r...)
	} else {
		log.Printf("[firewall] %s chain ready over IPv6", chainName)
	}
	s.main6.inForce, s.main6.logged = true, ""
	return repaired
}

// syncPerIP6 rebuilds the chain after a change of the bans where each is a
// rule though the host has ipset.
func (s *fwState) syncPerIP6() {
	if _, err := s.syncChains6(false); err != nil {
		log.Printf("[firewall] IPv6 bans: %v", err)
	}
}

// syncChains6 is syncChains for ip6tables. Dashboard rules that ip6tables
// refuses are left out, so the bans stay in force.
func (s *fwState) syncChains6(ipset bool) (repaired []string, err error) {
	want := map[string][]string{}
	want[chainName], want[rulesChainName], want[egressChainName] = s.desiredRules6(ipset)
	rules := strings.Join(want[rulesChainName], "\n")
	if rules != "" && rules == s.main6.failedRules && banNow().Sub(s.main6.failedAt) < rulesRetryEvery {
		want[rulesChainName] = nil
	}
	key := chainsKeyOf(ourChains6, want)
	present, same := true, key == s.main6.desired
	for _, c := range ourChains6 {
		lines, ok := currentRulesOf("ip6tables", c)
		present = present && ok
		same = same && equal(lines, s.main6.applied[c])
	}
	if present && same {
		return nil, nil
	}
	drift := s.main6.desired != "" && key == s.main6.desired
	if err := restoreChainsWith("ip6tables-restore", ourChains6, want); err != nil {
		if len(want[rulesChainName]) == 0 {
			return nil, err
		}
		want[rulesChainName] = nil
		if err := restoreChainsWith("ip6tables-restore", ourChains6, want); err != nil {
			return nil, err // not because of the rules
		}
		if rules != s.main6.failedRules {
			log.Printf("[firewall] IPv6: the dashboard's rules were refused and are left out: %v", err)
		}
		s.main6.failedRules, s.main6.failedAt = rules, banNow()
		key, drift = chainsKeyOf(ourChains6, want), false
	}
	s.main6.desired = key
	s.main6.applied = map[string][]string{}
	for _, c := range ourChains6 {
		s.main6.applied[c], _ = currentRulesOf("ip6tables", c)
	}
	switch {
	case drift && !present:
		repaired = append(repaired, "chain:ip6tables:"+chainName)
	case drift:
		repaired = append(repaired, "chain-contents:ip6tables:"+chainName)
	}
	return repaired, nil
}

// lineIndex returns the position of line in lines, -1 for none.
func lineIndex(lines []string, line string) int {
	for i, l := range lines {
		if l == line {
			return i
		}
	}
	return -1
}

// ensureRulesJump6 keeps the INFRAFENCE-RULES jump, whose rules may ACCEPT,
// right after the agent's jumps for bans and closed ports.
func ensureRulesJump6() (repaired []string, err error) {
	lines, ok := currentRulesOf("ip6tables", "INPUT")
	if !ok {
		return nil, fmt.Errorf("cannot list ip6tables INPUT")
	}
	after := max(lineIndex(lines, jumpLine("INPUT", jumpComment, chainName)),
		lineIndex(lines, jumpLine("INPUT", ports6Comment, portsChainName)))
	have := lineIndex(lines, jumpLine("INPUT", rulesComment, rulesChainName))
	if have > after {
		return nil, nil
	}
	args := jumpArgs(rulesComment, rulesChainName)
	if out, err := run("ip6tables", append([]string{"-I", "INPUT", strconv.Itoa(after + 2)}, args...)...); err != nil {
		return nil, fmt.Errorf("insert ip6tables rules jump: %s (%w)", out, err)
	}
	if have >= 0 {
		if out, err := run("ip6tables", "-D", "INPUT", strconv.Itoa(have+1)); err != nil {
			return nil, fmt.Errorf("remove old ip6tables rules jump: %s (%w)", out, err)
		}
	}
	return []string{"jump:ip6tables:INPUT-rules"}, nil
}

// ensureDockerJump6 keeps the INFRAFENCE jump at the top of DOCKER-USER,
// where only the closed ports' own jump may come before it.
func ensureDockerJump6() (repaired []string) {
	lines, ok := currentRulesOf("ip6tables", dockerChain)
	if !ok {
		return nil // no Docker, or Docker without ip6tables
	}
	want := 0
	if len(lines) > 0 && lines[0] == jumpLine(dockerChain, ports6Comment, portsChainName) {
		want = 1
	}
	jump := jumpLine(dockerChain, jumpComment, chainName)
	if len(lines) > want && lines[want] == jump {
		return nil
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i] == jump {
			_, _ = run("ip6tables", "-D", dockerChain, strconv.Itoa(i+1))
		}
	}
	if out, err := run("ip6tables", append([]string{"-I", dockerChain, strconv.Itoa(want + 1)}, jumpArgs(jumpComment, chainName)...)...); err != nil {
		log.Printf("[firewall] insert ip6tables %s jump: %s (%v)", dockerChain, out, err)
		return nil
	}
	return []string{"jump:ip6tables:" + dockerChain}
}

// removeMain6Of removes the IPv6 chains and their jumps with bin
// (ip6tables, or ip6tables-legacy for a backend the host left).
func removeMain6Of(bin string) (done []string) {
	for _, c := range []struct{ chain, comment, target string }{
		{"INPUT", jumpComment, chainName},
		{"INPUT", rulesComment, rulesChainName},
		{dockerChain, jumpComment, chainName},
		{"OUTPUT", egressComment, egressChainName},
	} {
		for {
			if _, err := run(bin, append([]string{"-D", c.chain}, jumpArgs(c.comment, c.target)...)...); err != nil {
				break
			}
			done = append(done, "jump:"+bin+":"+c.chain+"->"+c.target)
		}
	}
	for _, ch := range ourChains6 {
		if _, err := run(bin, "-F", ch); err == nil {
			_, _ = run(bin, "-X", ch)
			done = append(done, "chain:"+bin+":"+ch)
		}
	}
	return done
}

// IPv6InForce reports whether bans and rules are applied over IPv6.
func IPv6InForce() bool {
	fw.Lock()
	defer fw.Unlock()
	return fw.main6.inForce
}
