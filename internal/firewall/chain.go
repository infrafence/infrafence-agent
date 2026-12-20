package firewall

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Everything the agent enforces lives in its own chains, so it never has to
// guess which rules in INPUT are its own (earlier versions deleted any simple
// "-s IP -j DROP" in INPUT they didn't recognize — including the customer's):
//
//	INFRAFENCE        jumped to from INPUT and, when Docker is present, from
//	                  DOCKER-USER (published container ports never traverse
//	                  INPUT). Allow-list RETURNs first, then DROPs for bans,
//	                  threat feeds and blocked countries. Never ACCEPTs: a
//	                  whitelisted IP is simply not blocked by InfraFence, it
//	                  does not bypass the host's own rules.
//	INFRAFENCE-RULES  explicit rules created from the dashboard (may ACCEPT),
//	                  jumped to from INPUT only.
//	INFRAFENCE-PORTS, INFRAFENCE-EGRESS
//	                  closed ports and blocked egress, see portsegress.go.
//
// Ensure() re-creates chains, jumps and sets when another tool (ufw reload,
// firewall-cmd --reload, csf -r, netfilter-persistent, iptables-restore)
// removes them, and keeps the INPUT jump ahead of any rule that can ACCEPT.
const (
	chainName      = "INFRAFENCE"
	rulesChainName = "INFRAFENCE-RULES"
	allowSetName   = "infrafence-allow"
	jumpComment    = "infrafence"
	rulesComment   = "infrafence-rules"
	dockerChain    = "DOCKER-USER"
)

type fwState struct {
	sync.Mutex
	initialized bool
	allow       []string            // whitelist IPs/CIDRs from the dashboard
	bans        map[string]banEntry // every IP currently banned by the agent
	// disabled: protection is switched off (Disable): nothing of the
	// agent's is in the kernel and nothing is put there until Enable; the
	// desired state above is kept.
	disabled bool
	// restored: bans were loaded from the state file (RestoreBans) and are
	// not in the ipset yet.
	restored    bool
	threat      []string // threat-feed CIDRs; nil when not blocking
	threat6     []string // the IPv6 ones
	geo         map[string][]string
	userRules   [][]string // iptables args of dashboard rules, in order
	closedPorts []int      // TCP ports closed to public sources
	egress      []string   // IPv4 addresses the host may not reach
	// Addresses kept off the web ports and until when (webblock.go): the
	// rules are added with the first one, and the set made then; the same
	// for IPv6 addresses (the fields ending in 6).
	webBlocks         map[string]time.Time
	webBlockUsed      bool
	webBlockSet       bool
	webBlockFailedAt  time.Time
	webBlockUsed6     bool
	webBlockSet6      bool
	webBlock6FailedAt time.Time
	legacyDone        bool

	// What the chains looked like right after our last rebuild, as iptables
	// prints them (it normalizes, e.g. adds /32 and -m tcp), and the desired
	// state that produced it. Drift = chains differ from that snapshot.
	lastDesired string
	applied     map[string][]string
	// Desired state whose port/egress rules iptables refused (e.g. no
	// conntrack match): not retried until the state changes, and the other
	// chains are kept working without them.
	peFailedKey string
	// peInForce: the port and egress rules of the current state are in the
	// kernel (false while they are left out after a failure).
	peInForce bool
	// egressSetErr is the last failure to fill the infrafence-egress set.
	egressSetErr error

	// IPv6 mirror of INFRAFENCE-PORTS (ports6.go): the desired contents
	// last applied, the chain as ip6tables printed it then, a desired state
	// ip6tables refused, and whether the closed ports are in force.
	v6Desired   string
	v6Applied   []string
	v6FailedKey string
	v6InForce   bool

	// INFRAFENCE and INFRAFENCE-RULES over IPv6 (main6.go).
	main6 main6State
	// ruleExempt: the addresses of SetRuleExempt, read at the start of
	// the current Ensure.
	ruleExempt []string

	// The raw-table early drop (raw.go): wanted (SetEarlyDrop), and the
	// chain as last applied, like the filter chains. A desired state
	// iptables refused is retried after rawRetry; the failure is logged
	// once. rawChecked: a chain left by an earlier run was looked for.
	earlyDrop    bool
	earlyDropSet bool
	rawDesired   string
	rawApplied   []string
	rawFailedKey string
	rawFailedAt  time.Time
	rawLogged    bool
	rawInForce   bool
	rawChecked   bool

	// ahead: for each jump-order repair of the current Ensure, the chain
	// whose jump was ahead of the agent's (EnsureResult.Ahead).
	ahead map[string]string
}

var fw = &fwState{bans: map[string]banEntry{}, geo: map[string][]string{}, webBlocks: map[string]time.Time{}}

// run executes iptables with args and returns combined output.
var run = func(name string, args ...string) (string, error) {
	return command("", name, args...)
}

var runStdin = func(stdin, name string, args ...string) (string, error) {
	return command(stdin, name, args...)
}

// execTimeout bounds every command the firewall code runs: a wedged
// iptables or ipset must not stall the guard or keep fw locked (the
// callers hold fw only through deferred unlocks, so a timeout releases it).
var execTimeout = 15 * time.Second

func command(stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, withWait(name, args)...)
	// A child that keeps the output pipe open must not outlive the timeout.
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%s timed out after %s: %w", name, execTimeout, ctx.Err())
	}
	return strings.TrimSpace(string(out)), err
}

// waitBins wait up to 5 s for the xtables lock with "-w 5" instead of
// failing at once while another tool (csf, fail2ban) holds it. Versions
// older than 1.6 lack "-w <seconds>", so support is probed once per binary.
var (
	waitBins = map[string]bool{"iptables": true, "ip6tables": true, "iptables-restore": true, "ip6tables-restore": true, "iptables-legacy": true, "ip6tables-legacy": true}
	waitOK   sync.Map // binary name -> bool
)

func withWait(name string, args []string) []string {
	if !waitBins[name] {
		return args
	}
	ok, probed := waitOK.Load(name)
	if !probed {
		ok = probeWait(name)
		waitOK.Store(name, ok)
	}
	if !ok.(bool) {
		return args
	}
	return append([]string{"-w", "5"}, args...)
}

func probeWait(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()
	return exec.CommandContext(ctx, name, "-w", "5", "-V").Run() == nil
}

// allowEntries is everything InfraFence must never block: reserved ranges
// are handled by isSafeIP, so this is protected IPs, public local IPs and
// the dashboard whitelist.
func (s *fwState) allowEntries() []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if n := parseNet(v); n != nil && n.IP.To4() != nil && !seen[n.String()] {
			seen[n.String()] = true
			out = append(out, n.String())
		}
	}
	for _, ip := range protectedList() {
		add(ip)
	}
	localIPsOnce.Do(func() { localIPs = collectLocalIPs() })
	for ip := range localIPs {
		if p := net.ParseIP(ip); p != nil && !isReservedIP(p) {
			add(ip)
		}
	}
	for _, a := range s.allow {
		add(a)
	}
	sort.Strings(out)
	return out
}

// desiredRules returns the exact contents of both chains as iptables -S lines.
func (s *fwState) desiredRules(ipset bool) (main []string, user []string) {
	allow := s.allowEntries()
	if ipset {
		if len(allow) > 0 {
			main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j RETURN", chainName, allowSetName))
		}
		main = append(main, subJumps()...)
		main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j DROP", chainName, banSetName))
		if s.threat != nil {
			main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j DROP", chainName, threatSetName))
		}
		for _, set := range s.geoSets("inet") {
			main = append(main, fmt.Sprintf("-A %s -m set --match-set %s src -j DROP", chainName, set))
		}
	} else {
		for _, a := range allow {
			main = append(main, fmt.Sprintf("-A %s -s %s -j RETURN", chainName, a))
		}
		main = append(main, subJumps()...)
		var bans []string
		for ip := range s.bans {
			if n := parseNet(ip); n != nil && n.IP.To4() != nil {
				bans = append(bans, n.String())
			}
		}
		sort.Strings(bans)
		for _, b := range bans {
			main = append(main, fmt.Sprintf("-A %s -s %s -j DROP", chainName, b))
		}
	}
	for _, r := range s.userRules {
		if r = unmapped(r); ruleIs4(r) && safeArgs(r) {
			user = append(user, "-A "+rulesChainName+" "+strings.Join(r, " "))
		}
	}
	return main, user
}

// geoSets returns the country sets of family ("inet" or "inet6"), sorted.
func (s *fwState) geoSets(family string) []string {
	var geo []string
	for set := range s.geo {
		if setFamily(set) == family {
			geo = append(geo, set)
		}
	}
	sort.Strings(geo)
	return geo
}

func subJumps() []string {
	return []string{
		fmt.Sprintf("-A %s -j %s", chainName, portsChainName),
		fmt.Sprintf("-A %s -j %s", chainName, egressChainName),
	}
}

// ensureSets (re)creates and repopulates the ipsets the chain references.
// A set can also survive emptied: "csf -r" with LF_IPSET=1 flushes every
// set before destroying it, and the destroy fails for a set that a rule
// still references (in the other iptables backend, say); a set left with
// fewer entries than it should have is filled again.
func (s *fwState) ensureSets() (repaired []string) {
	existing := map[string]bool{}
	if out, err := run("ipset", "list", "-n"); err == nil {
		for _, n := range strings.Fields(out) {
			existing[n] = true
		}
	}
	// Entries per set, from one listing of every set's header, read the
	// first time a set that exists may need them.
	var entries map[string]int
	count := func(name string) (int, bool) {
		if entries == nil {
			entries = setEntries()
		}
		n, ok := entries[name]
		return n, ok
	}
	if !existing[banSetName] {
		if err := createIpsetHashIP(banSetName); err == nil {
			ips, _ := s.v4Bans()
			_ = ipsetBatchAdd(banSetName, ips)
			repaired = append(repaired, "set:"+banSetName)
		}
	} else if ips, settled := s.v4Bans(); len(ips) > 0 {
		if n, ok := count(banSetName); ok && n < len(ips) {
			if err := refillSet(banSetName, ips); err != nil {
				log.Printf("[firewall] ban set: %v", err)
			} else if n < settled {
				// (A ban just recorded may not be in the set yet: the
				// ipset add follows, outside the lock. Not a repair.)
				repaired = append(repaired, "set-contents:"+banSetName)
			}
		}
	}
	allow := s.allowEntries()
	if len(allow) > 0 {
		if err := replaceNetSet(allowSetName, allow); err != nil {
			log.Printf("[firewall] allow set: %v", err)
		} else if !existing[allowSetName] {
			repaired = append(repaired, "set:"+allowSetName)
		}
	}
	if s.threat != nil {
		if what := netSetRepair(threatSetName, s.threat, existing[threatSetName], count); what != "" {
			repaired = append(repaired, what)
		}
	}
	for set, cidrs := range s.geo {
		if what := netSetRepair(set, cidrs, existing[set], count); what != "" {
			repaired = append(repaired, what)
		}
	}
	if what := s.ensureWebBlockSet(existing[webBlockSetName], count); what != "" {
		repaired = append(repaired, what)
	}
	s.egressSetErr = s.ensureEgressSet()
	if err := s.egressSetErr; err != nil {
		log.Printf("[firewall] egress set: %v", err)
	} else if !existing[egressSetName] && len(s.egress) > 0 {
		repaired = append(repaired, "set:"+egressSetName)
	}
	return repaired
}

// v4Bans are the bans the ban set holds (a hash:ip set of family inet),
// and how many of them are older than banSettle.
func (s *fwState) v4Bans() (ips []string, settled int) {
	cutoff := banNow().Add(-banSettle)
	for ip, b := range s.bans {
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			ips = append(ips, ip)
			if b.added.Before(cutoff) {
				settled++
			}
		}
	}
	sort.Strings(ips)
	return ips, settled
}

// banSettle is how long a new ban may take to reach the ban set.
const banSettle = 30 * time.Second

// netSetRepair recreates a missing hash:net set, or refills one that has
// been emptied, and names the repair ("" for none).
func netSetRepair(name string, cidrs []string, exists bool, count func(string) (int, bool)) string {
	if exists {
		if n, ok := count(name); !ok || n > 0 || len(cidrs) == 0 {
			return ""
		}
	}
	if err := replaceNetSet(name, cidrs); err != nil {
		return ""
	}
	if exists {
		return "set-contents:" + name
	}
	return "set:" + name
}

// setEntries reads every set's number of entries from the headers "ipset
// list -t" prints; a set whose count cannot be read is left out.
func setEntries() map[string]int {
	counts := map[string]int{}
	out, err := run("ipset", "list", "-t")
	if err != nil {
		return counts
	}
	name := ""
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if v, found := strings.CutPrefix(l, "Name:"); found {
			name = strings.TrimSpace(v)
		} else if v, found := strings.CutPrefix(l, "Number of entries:"); found && name != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				counts[name] = n
			}
			name = ""
		}
	}
	return counts
}

// refillSet adds ips to a set again (those still in it are kept).
func refillSet(name string, ips []string) error {
	var b strings.Builder
	for _, ip := range ips {
		fmt.Fprintf(&b, "add %s %s -exist\n", name, ip)
	}
	if out, err := runStdin(b.String(), "ipset", "restore"); err != nil {
		return fmt.Errorf("ipset restore %s: %s (%w)", name, out, err)
	}
	return nil
}

// replaceNetSet atomically replaces the contents of a hash:net set.
func replaceNetSet(name string, cidrs []string) error {
	tmp := name + "-tmp"
	size := netSetMax(len(cidrs))
	// A set that exists with a smaller maxelem cannot be created again
	// with a larger one; the swap below gives it the size of tmp.
	if err := createIpsetHashNet(name, size); err != nil && !ipsetExists(name) {
		return err
	}
	_ = destroyIpset(tmp) // a leftover may have another maxelem
	if err := createIpsetHashNet(tmp, size); err != nil {
		return err
	}
	defer destroyIpset(tmp)
	if err := flushIpset(tmp); err != nil {
		return err
	}
	if err := populateIpsetBatch(tmp, cidrs); err != nil {
		return err
	}
	if out, err := run("ipset", "swap", tmp, name); err != nil {
		return fmt.Errorf("ipset swap %s: %s (%w)", name, out, err)
	}
	return nil
}

// currentRules returns the -A lines of a chain, or ok=false if it's missing.
func currentRules(chain string) (lines []string, ok bool) {
	return currentRulesOf("iptables", chain)
}

// currentRulesOf is currentRules for iptables or ip6tables.
func currentRulesOf(bin, chain string) (lines []string, ok bool) {
	return currentRulesIn(bin, "filter", chain)
}

// currentRulesIn is currentRulesOf for a chain of any table.
func currentRulesIn(bin, table, chain string) (lines []string, ok bool) {
	args := []string{"-S", chain}
	if table != "filter" {
		args = append([]string{"-t", table}, args...)
	}
	out, err := run(bin, args...)
	if err != nil {
		return nil, false
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "-A ") {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	return lines, true
}

// errPortsEgress: iptables refused the closed-port or egress rules; every
// other chain was applied without them.
var errPortsEgress = errors.New("closed ports and egress blocks not applied")

// ourChains are rebuilt together, in this order, by syncChains.
var ourChains = []string{chainName, rulesChainName, portsChainName, egressChainName}

// syncChains makes every chain contain exactly the desired rules, atomically.
func (s *fwState) syncChains(ipset bool) (repaired []string, err error) {
	want := map[string][]string{}
	want[chainName], want[rulesChainName] = s.desiredRules(ipset)
	want[portsChainName], want[egressChainName] = s.portsEgressRules(ipset)
	key := chainsKey(want)
	withPE := true
	if key == s.peFailedKey {
		want[portsChainName], want[egressChainName] = nil, nil
		key = chainsKey(want)
		withPE = false
	}
	have := map[string][]string{}
	allPresent, same := true, key == s.lastDesired
	for _, c := range ourChains {
		lines, ok := currentRules(c)
		if !ok {
			allPresent = false
		}
		have[c] = lines
		if !equal(lines, s.applied[c]) {
			same = false
		}
	}
	if allPresent && same {
		s.peInForce = withPE
		return nil, nil
	}
	drift := s.lastDesired != "" && key == s.lastDesired
	var peErr error
	err = restoreChains(want)
	if err != nil && len(s.webBlockRules(ipset)) > 0 {
		// The closed ports do not go with the web block rules.
		s.failWebBlocksLocked(err)
		want[portsChainName], want[egressChainName] = s.portsEgressRules(ipset)
		key = chainsKey(want)
		err = restoreChains(want)
	}
	if err != nil {
		if len(want[portsChainName])+len(want[egressChainName]) == 0 {
			return nil, err
		}
		// Keep bans and rules working without the port/egress rules.
		peErr = err
		failedKey := key
		want[portsChainName], want[egressChainName] = nil, nil
		if err := restoreChains(want); err != nil {
			s.peInForce = false
			return nil, err
		}
		s.peFailedKey = failedKey
		key = chainsKey(want)
		withPE = false
	}
	s.peInForce = withPE
	s.lastDesired = key
	s.applied = map[string][]string{}
	for _, c := range ourChains {
		s.applied[c], _ = currentRules(c)
	}
	// Only report a repair when something outside the agent changed the
	// chains; rebuilding because the agent's own state changed is normal.
	if !allPresent {
		repaired = append(repaired, "chain")
	} else if drift {
		repaired = append(repaired, "chain-contents")
	}
	if peErr != nil {
		return repaired, fmt.Errorf("%w: %v", errPortsEgress, peErr)
	}
	return repaired, nil
}

func chainsKey(want map[string][]string) string { return chainsKeyOf(ourChains, want) }

func chainsKeyOf(chains []string, want map[string][]string) string {
	var b strings.Builder
	for _, c := range chains {
		b.WriteString(strings.Join(want[c], "\n"))
		b.WriteString("\n--\n")
	}
	return b.String()
}

// restoreChains replaces the contents of our chains in one iptables-restore.
func restoreChains(want map[string][]string) error {
	return restoreChainsWith("iptables-restore", ourChains, want)
}

// restoreChainsWith is restoreChains for iptables-restore or
// ip6tables-restore.
func restoreChainsWith(bin string, chains []string, want map[string][]string) error {
	var b strings.Builder
	b.WriteString("*filter\n")
	for _, c := range chains {
		fmt.Fprintf(&b, ":%s - [0:0]\n", c)
	}
	for _, c := range chains {
		for _, l := range want[c] {
			b.WriteString(l + "\n")
		}
	}
	b.WriteString("COMMIT\n")
	if out, err := runStdin(b.String(), bin, "--noflush"); err != nil {
		return fmt.Errorf("%s: %s (%w)", bin, out, err)
	}
	return nil
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mayAccept reports whether an INPUT rule can accept traffic before it
// reaches later rules: an ACCEPT, or a jump to another chain that isn't
// known to only drop (fail2ban, CrowdSec) or to be ours.
func mayAccept(line string) bool {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] != "-j" && f[i] != "-g" {
			continue
		}
		t := f[i+1]
		switch {
		case t == "ACCEPT":
			return true
		case t == "DROP" || t == "REJECT" || t == "RETURN" || t == "LOG":
			return false
		case t == chainName || t == rulesChainName || t == portsChainName || t == egressChainName || t == rawChainName:
			return false
		case strings.HasPrefix(t, "f2b-") || strings.HasPrefix(t, "fail2ban") || strings.HasPrefix(strings.ToLower(t), "crowdsec"):
			return false
		default:
			return true
		}
	}
	return false
}

func jumpArgs(comment, target string) []string {
	return []string{"-m", "comment", "--comment", comment, "-j", target}
}

func jumpLine(chain, comment, target string) string {
	return "-A " + chain + " " + strings.Join(jumpArgs(comment, target), " ")
}

// Each of the agent's jumps carries one of two comments, comment or
// comment+altSuffix ("infrafence", "infrafence-b"): a jump is moved by
// inserting it under the comment its copies do not have, then deleting the
// copies under the other one by their exact rule (iptables -D with the
// rule). Never by number: another tool inserting at position 1 between the
// listing and the delete shifts the numbers, and a delete by number then
// removed that tool's rule (or a customer's) and left the agent's old copy
// in place, a copy more at each such race (40 to 58 copies of the jump in
// INPUT were seen on hosts where a script re-inserts its chain every
// minute).
const altSuffix = "-b"

// otherComment is the comment the jump moves to from comment.
func otherComment(comment string) string {
	if base, ok := strings.CutSuffix(comment, altSuffix); ok {
		return base
	}
	return comment + altSuffix
}

// jumpComments are both comments of a jump whose base comment is comment.
func jumpComments(comment string) []string {
	return []string{comment, comment + altSuffix}
}

// jumpLines are the agent's jump from chain to target under each comment.
func jumpLines(chain, comment, target string) []string {
	var out []string
	for _, c := range jumpComments(comment) {
		out = append(out, jumpLine(chain, c, target))
	}
	return out
}

// maxJumpDeletes bounds the deletes of one comment's copies (a jump
// duplicated by earlier versions is cleaned up in one go).
const maxJumpDeletes = 500

// placeJump puts the agent's jump from chain to target at the top of chain
// and leaves exactly one copy of it there (placeJumpAt position 1).
func placeJump(bin string, table []string, chain, comment, target string, lines []string) (deleted int, err error) {
	return placeJumpAt(bin, table, chain, comment, target, lines, 1)
}

// placeJumpAt puts the agent's jump from chain to target at position pos
// (counted from 1, as iptables -I does) and leaves exactly one copy of it.
// lines is chain as just listed.
// With no copy, it is inserted at position 1 under the base comment.
// Otherwise it is inserted at position 1 under the comment of none of the
// copies, then every copy under the other comment is deleted by its exact
// rule: there is never a moment without the jump. When copies exist under
// both comments (an interrupted move), those of the comment found lower
// in the chain go first. Returns the copies deleted. pos is the only
// number used, for the insert: another tool inserting meanwhile can put
// the jump one place off, never delete a rule or leave a copy behind; the
// next check moves it again if it must.
func placeJumpAt(bin string, table []string, chain, comment, target string, lines []string, pos int) (deleted int, err error) {
	count := map[string]int{}
	first := map[string]int{}
	for i, l := range lines {
		for _, c := range jumpComments(comment) {
			if l == jumpLine(chain, c, target) {
				if count[c] == 0 {
					first[c] = i
				}
				count[c]++
			}
		}
	}
	del := func(c string) {
		args := append(append(append([]string{}, table...), "-D", chain), jumpArgs(c, target)...)
		for range maxJumpDeletes {
			if _, err := run(bin, args...); err != nil {
				return // no copy left (or iptables refused: retried at the next Ensure)
			}
			deleted++
		}
	}
	base, alt := comment, comment+altSuffix
	cur := ""
	switch {
	case count[base] > 0 && count[alt] > 0:
		lower := base
		if first[alt] > first[base] {
			lower = alt
		}
		del(lower)
		cur = otherComment(lower)
	case count[base] > 0:
		cur = base
	case count[alt] > 0:
		cur = alt
	}
	use := base
	if cur != "" {
		use = otherComment(cur)
	}
	if count[base] > 0 && count[alt] > 0 {
		// The copies deleted first may have been above pos.
		pos = max(1, pos-count[otherComment(cur)])
	}
	insert := append(append(append([]string{}, table...), "-I", chain, strconv.Itoa(pos)), jumpArgs(use, target)...)
	if out, err := run(bin, insert...); err != nil {
		return deleted, fmt.Errorf("insert %s jump: %s (%w)", chain, out, err)
	}
	if cur != "" {
		del(cur)
	}
	return deleted, nil
}

// ensureInputJumps keeps the INFRAFENCE jump ahead of the first rule that can
// ACCEPT, and the INFRAFENCE-RULES jump right after it.
func ensureInputJumps() (repaired []string, err error) {
	repaired, err = ensureJumpAhead("INPUT", jumpComment, chainName)
	if err != nil {
		return nil, err
	}
	main := jumpLines("INPUT", jumpComment, chainName)

	if _, err := run("iptables", append([]string{"-C", "INPUT"}, jumpArgs(rulesComment, rulesChainName)...)...); err != nil {
		lines, _ := currentRules("INPUT")
		pos := 1
		for i, l := range lines {
			if slices.Contains(main, l) {
				pos = i + 2
				break
			}
		}
		if out, err := run("iptables", append([]string{"-I", "INPUT", strconv.Itoa(pos)}, jumpArgs(rulesComment, rulesChainName)...)...); err != nil {
			return repaired, fmt.Errorf("insert rules jump: %s (%w)", out, err)
		}
		repaired = append(repaired, "jump:INPUT-rules")
	}
	return repaired, nil
}

// ensureJumpAhead keeps a jump from chain to target ahead of the first rule
// of chain that can ACCEPT.
func ensureJumpAhead(chain, comment, target string) (repaired []string, err error) {
	return ensureJumpAheadOf("iptables", chain, comment, target)
}

// ensureJumpAheadOf is ensureJumpAhead for iptables or ip6tables.
func ensureJumpAheadOf(bin, chain, comment, target string) (repaired []string, err error) {
	return ensureJumpAheadIn(bin, "filter", chain, comment, target)
}

// ensureJumpAheadIn is ensureJumpAheadOf for a chain of any table. A
// jump-order repair notes the chain whose jump was ahead (noteAhead).
func ensureJumpAheadIn(bin, table, chain, comment, target string) (repaired []string, err error) {
	prefix, t := "", []string(nil)
	if bin != "iptables" {
		prefix = bin + ":"
	}
	if table != "filter" {
		prefix += table + ":"
		t = []string{"-t", table}
	}
	lines, ok := currentRulesIn(bin, table, chain)
	if !ok {
		return nil, fmt.Errorf("cannot list %s", chain)
	}
	jumps := jumpLines(chain, comment, target)
	ours, firstAccept := jumpPosition(lines, jumps...)
	switch {
	case ours < 0:
		if _, err := placeJump(bin, t, chain, comment, target, lines); err != nil {
			return nil, err
		}
		repaired = append(repaired, "jump:"+prefix+chain)
	case firstAccept >= 0 && ours > firstAccept:
		deleted, err := placeJump(bin, t, chain, comment, target, lines)
		if err != nil {
			return nil, fmt.Errorf("move: %w", err)
		}
		logExtraJumps(bin, table, chain, deleted-1)
		repaired = append(repaired, "jump-order:"+prefix+chain)
		noteAhead("jump-order:"+prefix+chain, acceptersAhead(lines[firstAccept:ours]))
	case countLines(lines, jumps) > 1:
		// In place, but with copies further down (left by earlier
		// versions): one copy kept, not a repair of another tool's doing.
		deleted, err := placeJump(bin, t, chain, comment, target, lines)
		if err != nil {
			return nil, err
		}
		logExtraJumps(bin, table, chain, deleted-1)
	}
	return repaired, nil
}

// countLines counts the lines that are one of want.
func countLines(lines, want []string) int {
	n := 0
	for _, l := range lines {
		if slices.Contains(want, l) {
			n++
		}
	}
	return n
}

// logExtraJumps logs the copies of the agent's jump removed beyond the one
// a move replaces.
func logExtraJumps(bin, table, chain string, extra int) {
	if extra > 0 {
		log.Printf("[firewall] removed %d extra copies of the agent's jump in %s %s %s", extra, bin, table, chain)
	}
}

// jumpTarget returns the chain or target a rule jumps to ("" for none).
func jumpTarget(line string) string {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "-j" || f[i] == "-g" {
			return f[i+1]
		}
	}
	return ""
}

// acceptersAhead lists the targets of the rules that can ACCEPT among
// lines (those ahead of the agent's jump), comma-separated.
func acceptersAhead(lines []string) string {
	var out []string
	for _, l := range lines {
		if mayAccept(l) {
			t := jumpTarget(l)
			if t == "" {
				t = "?"
			}
			out = append(out, t)
		}
	}
	return strings.Join(out, ",")
}

// noteAhead records, for Ensure's result, which chain was ahead of the
// agent's jump. Called with fw locked (from Ensure).
func noteAhead(repair, target string) {
	if target == "" {
		return
	}
	if fw.ahead == nil {
		fw.ahead = map[string]string{}
	}
	fw.ahead[repair] = target
}

// jumpPosition returns the index in lines of the first of jumps (the
// agent's jump under either comment) and of the first rule that can
// ACCEPT, -1 for none.
func jumpPosition(lines []string, jumps ...string) (ours, firstAccept int) {
	ours, firstAccept = -1, -1
	for i, l := range lines {
		if ours < 0 && slices.Contains(jumps, l) {
			ours = i
		}
		if firstAccept < 0 && mayAccept(l) {
			firstAccept = i
		}
	}
	return ours, firstAccept
}

// ensureDockerJump protects containers with published ports: that traffic
// is forwarded, so it goes through DOCKER-USER, never INPUT.
func ensureDockerJump() (repaired []string) {
	return ensureFirstJump("iptables", dockerChain, jumpComment, chainName)
}

// ensureFirstJump keeps a jump to target in chain, when chain exists, ahead
// of the first rule there that can let traffic past the agent: an ACCEPT,
// a RETURN (DOCKER-USER is jumped to from FORWARD, whose next rules are
// Docker's own, which accept it) or a jump to a chain not known to only
// drop. Another tool's DROP rules (CrowdSec's or fail2ban's, a customer's)
// may come first: the jump above them protects nothing more, and requiring
// it first made the agent and a tool that keeps its own rule first move
// them back and forth, a restore reported every minute. A move notes what
// was ahead (noteAhead), as for INPUT.
func ensureFirstJump(bin, chain, comment, target string) (repaired []string) {
	lines, ok := currentRulesOf(bin, chain)
	if !ok {
		return nil // no Docker (yet)
	}
	prefix := ""
	if bin != "iptables" {
		prefix = bin + ":"
	}
	jumps := jumpLines(chain, comment, target)
	ours, firstPass := -1, -1
	for i, l := range lines {
		if ours < 0 && slices.Contains(jumps, l) {
			ours = i
		}
		if firstPass < 0 && passesUserChain(l) {
			firstPass = i
		}
	}
	switch {
	case ours < 0:
		if _, err := placeJump(bin, nil, chain, comment, target, lines); err != nil {
			log.Printf("[firewall] %s %s: %v", bin, chain, err)
			return nil
		}
		return []string{"jump:" + prefix + chain}
	case firstPass >= 0 && ours > firstPass:
		deleted, err := placeJump(bin, nil, chain, comment, target, lines)
		if err != nil {
			log.Printf("[firewall] %s %s: move: %v", bin, chain, err)
			return nil
		}
		logExtraJumps(bin, "filter", chain, deleted-1)
		var ahead []string
		for _, l := range lines[firstPass:ours] {
			if passesUserChain(l) {
				t := jumpTarget(l)
				if t == "" {
					t = "?"
				}
				ahead = append(ahead, t)
			}
		}
		noteAhead("jump-order:"+prefix+chain, strings.Join(ahead, ","))
		return []string{"jump-order:" + prefix + chain}
	case countLines(lines, jumps) > 1:
		deleted, err := placeJump(bin, nil, chain, comment, target, lines)
		if err != nil {
			log.Printf("[firewall] %s %s: %v", bin, chain, err)
			return nil
		}
		logExtraJumps(bin, "filter", chain, deleted-1)
	}
	return nil
}

// passesUserChain reports whether a rule of a chain jumped to from a
// built-in one (DOCKER-USER) can let traffic past the rules after it.
func passesUserChain(line string) bool {
	return mayAccept(line) || jumpTarget(line) == "RETURN"
}

// migrateLegacy removes rules that earlier versions put straight into INPUT
// and that are provably InfraFence's: DROPs matching an infrafence-* ipset.
// Anything else in INPUT (including ACCEPTs earlier versions inserted for
// protected IPs) is left alone, because it could be the customer's.
func migrateLegacy() {
	lines, ok := currentRules("INPUT")
	if !ok {
		return
	}
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		// Deleted by its exact rule, not its number (another tool may
		// insert meanwhile); such a rule never has a quoted value.
		spec, ok := strings.CutPrefix(l, "-A INPUT ")
		if ok && !strings.ContainsAny(spec, `"'`) && strings.Contains(l, "--match-set infrafence-") && strings.HasSuffix(l, "-j DROP") {
			if out, err := run("iptables", append([]string{"-D", "INPUT"}, strings.Fields(spec)...)...); err != nil {
				log.Printf("[firewall] migrate: could not remove legacy rule %q: %s", l, out)
			} else {
				log.Printf("[firewall] migrate: moved legacy rule into %s chain: %s", chainName, l)
			}
		}
	}
}

// migrateLegacyBans removes old per-IP DROP rules from INPUT, but only for
// IPs that are the agent's own bans (they now live in the INFRAFENCE chain).
func migrateLegacyBans(ips []string) {
	for _, ip := range ips {
		if _, err := run("iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"); err == nil {
			_, _ = run("iptables", "-D", "INPUT", "-s", ip, "-j", "DROP")
		}
	}
}

// EnsureResult lists what Ensure had to repair.
type EnsureResult struct {
	Repairs []string
	// First is true for the initial setup at startup (not a repair).
	First bool
	// Ahead maps each jump-order repair ("jump-order:INPUT") to the
	// targets of every rule that could ACCEPT ahead of the agent's jump,
	// comma-separated ("INPUT_imunify360"), so the guard can tell a tool's
	// periodic rebuild from a conflict.
	Ahead map[string]string
}

// Ensure makes the host's firewall match the agent's state. Safe to call
// often: it only changes what is missing or wrong.
func Ensure() (res EnsureResult, err error) {
	exempt := ruleExemptSnapshot()
	fw.Lock()
	defer fw.Unlock()
	fw.ruleExempt = exempt
	res = EnsureResult{First: !fw.initialized}
	if fw.disabled {
		return res, nil
	}
	fw.ahead = nil
	defer func() { res.Ahead, fw.ahead = fw.ahead, nil }()

	ipset := HasIpset()
	if ipset {
		res.Repairs = append(res.Repairs, fw.ensureSets()...)
		// Bans restored from the state file: an existing set (the agent
		// restarted, the host did not) may lack some of them. Retried at
		// the next Ensure until it works.
		if fw.restored {
			ips, _ := fw.v4Bans()
			if err := ipsetBatchAdd(banSetName, ips); err != nil {
				log.Printf("[firewall] restore bans: %v", err)
			} else {
				fw.restored = false
			}
		}
	}
	r, err := fw.syncChains(ipset)
	res.Repairs = append(res.Repairs, r...)
	var peErr error
	if errors.Is(err, errPortsEgress) {
		peErr, err = err, nil
	}
	if err != nil {
		return res, err
	}
	if !fw.legacyDone {
		migrateLegacy()
		fw.legacyDone = true
	}
	r, err = ensureInputJumps()
	res.Repairs = append(res.Repairs, r...)
	if err != nil {
		return res, err
	}
	r, err = ensureJumpAhead("OUTPUT", egressComment, egressChainName)
	res.Repairs = append(res.Repairs, r...)
	if err != nil {
		return res, err
	}
	res.Repairs = append(res.Repairs, ensureDockerJump()...)
	res.Repairs = append(res.Repairs, fw.ensureRaw(ipset)...)
	res.Repairs = append(res.Repairs, fw.ensurePorts6(ipset && !fw.main6.perIP)...)
	res.Repairs = append(res.Repairs, fw.ensureMain6(ipset)...)
	// Only now, and only what is in force in nf_tables.
	res.Repairs = append(res.Repairs, removeStaleLegacy(peErr == nil, fw.v6InForce, fw.main6.inForce, false)...)
	fw.initialized = true
	return res, peErr
}

// The raw-table early drop (raw.go) is not looked at here: it backs up the
// filter chain, and the guard's full Ensure, every minute, repairs it.
//
// NeedsRepair reports whether the INPUT jump to the INFRAFENCE chain is
// gone or no longer ahead of the first rule that can ACCEPT (a banned
// address would pass behind it), with one "iptables -S INPUT" (and one of
// ip6tables where the agent blocks over IPv6): cheap
// enough for the guard to ask every few seconds, so the bans are back within
// seconds of a firewall rebuild (csf -r, a ufw or firewalld reload,
// iptables-restore) instead of at the next full Ensure. An error (iptables
// failed or timed out) is not a verdict. False before the first Ensure and
// while switched off.
func NeedsRepair() (bool, error) {
	fw.Lock()
	skip, v6 := !fw.initialized || fw.disabled, fw.main6.inForce
	fw.Unlock()
	if skip {
		return false, nil
	}
	if missing, err := jumpBehind("iptables"); missing || err != nil || !v6 {
		return missing, err
	}
	return jumpBehind("ip6tables")
}

// jumpBehind is NeedsRepair for iptables or ip6tables.
func jumpBehind(bin string) (bool, error) {
	out, err := run(bin, "-S", "INPUT")
	if err != nil {
		return false, fmt.Errorf("%s -S INPUT: %s (%w)", bin, out, err)
	}
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "-A ") {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	ours, firstAccept := jumpPosition(lines, jumpLines("INPUT", jumpComment, chainName)...)
	return ours < 0 || (firstAccept >= 0 && ours > firstAccept), nil
}

// SetAllowList sets the dashboard whitelist (IPs or CIDRs). InfraFence never
// blocks them; it does not open anything in the host firewall for them.
// Egress blocks to an address the list now covers are lifted.
func SetAllowList(entries []string) {
	fw.Lock()
	changed := !equal(fw.allow, entries)
	fw.allow = append([]string{}, entries...)
	if changed {
		kept := fw.egress[:0:0]
		for _, ip := range fw.egress {
			// (Not one refused only because IPv6 is not in force now.)
			if reason := fw.egressRefusal(ip); reason != "" && reason != "ipv6_unsupported" {
				log.Printf("[firewall] egress block to %s lifted: %s", ip, reason)
				continue
			}
			kept = append(kept, ip)
		}
		fw.egress = kept
	}
	fw.Unlock()
	if changed {
		if _, err := Ensure(); err != nil {
			log.Printf("[firewall] apply allow list: %v", err)
		}
	}
}

// ErrDisabled is returned by changes refused while protection is off.
var ErrDisabled = errors.New("InfraFence protection is switched off on this server")

// Disabled reports whether protection is switched off (Disable).
func Disabled() bool {
	fw.Lock()
	defer fw.Unlock()
	return fw.disabled
}

// SetDisabled marks protection as off without touching the kernel: at
// startup, before Init, when it was switched off before the restart.
func SetDisabled(off bool) {
	fw.Lock()
	fw.disabled = off
	fw.Unlock()
}

// Disable switches InfraFence's protection off: it removes every chain,
// jump and set of its own (RemoveAll: other tools' rules and the tables are
// never touched) and keeps them out, whatever Ensure, bans, country blocks
// or threat feeds ask, until Enable. What it should enforce is kept in
// memory for Enable. It returns what was removed.
func Disable() []string {
	fw.Lock()
	fw.disabled = true
	fw.resetSnapshotsLocked()
	fw.Unlock()
	return RemoveAll()
}

// Enable switches protection back on and rebuilds the chains and sets from
// the kept state (the sync that follows brings the dashboard's).
func Enable() (EnsureResult, error) {
	fw.Lock()
	fw.disabled = false
	fw.resetSnapshotsLocked()
	fw.restored = len(fw.bans) > 0 // an existing ban set may lack them
	fw.Unlock()
	return Ensure()
}

// resetSnapshotsLocked forgets what the chains looked like, so the next
// Ensure rebuilds them all.
func (s *fwState) resetSnapshotsLocked() {
	s.lastDesired, s.applied = "", nil
	s.peFailedKey, s.peInForce = "", false
	s.v6Desired, s.v6Applied, s.v6FailedKey, s.v6InForce = "", nil, "", false
	s.main6 = main6State{}
	s.rawDesired, s.rawApplied, s.rawFailedKey, s.rawInForce = "", nil, "", false
	s.legacyDone = true
	clear(s.webBlocks)
	s.webBlockUsed, s.webBlockSet, s.webBlockFailedAt = false, false, time.Time{}
	s.webBlockUsed6, s.webBlockSet6, s.webBlock6FailedAt = false, false, time.Time{}
}

// RestoreAllowList sets the allow list saved before a restart, before Init,
// so the first setup already exempts it (SetAllowList would set the firewall
// up at once).
func RestoreAllowList(entries []string) {
	fw.Lock()
	fw.allow = append([]string{}, entries...)
	fw.Unlock()
}

// RemoveAll removes every chain, jump and set InfraFence created. Used by
// "infrafence-agent uninstall --clean".
func RemoveAll() []string {
	done := removeChainsOf("iptables")
	migrateLegacy()
	if hasIp6tables() {
		done = append(done, removeMain6Of("ip6tables")...)
	}
	done = append(done, removePorts6()...)
	done = append(done, removeStaleLegacy(true, true, true, true)...)
	if HasIpset() {
		if out, err := run("ipset", "list", "-n"); err == nil {
			for _, n := range strings.Fields(out) {
				if strings.HasPrefix(n, "infrafence-") {
					if _, err := run("ipset", "destroy", n); err == nil {
						done = append(done, "set:"+n)
					}
				}
			}
		}
	}
	return done
}

// removeChainsOf removes the agent's IPv4 jumps and chains with bin
// (iptables, or iptables-legacy for a backend the host left).
func removeChainsOf(bin string) []string {
	prefix := ""
	if bin != "iptables" {
		prefix = bin + ":"
	}
	var done []string
	for _, c := range []struct{ chain, comment, target string }{
		{"INPUT", jumpComment, chainName},
		{"INPUT", rulesComment, rulesChainName},
		{dockerChain, jumpComment, chainName},
		{"OUTPUT", egressComment, egressChainName},
	} {
		for _, comment := range jumpComments(c.comment) {
			for range maxJumpDeletes {
				if _, err := run(bin, append([]string{"-D", c.chain}, jumpArgs(comment, c.target)...)...); err != nil {
					break
				}
				done = append(done, "jump:"+prefix+c.chain+"->"+c.target)
			}
		}
	}
	// Flush all first: INFRAFENCE jumps to the ports and egress chains.
	var flushed []string
	for _, ch := range ourChains {
		if _, err := run(bin, "-F", ch); err == nil {
			flushed = append(flushed, ch)
		}
	}
	for _, ch := range flushed {
		_, _ = run(bin, "-X", ch)
		done = append(done, "chain:"+prefix+ch)
	}
	return append(done, removeRawOf(bin)...)
}

// The x_tables (legacy) tables loaded in the kernel, one name a line.
var (
	legacyTables4 = "/proc/net/ip_tables_names"
	legacyTables6 = "/proc/net/ip6_tables_names"
)

// legacyKeptLogged: the rules kept in the legacy backend for Docker were
// logged (once a run: Ensure looks every minute). Read with fw locked.
var legacyKeptLogged bool

// removeStaleLegacy removes the agent's chains from the legacy backend
// when iptables (ip6tables for IPv6) is now the nf_tables one: on Fedora
// "dnf install iptables" gives iptables-legacy, and CSF's installer
// switches the iptables command to iptables-nft once that is installed.
// The agent then rebuilds everything in nf_tables, and the legacy copy is
// stale: it keeps closed ports and dashboard rules that were changed since,
// and its references keep the sets from being destroyed. Only ever the
// agent's own jumps and chains, and only where the nf_tables copy is in
// force (v4, ports6, main6: false while its rules were refused there, so the legacy
// copy stays the one that works). Left alone while Docker's DOCKER-USER
// chain is only in legacy (Docker still runs on that backend until it
// restarts): there the legacy jump is what protects published ports;
// uninstall removes them all the same. Nothing when the legacy filter table is not loaded (listing it would load
// it).
func removeStaleLegacy(v4, ports6, main6, uninstall bool) []string {
	v4 = v4 && tableLoaded(legacyTables4, "filter")
	v6 := (ports6 || main6) && tableLoaded(legacyTables6, "filter")
	if !v4 && !v6 {
		return nil
	}
	isNft := func(bin string) bool {
		out, err := run(bin, "-V")
		return err == nil && strings.Contains(out, "nf_tables")
	}
	legacy := func(bin string) string {
		out, err := run(bin, "-S")
		if err != nil || !strings.Contains(out, chainName) {
			return ""
		}
		return out
	}
	// Docker still on legacy: our jump from its DOCKER-USER is there, and
	// the nf_tables backend has no DOCKER-USER chain.
	dockerOnLegacy := func(bin, legacyRules, comment, target string) bool {
		if uninstall {
			return false
		}
		_, nftDocker := currentRulesOf(bin, dockerChain)
		if nftDocker {
			return false
		}
		for _, j := range jumpLines(dockerChain, comment, target) {
			if strings.Contains(legacyRules, j) {
				return true
			}
		}
		return false
	}
	var done []string
	if v4 && isNft("iptables") {
		if out := legacy("iptables-legacy"); out != "" {
			if dockerOnLegacy("iptables", out, jumpComment, chainName) {
				if !legacyKeptLogged {
					legacyKeptLogged = true
					log.Printf("[firewall] the agent's rules are also in the iptables-legacy backend, kept while Docker uses it")
				}
			} else {
				done = append(done, removeChainsOf("iptables-legacy")...)
			}
		}
	}
	if v6 && isNft("ip6tables") {
		if out := legacy("ip6tables-legacy"); out != "" {
			if main6 && !dockerOnLegacy("ip6tables", out, jumpComment, chainName) {
				done = append(done, removeMain6Of("ip6tables-legacy")...)
			}
			if ports6 && !dockerOnLegacy("ip6tables", out, ports6Comment, portsChainName) {
				done = append(done, removePorts6Of("ip6tables-legacy")...)
			}
		}
	}
	if len(done) > 0 {
		log.Printf("[firewall] removed the agent's stale rules from the iptables-legacy backend (iptables is nf_tables now): %v", done)
	}
	return done
}

func tableLoaded(file, table string) bool {
	data, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(l) == table {
			return true
		}
	}
	return false
}
