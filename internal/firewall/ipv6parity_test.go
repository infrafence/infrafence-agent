package firewall

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// withIp6tablesInstalled fakes whether the ip6tables command exists.
func withIp6tablesInstalled(t *testing.T, installed bool) {
	t.Helper()
	old := ip6tablesInstalled
	ip6tablesInstalled = func() bool { return installed }
	t.Cleanup(func() { ip6tablesInstalled = old })
}

func TestSetFamilyOfCountrySets(t *testing.T) {
	for name, want := range map[string]string{
		ipsetSetName("IT"):       "inet",
		ipsetSetName("IT") + "6": "inet6",
		webBlockSet6Name:         "inet6",
		egressSet6Name:           "inet6",
		egressSetName:            "inet",
		egressSet6Name + "-tmp":  "inet6",
	} {
		if got := setFamily(name); got != want {
			t.Errorf("setFamily(%s) = %s, want %s", name, got, want)
		}
	}
	if b := bootSetFor(ipsetSetName("IT") + "6"); b.family != "inet6" || b.typ != "hash:net" {
		t.Errorf("boot set of an IPv6 country set: %+v", b)
	}
	if b := bootSetFor(webBlockSet6Name); b.family != "inet6" || b.typ != "hash:ip" {
		t.Errorf("boot set of the IPv6 web block set: %+v", b)
	}
}

// Each family's country sets, threat feed and egress blocks go to its own
// chains, after the allow list.
func TestCountryEgressAndThreatByFamily(t *testing.T) {
	s := &fwState{
		allow:   []string{"2a00:99::/48"},
		bans:    map[string]banEntry{},
		threat6: []string{"2a00:bad::/32"},
		geo: map[string][]string{
			ipsetSetName("XX"):       {"198.51.100.0/24"},
			ipsetSetName("XX") + "6": {"2001:db8::/32"},
		},
		egress: []string{"203.0.113.5", "2a00:77::9"},
	}
	main4, _ := s.desiredRules(true)
	_, egress4 := s.portsEgressRules(false)
	all4 := strings.Join(append(main4, egress4...), "\n")
	if strings.Contains(all4, ipsetSetName("XX")+"6") || strings.Contains(all4, "2a00:77::9") {
		t.Errorf("IPv6 sets or addresses in iptables:\n%s", all4)
	}
	if !strings.Contains(all4, "-d 203.0.113.5/32 -j DROP") {
		t.Errorf("IPv4 egress block missing:\n%s", all4)
	}

	main, _, egress := s.desiredRules6(true)
	allow := lineIndex(main, "-A INFRAFENCE -m set --match-set "+allowSet6Name+" src -j RETURN")
	geo := lineIndex(main, "-A INFRAFENCE -m set --match-set "+ipsetSetName("XX")+"6 src -j DROP")
	threat := lineIndex(main, "-A INFRAFENCE -m set --match-set "+threatSet6Name+" src -j DROP")
	if allow < 0 || geo < allow || threat < allow || lineIndex(main, "-A INFRAFENCE -m set --match-set "+ipsetSetName("XX")+" src -j DROP") >= 0 {
		t.Errorf("IPv6 chain:\n%s", strings.Join(main, "\n"))
	}
	if main[0] != "-A INFRAFENCE -j INFRAFENCE-EGRESS" {
		t.Errorf("containers' traffic does not reach the egress blocks first: %v", main[:1])
	}
	if !slices.Equal(egress, []string{"-A INFRAFENCE-EGRESS -m set --match-set " + egressSet6Name + " dst -j DROP"}) {
		t.Errorf("IPv6 egress with sets: %v", egress)
	}

	// Without sets: one rule per blocked address, no country nor feed.
	main, _, egress = s.desiredRules6(false)
	if strings.Contains(strings.Join(main, "\n"), "--match-set") {
		t.Errorf("sets without ipset:\n%s", strings.Join(main, "\n"))
	}
	if !slices.Equal(egress, []string{"-A INFRAFENCE-EGRESS -d 2a00:77::9/128 -j DROP"}) {
		t.Errorf("IPv6 egress without sets: %v", egress)
	}
}

func TestWebBlockRulesByFamily(t *testing.T) {
	s := &fwState{webBlocks: map[string]time.Time{"203.0.113.7": {}, "2a00:77::7": {}}}
	s.webBlockUsed, s.webBlockSet = true, true
	p4, _ := s.portsEgressRules(false)
	if strings.Contains(strings.Join(p4, "\n"), "2a00:77::7") {
		t.Errorf("IPv6 address in iptables: %v", p4)
	}
	if s.ports6Rules(true) != nil {
		t.Errorf("IPv6 rules without an IPv6 blocked address: %v", s.ports6Rules(true))
	}
	s.webBlockUsed6 = true
	if s.ports6Rules(true) != nil {
		t.Errorf("rules on an IPv6 set that is not there: %v", s.ports6Rules(true))
	}
	s.webBlockSet6 = true
	for ipset, match := range map[bool]string{true: "-m set --match-set " + webBlockSet6Name + " src", false: "-s 2a00:77::7/128"} {
		p := s.ports6Rules(ipset)
		if len(p) == 0 || p[0] != "-A INFRAFENCE-PORTS -i lo -j RETURN" {
			t.Fatalf("ipset=%v: loopback must be exempt first: %v", ipset, p)
		}
		allowed := lineIndex(p, "-A INFRAFENCE-PORTS -s fe80::/10 -j RETURN")
		drops := 0
		for i, l := range p {
			if strings.HasSuffix(l, "-j DROP") {
				drops++
				if i < allowed || !strings.Contains(l, match) || strings.Contains(l, "203.0.113.7") || !strings.Contains(l, "--ctdir ORIGINAL") {
					t.Errorf("ipset=%v: %s", ipset, l)
				}
			}
		}
		if drops != 3 {
			t.Errorf("ipset=%v: %d drops, want 3: %v", ipset, drops, p)
		}
	}
	if got := s.webBlockIPs(true); !slices.Equal(got, []string{"2a00:77::7"}) {
		t.Errorf("IPv6 blocked addresses: %v", got)
	}

	// A refusal over IPv6 leaves the IPv4 blocks alone.
	s.failWebBlocks6Locked(errWebBlock)
	if _, ok := s.webBlocks["203.0.113.7"]; !ok || !s.webBlockUsed || len(s.webBlocks) != 1 || s.webBlockUsed6 {
		t.Errorf("after an IPv6 failure: %v used=%v used6=%v", s.webBlocks, s.webBlockUsed, s.webBlockUsed6)
	}
}

func TestWebBlockIPv6WithoutIp6tables(t *testing.T) {
	withIp6tablesInstalled(t, false)
	if err := WebBlock("2a00:77::8", time.Now().Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "IPv6") {
		t.Fatalf("an IPv6 block where nothing can be blocked over IPv6: %v", err)
	}
	fw.Lock()
	_, held := fw.webBlocks["2a00:77::8"]
	fw.Unlock()
	if held {
		t.Error("the refused address is held")
	}
}

func TestEgressRefusal6(t *testing.T) {
	withIp6tablesInstalled(t, true)
	s := &fwState{allow: []string{"2a00:99::/48"}}
	for ip, want := range map[string]string{
		"2a00:77::9":           "",
		"::ffff:203.0.113.5":   "", // IPv4, written as IPv6
		"fd00::1":              "private_target",
		"fe80::1":              "private_target",
		"::1":                  "private_target",
		"ff02::1":              "private_target",
		"::":                   "private_target",
		"2a00:99::5":           "allowlisted_target",
		"2a00:99:0:1:2:3:4:5x": "invalid",
	} {
		if got := s.egressRefusal(ip); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	// Where nothing can be blocked over IPv6.
	s.main6 = main6State{tried: true}
	if got := s.egressRefusal("2a00:77::9"); got != "ipv6_unsupported" {
		t.Errorf("IPv6 not in force: %q", got)
	}
	withIp6tablesInstalled(t, false)
	s.main6 = main6State{}
	if got := s.egressRefusal("2a00:77::9"); got != "ipv6_unsupported" {
		t.Errorf("no ip6tables: %q", got)
	}
}

// The IPv6 egress blocks are reported in force only while they are.
func TestPortsEgressIPv6InForce(t *testing.T) {
	fw.Lock()
	saved := struct {
		egress   []string
		pe       bool
		main6    main6State
		egErr    error
		disabled bool
	}{fw.egress, fw.peInForce, fw.main6, fw.egressSetErr, fw.disabled}
	fw.egress, fw.peInForce, fw.egressSetErr = []string{"203.0.113.5", "2a00:77::9"}, true, nil
	fw.main6 = main6State{tried: true}
	fw.Unlock()
	t.Cleanup(func() {
		fw.Lock()
		fw.egress, fw.peInForce, fw.main6, fw.egressSetErr, fw.disabled = saved.egress, saved.pe, saved.main6, saved.egErr, saved.disabled
		fw.Unlock()
	})
	if _, e := PortsEgress(); !slices.Equal(e, []string{"203.0.113.5"}) {
		t.Errorf("IPv6 not in force: %v", e)
	}
	fw.Lock()
	fw.main6.inForce = true
	fw.Unlock()
	if _, e := PortsEgress(); !slices.Equal(e, []string{"203.0.113.5", "2a00:77::9"}) {
		t.Errorf("IPv6 in force: %v", e)
	}
}

// A block for everyone over IPv6 spares the SSH addresses the agent
// protects, besides the whitelist.
func TestMain6BlockForEveryoneSparesSSHLogins(t *testing.T) {
	f := withMain6(t, [][]string{strings.Fields("-p tcp --dport 22 -j DROP")})
	SetRuleExempt(func() []string { return []string{"2a00:55::1", "198.51.100.4", "fd00::2", "junk"} })
	t.Cleanup(func() {
		SetRuleExempt(nil)
		fw.Lock()
		fw.ruleExempt = nil
		fw.Unlock()
	})
	snapshot := func() {
		exempt := ruleExemptSnapshot()
		fw.Lock()
		fw.ruleExempt = exempt
		fw.Unlock()
	}
	snapshot()
	ensureMain6Now()
	r := f.chains[rulesChainName]
	spared, block := lineIndex(r, "-A INFRAFENCE-RULES -s 2a00:55::1/128 -j RETURN"), lineIndex(r, "-A INFRAFENCE-RULES -p tcp --dport 22 -j DROP")
	if spared < 0 || block < spared || strings.Contains(strings.Join(r, "\n"), "198.51.100.4") {
		t.Errorf("rules: %v", r)
	}

	// ::/0 is everyone too.
	f = withMain6(t, [][]string{strings.Fields("-s ::/0 -j DROP")})
	snapshot()
	ensureMain6Now()
	if lineIndex(f.chains[rulesChainName], "-A INFRAFENCE-RULES -s 2a00:55::1/128 -j RETURN") < 0 {
		t.Errorf("::/0 rule: %v", f.chains[rulesChainName])
	}

	// A rule with an IPv6 source spares nobody by itself, and nothing is
	// read for it.
	f = withMain6(t, [][]string{strings.Fields("-s 2a00:66::/32 -j DROP")})
	if ruleExemptSnapshot() != nil {
		t.Error("SSH addresses read for a rule that needs none")
	}
	snapshot()
	ensureMain6Now()
	if lineIndex(f.chains[rulesChainName], "-A INFRAFENCE-RULES -s 2a00:55::1/128 -j RETURN") >= 0 {
		t.Errorf("rules: %v", f.chains[rulesChainName])
	}
}

// A dashboard rule whose arguments would add words or lines to
// iptables-restore's input goes to neither family.
func TestUnsafeRuleArgs(t *testing.T) {
	for _, r := range [][]string{
		{"-p", "tcp\n-P INPUT ACCEPT", "-j", "DROP"},
		{"-p", "tcp -j ACCEPT", "-j", "DROP"},
		{"-p", "", "-j", "DROP"},
	} {
		if safeArgs(r) || ruleArgs6(r) != nil {
			t.Errorf("unsafe rule accepted: %q", r)
		}
		s := &fwState{bans: map[string]banEntry{}, userRules: [][]string{r}}
		if _, user := s.desiredRules(false); len(user) != 0 {
			t.Errorf("unsafe rule in iptables: %q", user)
		}
	}
	if !safeArgs(strings.Fields("-s 2a00:66::/32 -p tcp --dport 22 -j DROP")) {
		t.Error("a normal rule refused")
	}
}

// A failed IPv6 egress set leaves the egress rule out, not the chain.
func TestEgress6SetFailureLeavesTheRuleOut(t *testing.T) {
	s := &fwState{bans: map[string]banEntry{}, egress: []string{"2a00:77::9"}}
	s.main6.egressSetErr = errWebBlock
	if _, _, egress := s.desiredRules6(true); len(egress) != 0 {
		t.Errorf("egress rule on a set that failed: %v", egress)
	}
	if _, _, egress := s.desiredRules6(false); len(egress) != 1 {
		t.Errorf("per-address egress rule left out: %v", egress)
	}
}

func TestSplitFamilies(t *testing.T) {
	v4, v6 := splitFamilies([]string{"198.51.100.0/24", "2001:db8::/32", "203.0.113.0/24"})
	if !slices.Equal(v4, []string{"198.51.100.0/24", "203.0.113.0/24"}) || !slices.Equal(v6, []string{"2001:db8::/32"}) {
		t.Errorf("%v %v", v4, v6)
	}
}

// Refused dashboard rules are not tried again when only the bans change,
// until rulesRetryEvery has passed.
func TestMain6RefusedRulesNotRetriedOnBanChanges(t *testing.T) {
	withMain6(t, [][]string{strings.Fields("-s 2a00:bad:: -j DROP")}, "2a00:77::5")
	restore, tries := runStdin, 0
	runStdin = func(stdin, name string, args ...string) (string, error) {
		if strings.Contains(stdin, "2a00:bad::") {
			tries++
			return "", errWebBlock
		}
		return restore(stdin, name, args...)
	}
	ensureMain6Now()
	fw.Lock()
	fw.bans["2a00:77::6"] = banEntry{}
	fw.Unlock()
	ensureMain6Now()
	if tries != 1 {
		t.Errorf("refused rules tried %d times", tries)
	}
	now := banNow
	banNow = func() time.Time { return now().Add(rulesRetryEvery + time.Minute) }
	t.Cleanup(func() { banNow = now })
	fw.Lock()
	fw.bans["2a00:77::7"] = banEntry{}
	fw.Unlock()
	ensureMain6Now()
	if tries != 2 {
		t.Errorf("refused rules not tried again after %s (%d)", rulesRetryEvery, tries)
	}
}
