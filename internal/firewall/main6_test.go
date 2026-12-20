package firewall

import (
	"fmt"
	"strings"
	"testing"
)

func TestRuleArgs6(t *testing.T) {
	for _, c := range []struct {
		rule string
		v4   bool
		want string // "" for no IPv6 rule
	}{
		{"-s 2a00:77::5 -j DROP", false, "-s 2a00:77::5 -j DROP"},
		{"-s 2a00:77::5 -j ACCEPT", false, "-s 2a00:77::5 -j ACCEPT"},
		{"-s 2a00:77::5 -p icmp -j DROP", false, "-s 2a00:77::5 -p ipv6-icmp -j DROP"},
		{"-s 203.0.113.5 -j DROP", true, ""},
		{"-p tcp --dport 25 -j DROP", true, "-p tcp --dport 25 -j DROP"},
		// No source: opens nothing over IPv6 by itself.
		{"-p tcp --dport 22 -j ACCEPT", true, ""},
		{"-p icmp -j DROP", true, ""},
	} {
		args := strings.Fields(c.rule)
		if got := ruleIs4(args); got != c.v4 {
			t.Errorf("%s: ruleIs4 = %v", c.rule, got)
		}
		if got := strings.Join(ruleArgs6(args), " "); got != c.want {
			t.Errorf("%s: IPv6 rule %q, want %q", c.rule, got, c.want)
		}
		if strings.Join(args, " ") != c.rule {
			t.Errorf("%s: the rule itself changed to %v", c.rule, args)
		}
	}
}

// withMain6 fakes ip6tables, without ipset, with the given rules and bans.
func withMain6(t *testing.T, rules [][]string, bans ...string) *fake6 {
	t.Helper()
	f := withFake6(t, true)
	resetBans(t)
	fw.Lock()
	saved, savedRules := fw.main6, fw.userRules
	fw.main6, fw.userRules = main6State{}, rules
	for _, b := range bans {
		fw.bans[b] = banEntry{}
	}
	fw.Unlock()
	t.Cleanup(func() {
		fw.Lock()
		fw.main6, fw.userRules = saved, savedRules
		fw.Unlock()
	})
	return f
}

func ensureMain6Now() []string {
	fw.Lock()
	defer fw.Unlock()
	return fw.ensureMain6(false)
}

func TestMain6Chains(t *testing.T) {
	f := withMain6(t, [][]string{strings.Fields("-p tcp --dport 25 -j DROP")}, "2a00:77::5", "203.0.113.9")
	f.chains[dockerChain] = []string{"-A DOCKER-USER -j RETURN"}
	if r := ensureMain6Now(); len(r) != 0 {
		t.Errorf("the first run reported repairs: %v", r)
	}
	if !IPv6InForce() {
		t.Fatal("not in force")
	}
	main := f.chains[chainName]
	ban := lineIndex(main, "-A INFRAFENCE -s 2a00:77::5/128 -j DROP")
	if ban < 0 || strings.Contains(strings.Join(main, "\n"), "203.0.113.9") {
		t.Fatalf("bans: %v", main)
	}
	// What keeps IPv6 working passes before any ban.
	for _, want := range []string{"-i lo", "-s fe80::/10", "--icmpv6-type 2", "--icmpv6-type 135", "--icmpv6-type 136"} {
		found := false
		for _, l := range main[:ban] {
			found = found || strings.Contains(l, want+" -j RETURN")
		}
		if !found {
			t.Errorf("%q does not pass before the bans: %v", want, main)
		}
	}
	in := f.chains["INPUT"]
	if in[0] != jumpLine("INPUT", jumpComment, chainName) || in[1] != jumpLine("INPUT", rulesComment, rulesChainName) {
		t.Errorf("INPUT: %v", in)
	}
	if f.chains[dockerChain][0] != jumpLine(dockerChain, jumpComment, chainName) {
		t.Errorf("DOCKER-USER: %v", f.chains[dockerChain])
	}

	if r := ensureMain6Now(); len(r) != 0 {
		t.Errorf("nothing changed, repairs %v", r)
	}
	f.chains["INPUT"], f.chains[chainName] = nil, nil
	if r := strings.Join(ensureMain6Now(), ","); !strings.Contains(r, "chain-contents:ip6tables:"+chainName) || !strings.Contains(r, "jump") {
		t.Errorf("repairs: %s", r)
	}

	removeMain6Of("ip6tables")
	if len(f.chains["INPUT"]) != 0 || len(f.chains["OUTPUT"]) != 0 || len(f.chains[dockerChain]) != 1 || len(f.chains) != 3 {
		t.Errorf("after uninstall: %v", f.chains)
	}
}

// Closed ports come before the dashboard's rules, which may ACCEPT.
func TestMain6JumpOrderWithClosedPorts(t *testing.T) {
	f := withMain6(t, nil)
	fw.Lock()
	fw.closedPorts = []int{6379}
	fw.Unlock()
	for i := 0; i < 3; i++ {
		fw.Lock()
		p := fw.ensurePorts6(true)
		m := fw.ensureMain6(false)
		fw.Unlock()
		if i > 0 && len(p)+len(m) > 0 {
			t.Errorf("run %d moved the jumps again: %v %v", i, p, m)
		}
	}
	in := f.chains["INPUT"]
	ports, rules := lineIndex(in, jumpLine("INPUT", ports6Comment, portsChainName)), lineIndex(in, jumpLine("INPUT", rulesComment, rulesChainName))
	if ports < 0 || rules < ports {
		t.Errorf("INPUT: %v", in)
	}
}

// A dashboard rule ip6tables refuses does not take the bans with it.
func TestMain6RefusedRuleKeepsBans(t *testing.T) {
	f := withMain6(t, [][]string{strings.Fields("-s 2a00:bad:: -j DROP")}, "2a00:77::5")
	restore, calls := runStdin, 0
	runStdin = func(stdin, name string, args ...string) (string, error) {
		calls++
		if strings.Contains(stdin, "2a00:bad::") {
			return "", fmt.Errorf("refused")
		}
		return restore(stdin, name, args...)
	}
	ensureMain6Now()
	if !IPv6InForce() || lineIndex(f.chains[chainName], "-A INFRAFENCE -s 2a00:77::5/128 -j DROP") < 0 {
		t.Fatalf("ban not in force: %v", f.chains)
	}
	before := calls
	ensureMain6Now()
	if calls != before {
		t.Error("the refused rules are tried again at every run")
	}
}

func TestMain6Missing(t *testing.T) {
	withMain6(t, nil, "2a00:77::5")
	hasIp6tables = func() bool { return false }
	if r := ensureMain6Now(); len(r) != 0 || IPv6InForce() {
		t.Errorf("without ip6tables: %v", r)
	}
}

// A failure that passes (a lock, a set missing for a moment) does not leave
// the dashboard's rules out afterwards.
func TestMain6PassingFailureKeepsRules(t *testing.T) {
	f := withMain6(t, [][]string{strings.Fields("-p tcp --dport 25 -j DROP")})
	restore := runStdin
	runStdin = func(string, string, ...string) (string, error) { return "", fmt.Errorf("lock") }
	ensureMain6Now()
	if IPv6InForce() {
		t.Fatal("in force after a failed restore")
	}
	if _, err := BanIPOnce("2a00:77::6"); err == nil {
		t.Error("a ban that blocks nothing was accepted")
	}
	runStdin = restore
	ensureMain6Now()
	if !strings.Contains(strings.Join(f.chains[rulesChainName], "\n"), "--dport 25 -j DROP") {
		t.Errorf("rules left out: %v", f.chains[rulesChainName])
	}
}

// Where inet6 sets are refused each ban is a rule.
func TestMain6WithoutInet6Sets(t *testing.T) {
	f := withMain6(t, nil, "2a00:77::5")
	fw.Lock()
	fw.ensureMain6(true) // the fake has no ipset command
	perIP := fw.main6.perIP
	fw.Unlock()
	if !perIP || !IPv6InForce() || lineIndex(f.chains[chainName], "-A INFRAFENCE -s 2a00:77::5/128 -j DROP") < 0 {
		t.Fatalf("perIP %v: %v", perIP, f.chains[chainName])
	}
}

func TestMain6BlockForEveryoneSparesWhitelist(t *testing.T) {
	f := withMain6(t, [][]string{strings.Fields("-p tcp --dport 22 -j DROP")})
	fw.Lock()
	fw.allow = []string{"2a00:99::1"}
	fw.Unlock()
	ensureMain6Now()
	r := f.chains[rulesChainName]
	allow, block := lineIndex(r, "-A INFRAFENCE-RULES -s 2a00:99::1/128 -j RETURN"), lineIndex(r, "-A INFRAFENCE-RULES -p tcp --dport 22 -j DROP")
	if allow < 0 || block < allow {
		t.Errorf("rules: %v", r)
	}
}

func TestMappedRuleIsIPv4(t *testing.T) {
	r := unmapped(strings.Fields("-s ::ffff:203.0.113.5 -j DROP"))
	if strings.Join(r, " ") != "-s 203.0.113.5 -j DROP" || !ruleIs4(r) || ruleArgs6(r) != nil {
		t.Errorf("%v", r)
	}
	if ruleArgs6(strings.Fields("-s fe80::1%eth0 -j DROP")) != nil {
		t.Error("an address with a zone reached ip6tables")
	}
}
