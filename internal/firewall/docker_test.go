package firewall

import (
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeTables simulates the filter chains of iptables and ip6tables as
// "-S" prints them: -S, -I chain 1 <rule>, -D chain <number>, -D chain
// <rule> (the first copy; an error when none), -C. Before each command,
// other (when set) plays another tool changing the chains meanwhile.
type fakeTables struct {
	chains map[string][]string // "iptables INPUT" -> rules, nil: no chain
	cmds   []string
	other  func(cmd string)
}

func fakeIptables(t *testing.T, chains map[string][]string) *fakeTables {
	t.Helper()
	f := &fakeTables{chains: chains}
	oldRun := run
	run = func(name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		f.cmds = append(f.cmds, c)
		if f.other != nil {
			f.other(c)
		}
		return f.do(name, args)
	}
	t.Cleanup(func() { run = oldRun })
	return f
}

var errNoMatch = errors.New("exit status 1")

func (f *fakeTables) do(bin string, args []string) (string, error) {
	if len(args) < 2 {
		return "", nil
	}
	key := bin + " " + args[1]
	rules, ok := f.chains[key]
	if !ok {
		return "iptables: No chain/target/match by that name.", errNoMatch
	}
	rule := "-A " + args[1] + " " + strings.Join(args[2:], " ")
	switch args[0] {
	case "-S":
		return strings.Join(append([]string{"-N " + args[1]}, rules...), "\n"), nil
	case "-I":
		pos, _ := strconv.Atoi(args[2])
		pos = min(max(pos, 1), len(rules)+1)
		rule = "-A " + args[1] + " " + strings.Join(args[3:], " ")
		f.chains[key] = slices.Insert(slices.Clone(rules), pos-1, rule)
	case "-C":
		if !slices.Contains(rules, rule) {
			return "", errNoMatch
		}
	case "-D":
		if n, err := strconv.Atoi(args[2]); err == nil && len(args) == 3 {
			if n < 1 || n > len(rules) {
				return "", errNoMatch
			}
			f.chains[key] = slices.Delete(slices.Clone(rules), n-1, n)
			return "", nil
		}
		i := slices.Index(rules, rule)
		if i < 0 {
			return "", errNoMatch
		}
		f.chains[key] = slices.Delete(slices.Clone(rules), i, i+1)
	}
	return "", nil
}

// base gives each of the agent's jumps its base comment, so a test can
// compare chains whatever comment a move left.
func base(rules []string) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = altCommentRe.ReplaceAllString(r, "--comment $1 ")
	}
	return out
}

var altCommentRe = regexp.MustCompile(`--comment (infrafence\S*)` + altSuffix + ` `)

func TestEnsureDockerJump(t *testing.T) {
	ours := jumpLine(dockerChain, jumpComment, chainName)
	for _, tc := range []struct {
		name   string
		chain  []string
		repair []string
		ahead  string
		after  []string
	}{
		{"no Docker", nil, nil, "", nil},
		{"first already", []string{ours, "-A DOCKER-USER -j RETURN"}, nil, "", []string{ours, "-A DOCKER-USER -j RETURN"}},
		{"missing", []string{"-A DOCKER-USER -j RETURN"}, []string{"jump:DOCKER-USER"}, "", []string{ours, "-A DOCKER-USER -j RETURN"}},
		// Another tool keeping its DROP rules first: left alone, not a
		// restore every minute.
		{"behind DROPs", []string{
			"-A DOCKER-USER -m set --match-set crowdsec-blacklists-0 src -j DROP",
			"-A DOCKER-USER -s 203.0.113.9/32 -j DROP",
			"-A DOCKER-USER -j f2b-docker",
			ours,
		}, nil, "", nil},
		{"behind a RETURN", []string{"-A DOCKER-USER -s 10.0.0.0/8 -j RETURN", ours},
			[]string{"jump-order:DOCKER-USER"}, "RETURN", []string{ours, "-A DOCKER-USER -s 10.0.0.0/8 -j RETURN"}},
		{"behind an ACCEPT", []string{"-A DOCKER-USER -j customer-docker", "-A DOCKER-USER -p tcp --dport 22 -j ACCEPT", ours},
			[]string{"jump-order:DOCKER-USER"}, "customer-docker,ACCEPT", []string{ours, "-A DOCKER-USER -j customer-docker", "-A DOCKER-USER -p tcp --dport 22 -j ACCEPT"}},
		// A copy left by an interrupted run goes too; the other rules stay.
		{"behind an ACCEPT, twice", []string{"-A DOCKER-USER -j ACCEPT", ours, "-A DOCKER-USER -s 192.0.2.1/32 -j DROP", ours},
			[]string{"jump-order:DOCKER-USER"}, "ACCEPT", []string{ours, "-A DOCKER-USER -j ACCEPT", "-A DOCKER-USER -s 192.0.2.1/32 -j DROP"}},
		// In place with copies further down: one kept, not a repair.
		{"duplicated in place", []string{ours, "-A DOCKER-USER -j DROP", ours, ours}, nil, "", []string{ours, "-A DOCKER-USER -j DROP"}},
	} {
		chains := map[string][]string{}
		if tc.chain != nil {
			chains["iptables "+dockerChain] = slices.Clone(tc.chain)
		}
		f := fakeIptables(t, chains)
		fw.ahead = nil
		got := ensureDockerJump()
		if !reflect.DeepEqual(got, tc.repair) {
			t.Errorf("%s: repairs %v, want %v", tc.name, got, tc.repair)
		}
		if a := fw.ahead["jump-order:DOCKER-USER"]; a != tc.ahead {
			t.Errorf("%s: ahead %q, want %q", tc.name, a, tc.ahead)
		}
		after := base(f.chains["iptables "+dockerChain])
		if tc.after != nil && !reflect.DeepEqual(after, tc.after) {
			t.Errorf("%s: chain\n%s", tc.name, strings.Join(after, "\n"))
		}
		if tc.after == nil && tc.chain != nil && !reflect.DeepEqual(after, tc.chain) {
			t.Errorf("%s: changed\n%s", tc.name, strings.Join(after, "\n"))
		}
		for _, c := range f.cmds {
			if strings.HasPrefix(c, "iptables -D") && !strings.Contains(c, "-j "+chainName) {
				t.Errorf("%s: deleted by number: %s", tc.name, c)
			}
		}
		// A second look finds it in place.
		if again := ensureDockerJump(); again != nil {
			t.Errorf("%s: again %v", tc.name, again)
		}
	}
	fw.ahead = nil
}

// A host script re-inserting its own chains at position 1 every minute
// (seen on Coolify hosts: MIGRABOX-IN-A/B in INPUT, the A and B jumps
// swapped each time), and doing it between the agent's listing and its
// delete: the agent's jump is moved ahead each time, but never left
// behind in a second copy, and no rule of the script's or the customer's
// is ever deleted. Deleting by number did both.
func TestJumpAheadRacingAnotherInsert(t *testing.T) {
	ours := jumpLine("INPUT", jumpComment, chainName)
	customer := []string{
		"-A INPUT -i lo -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A INPUT -s 198.51.100.7/32 -j DROP",
	}
	f := fakeIptables(t, map[string][]string{
		"iptables INPUT": append([]string{"-A INPUT -j MIGRABOX-IN-A", ours}, customer...),
	})
	toolAB := "A"
	swap := func() { // the script: new chain's jump at 1, then the old one deleted
		old := "-A INPUT -j MIGRABOX-IN-" + toolAB
		toolAB = map[string]string{"A": "B", "B": "A"}[toolAB]
		_, _ = f.do("iptables", []string{"-I", "INPUT", "1", "-j", "MIGRABOX-IN-" + toolAB})
		_ = old
		for {
			if _, err := f.do("iptables", strings.Fields("-D INPUT "+strings.TrimPrefix(old, "-A INPUT "))); err != nil {
				break
			}
		}
	}
	for i := range 60 {
		// Every other run, the script strikes right after the agent's
		// listing (before its insert and delete).
		listed := false
		f.other = func(c string) {
			if i%2 == 0 && !listed && c == "iptables -S INPUT" {
				listed = true
				return
			}
			if listed {
				listed = false
				swap()
			}
		}
		if _, err := ensureJumpAhead("INPUT", jumpComment, chainName); err != nil {
			t.Fatal(err)
		}
		f.other = nil
		rules := base(f.chains["iptables INPUT"])
		if n := countLines(rules, []string{ours}); n != 1 {
			t.Fatalf("run %d: %d copies of the jump:\n%s", i, n, strings.Join(rules, "\n"))
		}
		for _, r := range customer {
			if !slices.Contains(rules, r) {
				t.Fatalf("run %d: customer rule deleted: %s", i, r)
			}
		}
		if n := countLines(rules, []string{"-A INPUT -j MIGRABOX-IN-A", "-A INPUT -j MIGRABOX-IN-B"}); n != 1 {
			t.Fatalf("run %d: %d jumps of the script:\n%s", i, n, strings.Join(rules, "\n"))
		}
		swap() // its next run, a minute later
	}
	for _, c := range f.cmds {
		if strings.HasPrefix(c, "iptables -D INPUT") && !strings.Contains(c, "-j "+chainName) {
			t.Errorf("the agent deleted by number or another rule: %s", c)
		}
	}
}

// The copies earlier versions left (40 to 58 seen in INPUT, both
// backends, IPv4 and IPv6) are cleaned up at the next Ensure, keeping one
// in place; under both comments too (a move interrupted).
func TestJumpDuplicatesCleanedUp(t *testing.T) {
	ours := jumpLine("INPUT", jumpComment, chainName)
	alt := jumpLine("INPUT", jumpComment+altSuffix, chainName)
	ours6 := jumpLine("INPUT", ports6Comment, portsChainName)
	var in, in6 []string
	for i := range 45 {
		in = append(in, ours, "-A INPUT -s 192.0.2."+strconv.Itoa(i)+"/32 -j DROP")
		in6 = append(in6, ours6)
	}
	in6 = append(in6, "-A INPUT -p udp -m udp --dport 51820 -j DROP")
	f := fakeIptables(t, map[string][]string{
		"iptables INPUT":  slices.Clone(in),
		"ip6tables INPUT": slices.Clone(in6),
	})
	if r, err := ensureJumpAhead("INPUT", jumpComment, chainName); err != nil || r != nil {
		t.Fatalf("repairs %v, %v (a clean-up is not a repair)", r, err)
	}
	if r, err := ensureJumpAheadOf("ip6tables", "INPUT", ports6Comment, portsChainName); err != nil || r != nil {
		t.Fatalf("ip6tables: repairs %v, %v", r, err)
	}
	v4 := base(f.chains["iptables INPUT"])
	if countLines(v4, []string{ours}) != 1 || v4[0] != ours || len(v4) != 46 {
		t.Errorf("iptables INPUT:\n%s", strings.Join(v4, "\n"))
	}
	v6 := f.chains["ip6tables INPUT"]
	if countLines(v6, jumpLines("INPUT", ports6Comment, portsChainName)) != 1 || len(v6) != 2 {
		t.Errorf("ip6tables INPUT:\n%s", strings.Join(v6, "\n"))
	}

	// Both comments: one copy left, first.
	f.chains["iptables INPUT"] = []string{alt, "-A INPUT -j ACCEPT", ours, alt, ours}
	if _, err := ensureJumpAhead("INPUT", jumpComment, chainName); err != nil {
		t.Fatal(err)
	}
	got := f.chains["iptables INPUT"]
	if countLines(got, []string{ours, alt}) != 1 || !slices.Contains([]string{ours, alt}, got[0]) {
		t.Errorf("both comments:\n%s", strings.Join(got, "\n"))
	}
	// And the quick check sees the jump under either comment.
	f.chains["iptables INPUT"] = []string{alt, "-A INPUT -j ACCEPT"}
	fw.Lock()
	init := fw.initialized
	fw.initialized = true
	fw.Unlock()
	defer func() { fw.Lock(); fw.initialized = init; fw.Unlock() }()
	if missing, err := NeedsRepair(); err != nil || missing {
		t.Errorf("NeedsRepair with the -b comment: %v %v", missing, err)
	}
}

// The same race over IPv6 (main6.go): the agent's three jumps in ip6tables
// INPUT (bans, closed ports, the dashboard's rules after both) and its
// DOCKER-USER jump, with a script inserting at position 1 in INPUT and in
// DOCKER-USER right after each listing. One copy of each jump always, the
// rules jump after the other two, nothing of the script's or the
// customer's deleted, nothing deleted by number.
func TestJumpsRacingAnotherInsertIPv6(t *testing.T) {
	in := func(c, target string) string { return jumpLine("INPUT", c, target) }
	customer := []string{"-A INPUT -i lo -j ACCEPT", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT", "-A INPUT -p udp -m udp --dport 51820 -j DROP"}
	dockerCustomer := "-A DOCKER-USER -i wg-media -j DROP"
	f := fakeIptables(t, map[string][]string{
		"ip6tables INPUT": append([]string{"-A INPUT -j MIGRABOX-IN-A",
			in(jumpComment, chainName), in(ports6Comment, portsChainName), in(rulesComment, rulesChainName)}, customer...),
		"ip6tables " + dockerChain: {"-A DOCKER-USER -j TLMEDIA-IN-A", jumpLine(dockerChain, jumpComment, chainName), dockerCustomer},
	})
	ab := map[string]string{"A": "B", "B": "A"}
	inAB, dockerAB := "A", "A"
	swapIn := func() {
		old := "MIGRABOX-IN-" + inAB
		inAB = ab[inAB]
		_, _ = f.do("ip6tables", []string{"-I", "INPUT", "1", "-j", "MIGRABOX-IN-" + inAB})
		for {
			if _, err := f.do("ip6tables", []string{"-D", "INPUT", "-j", old}); err != nil {
				break
			}
		}
	}
	swapDocker := func() {
		old := "TLMEDIA-IN-" + dockerAB
		dockerAB = ab[dockerAB]
		_, _ = f.do("ip6tables", []string{"-I", dockerChain, "1", "-j", "TLMEDIA-IN-" + dockerAB})
		for {
			if _, err := f.do("ip6tables", []string{"-D", dockerChain, "-j", old}); err != nil {
				break
			}
		}
	}
	for i := range 40 {
		strike := ""
		f.other = func(c string) {
			if strike != "" {
				if strike == "INPUT" {
					swapIn()
				} else {
					swapDocker()
				}
				strike = ""
				return
			}
			switch {
			case i%2 == 0 && c == "ip6tables -S INPUT":
				strike = "INPUT"
			case i%3 == 0 && c == "ip6tables -S "+dockerChain:
				strike = dockerChain
			}
		}
		for _, j := range []struct{ comment, target string }{{ports6Comment, portsChainName}, {jumpComment, chainName}} {
			if _, err := ensureJumpAheadOf("ip6tables", "INPUT", j.comment, j.target); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ensureRulesJump6(); err != nil {
			t.Fatal(err)
		}
		ensureDockerJump6()
		f.other = nil

		rules := base(f.chains["ip6tables INPUT"])
		main, ports, user := in(jumpComment, chainName), in(ports6Comment, portsChainName), in(rulesComment, rulesChainName)
		for _, j := range []string{main, ports, user} {
			if n := countLines(rules, []string{j}); n != 1 {
				t.Fatalf("run %d: %d copies of %s:\n%s", i, n, j, strings.Join(rules, "\n"))
			}
		}
		if slices.Index(rules, user) < max(slices.Index(rules, main), slices.Index(rules, ports)) {
			// One place off after a race is moved back at the next check.
			if _, err := ensureRulesJump6(); err != nil {
				t.Fatal(err)
			}
			rules = base(f.chains["ip6tables INPUT"])
			if slices.Index(rules, user) < max(slices.Index(rules, main), slices.Index(rules, ports)) {
				t.Fatalf("run %d: rules jump before the others:\n%s", i, strings.Join(rules, "\n"))
			}
		}
		for _, r := range customer {
			if !slices.Contains(rules, r) {
				t.Fatalf("run %d: customer rule deleted: %s", i, r)
			}
		}
		if n := countLines(rules, []string{"-A INPUT -j MIGRABOX-IN-A", "-A INPUT -j MIGRABOX-IN-B"}); n != 1 {
			t.Fatalf("run %d: %d jumps of the script in INPUT", i, n)
		}
		d := base(f.chains["ip6tables "+dockerChain])
		if countLines(d, []string{jumpLine(dockerChain, jumpComment, chainName)}) != 1 || !slices.Contains(d, dockerCustomer) ||
			countLines(d, []string{"-A DOCKER-USER -j TLMEDIA-IN-A", "-A DOCKER-USER -j TLMEDIA-IN-B"}) != 1 {
			t.Fatalf("run %d: DOCKER-USER:\n%s", i, strings.Join(d, "\n"))
		}
		swapIn()
		swapDocker()
	}
	for _, c := range f.cmds {
		if strings.HasPrefix(c, "ip6tables -D") && !strings.Contains(c, "--comment infrafence") {
			t.Errorf("the agent deleted by number or another rule: %s", c)
		}
	}
}

// The IPv6 rules jump ahead of the agent's other jumps is moved after
// them; its extra copies are removed, one kept where it is.
func TestRulesJump6MovedAndDeduplicated(t *testing.T) {
	main := jumpLine("INPUT", jumpComment+altSuffix, chainName)
	ports := jumpLine("INPUT", ports6Comment, portsChainName)
	user := jumpLine("INPUT", rulesComment, rulesChainName)
	f := fakeIptables(t, map[string][]string{
		"ip6tables INPUT": {user, main, ports, "-A INPUT -j ACCEPT"},
	})
	if r, err := ensureRulesJump6(); err != nil || strings.Join(r, ",") != "jump:ip6tables:INPUT-rules" {
		t.Fatalf("repairs %v, %v", r, err)
	}
	got := base(f.chains["ip6tables INPUT"])
	want := base([]string{main, ports, user, "-A INPUT -j ACCEPT"})
	if !slices.Equal(got, want) {
		t.Errorf("INPUT:\n%s", strings.Join(got, "\n"))
	}
	f.chains["ip6tables INPUT"] = []string{main, ports, user, "-A INPUT -j ACCEPT", user, user}
	if r, err := ensureRulesJump6(); err != nil || r != nil {
		t.Fatalf("clean-up: repairs %v, %v", r, err)
	}
	if got := base(f.chains["ip6tables INPUT"]); !slices.Equal(got, want) {
		t.Errorf("after clean-up:\n%s", strings.Join(got, "\n"))
	}
}

// The legacy rules earlier versions put in INPUT are deleted by their
// exact rule, so a rule another tool inserts meanwhile is never hit.
func TestMigrateLegacyDeletesByRule(t *testing.T) {
	legacy := "-A INPUT -m set --match-set infrafence-bans src -j DROP"
	f := fakeIptables(t, map[string][]string{
		"iptables INPUT": {"-A INPUT -j ACCEPT", legacy, "-A INPUT -s 198.51.100.7/32 -j DROP"},
	})
	f.other = func(c string) {
		if strings.HasPrefix(c, "iptables -D") {
			f.other = nil
			_, _ = f.do("iptables", []string{"-I", "INPUT", "1", "-j", "OTHER"})
		}
	}
	migrateLegacy()
	want := []string{"-A INPUT -j OTHER", "-A INPUT -j ACCEPT", "-A INPUT -s 198.51.100.7/32 -j DROP"}
	if got := f.chains["iptables INPUT"]; !slices.Equal(got, want) {
		t.Errorf("INPUT:\n%s", strings.Join(got, "\n"))
	}
}
