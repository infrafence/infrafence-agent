//go:build integration

// Real-firewall tests. They change iptables/ipset, so they only run inside a
// disposable privileged container prepared by scripts/firewall-integration.sh:
// a network namespace "cl" (203.0.113.2) talks to this host (203.0.113.1).
package firewall

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	hostIP    = "203.0.113.1"
	clientIP  = "203.0.113.2"
	hostIP6   = "2a00:77::1"
	clientIP6 = "2a00:77::2"
	custIP    = "198.51.100.77" // a rule the "customer" owns
)

func sh(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", cmd).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	return strings.TrimSpace(string(out))
}

// canConnect reports whether the client namespace can open a TCP connection
// to the host's test listener.
func canConnect() bool {
	return exec.Command("bash", "-c",
		fmt.Sprintf("ip netns exec cl timeout 2 bash -c 'exec 3<>/dev/tcp/%s/8080'", hostIP)).Run() == nil
}

// canConnect6 is canConnect over IPv6.
func canConnect6() bool {
	return exec.Command("bash", "-c",
		fmt.Sprintf("ip netns exec cl timeout 2 bash -c 'exec 3<>/dev/tcp/%s/8080'", hostIP6)).Run() == nil
}

func mustEnsure(t *testing.T) EnsureResult {
	t.Helper()
	res, err := Ensure()
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	return res
}

func inputRules(t *testing.T) []string {
	lines, _ := currentRules("INPUT")
	return lines
}

func TestFirewallIntegration(t *testing.T) {
	if os.Getenv("INFRAFENCE_FW_IT") != "1" {
		t.Skip("run via scripts/firewall-integration.sh")
	}
	ipset := HasIpset()
	t.Logf("backend: %s, ipset: %v", sh(t, "iptables -V"), ipset)

	ln, err := net.Listen("tcp", hostIP+":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln6, err := net.Listen("tcp", "["+hostIP6+"]:8080")
	if err != nil {
		t.Fatal(err)
	}
	defer ln6.Close()
	for _, l := range []net.Listener{ln, ln6} {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}

	// Pre-existing host state: a customer DROP rule, and an ufw-style chain
	// that ACCEPTs the service port, jumped to from INPUT.
	sh(t, "iptables -A INPUT -s "+custIP+" -j DROP")
	sh(t, "iptables -N ufw-user-input && iptables -A ufw-user-input -p tcp --dport 8080 -j ACCEPT && iptables -A INPUT -j ufw-user-input")
	sh(t, "iptables -N DOCKER-USER && iptables -A DOCKER-USER -j RETURN")
	// Legacy state from an older agent version.
	if ipset {
		sh(t, "ipset create infrafence-bans hash:ip -exist && iptables -A INPUT -m set --match-set infrafence-bans src -j DROP")
	}
	if !canConnect() {
		t.Fatal("baseline: client should connect")
	}
	sh(t, "iptables -A INPUT -s "+clientIP+" -j DROP") // legacy per-IP ban of an agent ban

	Init()
	SetEarlyDrop(true)
	ApplyBans([]Ban{{IP: clientIP}})

	t.Run("legacy INPUT rules migrated, customer rule kept", func(t *testing.T) {
		all := strings.Join(inputRules(t), "\n")
		if strings.Contains(all, "--match-set infrafence-") {
			t.Errorf("legacy set rule still in INPUT:\n%s", all)
		}
		if strings.Contains(all, "-s "+clientIP+"/32 -j DROP") {
			t.Errorf("legacy per-IP agent ban still in INPUT:\n%s", all)
		}
		if !strings.Contains(all, "-s "+custIP+"/32 -j DROP") {
			t.Errorf("customer rule was removed:\n%s", all)
		}
	})

	t.Run("jump sits before the ufw ACCEPT and blocks the banned client", func(t *testing.T) {
		lines := inputRules(t)
		if len(lines) == 0 || base(lines)[0] != jumpLine("INPUT", jumpComment, chainName) {
			t.Fatalf("INFRAFENCE jump is not first:\n%s", strings.Join(lines, "\n"))
		}
		if canConnect() {
			t.Fatal("banned client could connect")
		}
	})

	t.Run("raw early drop holds the ban while another tool's ACCEPT chain is first", func(t *testing.T) {
		raw := sh(t, "iptables -t raw -S")
		if !ipset {
			if strings.Contains(raw, rawChainName) {
				t.Fatalf("raw chain without ipset:\n%s", raw)
			}
			return
		}
		if !strings.Contains(altCommentRe.ReplaceAllString(raw, "--comment $1 "), jumpLine("PREROUTING", rawComment, rawChainName)) ||
			!strings.Contains(raw, "-A "+rawChainName+" -m set --match-set "+banSetName+" src -j DROP") {
			t.Fatalf("no raw early drop:\n%s", raw)
		}
		// Imunify360 every minute: its chain first in INPUT, ACCEPTing.
		imunify := "iptables -N INPUT_imunify360 2>/dev/null; iptables -F INPUT_imunify360 && iptables -A INPUT_imunify360 -p tcp --dport 8080 -j ACCEPT && iptables -I INPUT 1 -j INPUT_imunify360"
		sh(t, imunify)
		if canConnect() {
			t.Fatal("banned client got through the ACCEPT ahead of INFRAFENCE")
		}
		if n := sh(t, "iptables -t raw -L "+rawChainName+" -v -n -x | awk '/DROP/ {print $1}'"); n == "0" || n == "" {
			t.Errorf("raw DROP counted %q packets", n)
		}
		res := mustEnsure(t)
		if res.Ahead["jump-order:INPUT"] != "INPUT_imunify360" {
			t.Errorf("repairs %v, ahead %v", res.Repairs, res.Ahead)
		}
		// Without the early drop the same order lets the ban through.
		SetEarlyDrop(false)
		if strings.Contains(sh(t, "iptables -t raw -S"), rawChainName) {
			t.Fatal("raw chain left with early drop off")
		}
		sh(t, "iptables -I INPUT 1 -j INPUT_imunify360")
		if !canConnect() {
			t.Error("setup: with the ACCEPT chain first and no early drop the client should get through")
		}
		sh(t, "while iptables -D INPUT -j INPUT_imunify360 2>/dev/null; do :; done; iptables -F INPUT_imunify360 && iptables -X INPUT_imunify360")
		SetEarlyDrop(true)
		if canConnect() {
			t.Fatal("banned client could connect with the early drop back")
		}
	})

	t.Run("cleanup never touches the customer rule", func(t *testing.T) {
		CleanupStaleBans(map[string]bool{}, map[string]bool{})
		if !strings.Contains(strings.Join(inputRules(t), "\n"), "-s "+custIP+"/32 -j DROP") {
			t.Fatal("customer rule was removed by cleanup")
		}
		if !canConnect() {
			t.Fatal("client should connect after its ban expired")
		}
		if added, err := BanIPOnce(clientIP); err != nil || !added {
			t.Fatalf("re-ban after expiry: added=%v err=%v", added, err)
		}
		if canConnect() {
			t.Fatal("re-banned client could connect")
		}
		// A second detection of a banned IP is not a new ban (no duplicate
		// report), and the ban stays in force.
		if added, err := BanIPOnce(clientIP); err != nil || added {
			t.Fatalf("second ban of the same IP: added=%v err=%v", added, err)
		}
		if canConnect() {
			t.Fatal("client could connect after a repeated ban")
		}
	})

	if ipset {
		t.Run("IPv6 bans do not keep IPv4 bans from being restored or lifted", func(t *testing.T) {
			bans := []Ban{{IP: clientIP}}
			var v6, v4 []string
			for i := 1; i <= 20; i++ {
				v6 = append(v6, fmt.Sprintf("2a03:2880:f80e:%x::", i))
				v4 = append(v4, fmt.Sprintf("198.18.7.%d", i))
			}
			for i := range v6 {
				bans = append(bans, Ban{IP: v6[i]}, Ban{IP: v4[i]})
			}
			held := func() int {
				n := 0
				for _, m := range ipsetListMembers(banSetName) {
					if strings.HasPrefix(m, "198.18.7.") {
						n++
					}
				}
				return n
			}
			RestoreBans(bans)
			mustEnsure(t)
			if n := held(); n != 20 {
				t.Errorf("%d of 20 IPv4 bans restored", n)
			}
			fw.Lock()
			pending := fw.restored
			for _, ip := range append(append([]string{}, v6...), v4...) {
				delete(fw.bans, ip)
			}
			fw.Unlock()
			if pending {
				t.Error("the restore is still pending")
			}
			dropFromKernel(append(append([]string{}, v6...), v4...))
			if n := held(); n != 0 {
				t.Errorf("%d lifted IPv4 bans still in the set", n)
			}
		})
	}

	t.Run("self-heals after INPUT is flushed (ufw/firewalld reload)", func(t *testing.T) {
		reload := "iptables -F INPUT && iptables -A INPUT -s " + custIP + " -j DROP && iptables -A INPUT -j ufw-user-input"
		if ipset {
			// With the early drop the ban holds before the repair too.
			sh(t, reload)
			if canConnect() {
				t.Fatal("banned client got through ufw's ACCEPT with the raw early drop on")
			}
			mustEnsure(t)
			// The filter chain alone, from here on.
			SetEarlyDrop(false)
			defer SetEarlyDrop(true)
		}
		// A reload restores the host's own persisted rules, not ours.
		sh(t, "iptables -F INPUT && iptables -A INPUT -s "+custIP+" -j DROP && iptables -A INPUT -j ufw-user-input")
		if !canConnect() {
			t.Fatal("setup: after the flush the client should get through ufw's ACCEPT")
		}
		res := mustEnsure(t)
		if len(res.Repairs) == 0 {
			t.Fatal("Ensure reported no repair")
		}
		if canConnect() {
			t.Fatal("banned client could connect after repair")
		}
	})

	t.Run("self-heals after the chain itself is flushed", func(t *testing.T) {
		SetEarlyDrop(false) // the filter chain alone
		defer SetEarlyDrop(true)
		sh(t, "iptables -F "+chainName)
		if !canConnect() {
			t.Fatal("setup: client should get through an empty chain")
		}
		res := mustEnsure(t)
		if strings.Join(res.Repairs, ",") != "chain-contents" {
			t.Errorf("repairs = %v, want [chain-contents]", res.Repairs)
		}
		if canConnect() {
			t.Fatal("banned client could connect after repair")
		}
		if res := mustEnsure(t); len(res.Repairs) != 0 {
			t.Errorf("a clean Ensure should repair nothing, got %v", res.Repairs)
		}
	})

	t.Run("DOCKER-USER gets the jump and keeps it", func(t *testing.T) {
		lines, _ := currentRules(dockerChain)
		if len(lines) == 0 || base(lines)[0] != jumpLine(dockerChain, jumpComment, chainName) {
			t.Fatalf("DOCKER-USER jump missing:\n%s", strings.Join(lines, "\n"))
		}
		sh(t, "iptables -F DOCKER-USER && iptables -A DOCKER-USER -j RETURN")
		if res := mustEnsure(t); !strings.Contains(strings.Join(res.Repairs, ","), "jump:"+dockerChain) {
			t.Errorf("DOCKER-USER jump not restored: %v", res.Repairs)
		}
	})

	t.Run("copies of the INPUT jump left by earlier versions are removed", func(t *testing.T) {
		sh(t, "for i in $(seq 40); do iptables -A INPUT -m comment --comment "+jumpComment+" -j "+chainName+"; done")
		if res := mustEnsure(t); len(res.Repairs) != 0 {
			t.Errorf("a clean-up reported as a repair: %v", res.Repairs)
		}
		lines := inputRules(t)
		if n := countLines(lines, jumpLines("INPUT", jumpComment, chainName)); n != 1 || base(lines)[0] != jumpLine("INPUT", jumpComment, chainName) {
			t.Errorf("%d copies of the jump:\n%s", n, strings.Join(lines, "\n"))
		}
	})

	t.Run("DOCKER-USER: another tool's DROP first is left alone, an ACCEPT is not", func(t *testing.T) {
		sh(t, "iptables -I DOCKER-USER 1 -s 192.0.2.66/32 -j DROP")
		if res := mustEnsure(t); len(res.Repairs) != 0 {
			t.Errorf("moved behind a DROP: %v", res.Repairs)
		}
		sh(t, "iptables -I DOCKER-USER 1 -p tcp --dport 2222 -j ACCEPT")
		if res := mustEnsure(t); !strings.Contains(strings.Join(res.Repairs, ","), "jump-order:"+dockerChain) {
			t.Errorf("not moved ahead of an ACCEPT: %v", res.Repairs)
		}
		lines, _ := currentRules(dockerChain)
		if len(lines) == 0 || base(lines)[0] != jumpLine(dockerChain, jumpComment, chainName) {
			t.Errorf("DOCKER-USER:\n%s", strings.Join(lines, "\n"))
		}
		sh(t, "iptables -D DOCKER-USER -p tcp --dport 2222 -j ACCEPT && iptables -D DOCKER-USER -s 192.0.2.66/32 -j DROP")
	})

	t.Run("whitelist exempts from bans without opening anything", func(t *testing.T) {
		SetAllowList([]string{clientIP})
		if !canConnect() {
			t.Fatal("whitelisted client should connect")
		}
		for _, l := range inputRules(t) {
			if strings.Contains(l, clientIP) && strings.Contains(l, "ACCEPT") {
				t.Errorf("whitelist added an ACCEPT to INPUT: %s", l)
			}
		}
		SetAllowList(nil)
		if canConnect() {
			t.Fatal("client should be blocked again once removed from the whitelist")
		}
	})

	if ipset {
		t.Run("threat feed blocks, and clears", func(t *testing.T) {
			_ = UnbanIP(clientIP)
			if !canConnect() {
				t.Fatal("setup: unbanned client should connect")
			}
			if _, _, err := ApplyThreatSet([]string{clientIP + "/32"}, nil); err != nil {
				t.Fatal(err)
			}
			if canConnect() {
				t.Fatal("client in the threat feed could connect")
			}
			ClearThreatSet()
			if !canConnect() {
				t.Fatal("client should connect after the feed is cleared")
			}
			sh(t, "ipset destroy "+banSetName+" 2>/dev/null || (iptables -F "+chainName+" && iptables -t raw -F "+rawChainName+" && ipset destroy "+banSetName+")")
			if res := mustEnsure(t); !strings.Contains(strings.Join(res.Repairs, ","), "set:"+banSetName) {
				t.Errorf("destroyed ban set not recreated: %v", res.Repairs)
			}
		})
	}

	t.Run("a blocked bot loses the web ports only", func(t *testing.T) {
		_ = UnbanIP(clientIP)
		web, err := net.Listen("tcp", hostIP+":80")
		if err != nil {
			t.Fatal(err)
		}
		defer web.Close()
		canWeb := func() bool {
			return exec.Command("bash", "-c",
				fmt.Sprintf("ip netns exec cl timeout 2 bash -c 'exec 3<>/dev/tcp/%s/80'", hostIP)).Run() == nil
		}
		if !canWeb() || !canConnect() {
			t.Fatal("setup: the client should reach both ports")
		}
		block := func() {
			t.Helper()
			if err := WebBlock(clientIP, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if canWeb() {
				t.Fatalf("a blocked bot reaches port 80:\n%s", sh(t, "iptables -S "+portsChainName))
			}
			if !canConnect() {
				t.Fatal("a blocked bot lost another port")
			}
		}
		block()
		// The host's own request to the blocked address is answered.
		srv := exec.Command("ip", "netns", "exec", "cl", "bash", "-c", "exec 3<>/dev/null; perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalPort=>80,Listen=>5,ReuseAddr=>1) or die; while($c=$s->accept){print $c \"ok\";close $c}'")
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		answered := false
		for range 20 {
			if answered = exec.Command("bash", "-c", "timeout 2 bash -c 'exec 3<>/dev/tcp/"+clientIP+"/80'").Run() == nil; answered {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = srv.Process.Kill()
		_ = srv.Wait()
		if !answered {
			t.Error("the host cannot reach a blocked address on port 80")
		}
		if IsBanned(clientIP) {
			t.Error("a blocked bot counts as banned")
		}
		if res := mustEnsure(t); len(res.Repairs) != 0 {
			t.Errorf("repairs with nothing wrong: %v", res.Repairs)
		}
		if ipset {
			sh(t, "ipset flush "+webBlockSetName)
			if res := mustEnsure(t); len(res.Repairs) != 1 || canWeb() {
				t.Errorf("flushed set not filled again: %v", res.Repairs)
			}
		}
		SetAllowList([]string{clientIP})
		if !canWeb() {
			t.Error("an allow-listed client is blocked")
		}
		SetAllowList(nil)
		if n := ExpireWebBlocks(time.Now()); n != 0 || canWeb() {
			t.Errorf("let in before its time (%d)", n)
		}
		if n := ExpireWebBlocks(time.Now().Add(2 * time.Hour)); n != 1 || !canWeb() {
			t.Errorf("not let in at its end (%d)", n)
		}
		block()
		ClearWebBlocks()
		if !canWeb() {
			t.Error("not let in by ClearWebBlocks")
		}
	})

	if ipset {
		t.Run("closed ports survive a web block the firewall refuses", func(t *testing.T) {
			if _, err := SetPortsEgress([]int{8080}, nil); err != nil {
				t.Fatal(err)
			}
			// A set of another type under our name, held by a rule.
			fw.Lock()
			fw.webBlockUsed, fw.webBlockSet = false, false
			fw.Unlock()
			mustEnsure(t)
			sh(t, "ipset destroy "+webBlockSetName+" 2>/dev/null; ipset create "+webBlockSetName+" bitmap:port range 1-100 && iptables -N holdset && iptables -A holdset -p tcp -m set --match-set "+webBlockSetName+" src -j RETURN")
			err := WebBlock(clientIP, time.Now().Add(time.Hour))
			t.Logf("WebBlock: %v", err)
			if err == nil {
				t.Error("a refused web block reported as done")
			}
			mustEnsure(t)
			if canConnect() {
				t.Error("the closed port opened")
			}
			sh(t, "iptables -F holdset && iptables -X holdset && ipset destroy "+webBlockSetName)
			fw.Lock()
			fw.webBlockFailedAt = time.Time{}
			fw.Unlock()
			if _, err := SetPortsEgress(nil, nil); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("closed port and egress block", func(t *testing.T) {
		_ = UnbanIP(clientIP)
		if !canConnect() {
			t.Fatal("setup: unbanned client should connect")
		}
		if _, err := SetPortsEgress([]int{8080}, nil); err != nil {
			t.Fatal(err)
		}
		if canConnect() {
			t.Fatal("client reached a closed port")
		}
		if exec.Command("bash", "-c", "timeout 2 bash -c 'exec 3<>/dev/tcp/"+hostIP+"/8080'").Run() != nil {
			t.Fatal("the host itself (loopback) lost the closed port")
		}
		SetAllowList([]string{clientIP})
		if !canConnect() {
			t.Fatal("an allow-listed client must not be affected by a closed port")
		}
		SetAllowList(nil)

		// The same port closed over IPv6, repaired like the IPv4 chain.
		if hasIp6tables() {
			if !strings.Contains(sh(t, "ip6tables -S "+portsChainName), "--ctorigdstport 8080 -j DROP") ||
				!strings.Contains(sh(t, "ip6tables -S INPUT"), "-j "+portsChainName) {
				t.Fatalf("no IPv6 mirror:\n%s\n%s", sh(t, "ip6tables -S "+portsChainName), sh(t, "ip6tables -S INPUT"))
			}
			if closed, ok := Ports6InForce(); !ok || len(closed) != 1 {
				t.Fatalf("Ports6InForce = %v %v", closed, ok)
			}
			sh(t, "ip6tables -F "+portsChainName)
			mustEnsure(t)
			if !strings.Contains(sh(t, "ip6tables -S "+portsChainName), "--ctorigdstport 8080 -j DROP") {
				t.Fatal("flushed IPv6 ports chain not restored")
			}
		} else {
			t.Log("no ip6tables: IPv6 mirror not tested")
		}

		sh(t, "iptables -F "+portsChainName)
		if res := mustEnsure(t); strings.Join(res.Repairs, ",") != "chain-contents" || canConnect() {
			t.Fatalf("flushed ports chain not restored: %v", res.Repairs)
		}

		skipped, err := SetPortsEgress(nil, []string{clientIP, "10.1.2.3", "2001:db8::1"})
		if err != nil {
			t.Fatal(err)
		}
		// An IPv6 address is blocked where the agent blocks over IPv6.
		if want := 2 - btoi(IPv6InForce()); len(skipped) != want {
			t.Errorf("skipped = %v, want %d (the private address, and the IPv6 one without IPv6)", skipped, want)
		}
		// The handshake's answer goes out through OUTPUT: blocked.
		if canConnect() {
			t.Fatal("egress to the client is not blocked")
		}
		sh(t, "iptables -D OUTPUT -m comment --comment "+egressComment+" -j "+egressChainName+" || iptables -D OUTPUT -m comment --comment "+egressComment+altSuffix+" -j "+egressChainName)
		if res := mustEnsure(t); !strings.Contains(strings.Join(res.Repairs, ","), "jump:OUTPUT") || canConnect() {
			t.Fatalf("OUTPUT jump not restored: %v", res.Repairs)
		}
		if _, err := SetPortsEgress(nil, nil); err != nil {
			t.Fatal(err)
		}
		if !canConnect() {
			t.Fatal("client should connect once nothing is closed or blocked")
		}
		if _, err := SetPortsEgress([]int{8080}, []string{clientIP}); err != nil {
			t.Fatal(err)
		}
		// Allow-listing an address lifts its egress block.
		SetAllowList([]string{clientIP})
		if _, egress := PortsEgress(); len(egress) != 0 || !canConnect() {
			t.Fatalf("allow-listed address still blocked: %v", egress)
		}
		SetAllowList(nil)
		if _, err := SetPortsEgress([]int{8080}, []string{clientIP}); err != nil {
			t.Fatal(err)
		}
	})

	if ipset {
		t.Run("country block spares open SSH sessions, the allow list and protected addresses", func(t *testing.T) {
			_ = UnbanIP(clientIP)
			if _, err := SetPortsEgress(nil, nil); err != nil {
				t.Fatal(err)
			}
			if !canConnect() {
				t.Fatal("setup: client should connect")
			}
			// The client's network, and more networks than the 131072 a
			// set held before (the United States has over 150000).
			cidrs := []string{"203.0.113.0/24"}
			for i := 0; i < 140000; i++ {
				cidrs = append(cidrs, fmt.Sprintf("11.%d.%d.%d/30", i>>14&255, i>>6&255, (i&63)<<2))
			}
			gb := NewGeoBlocker(func(string) ([]string, error) { return cidrs, nil }, "")
			gb.SetExempt(func() []string { return []string{clientIP} })
			gb.ApplyCountryBlocks([]string{"XX"})
			if n := ipsetEntryCount(ipsetSetName("XX")); n < 140000 {
				t.Fatalf("country set holds %d entries", n)
			}
			if !canConnect() {
				t.Fatal("a client with a session open when the country was blocked lost it")
			}

			gb.SetExempt(nil)
			gb.Reload()
			gb.ApplyCountryBlocks([]string{"XX"})
			if canConnect() {
				t.Fatal("client of a blocked country could connect")
			}
			SetAllowList([]string{clientIP})
			if !canConnect() {
				t.Fatal("an allow-listed client was blocked by its country")
			}
			SetAllowList(nil)
			AddProtectedIPs(clientIP)
			mustEnsure(t)
			if !canConnect() {
				t.Fatal("a protected address was blocked by its country")
			}

			gb.ApplyCountryBlocks(nil)
			if strings.Contains(sh(t, "ipset list -n"), ipsetSetName("XX")) {
				t.Fatal("country set left after the country was unblocked")
			}
		})
	}

	t.Run("IPv6: bans, rules, whitelist and threat feed", func(t *testing.T) {
		if _, err := SetPortsEgress(nil, nil); err != nil {
			t.Fatal(err)
		}
		if !IPv6InForce() {
			t.Fatal("IPv6 not in force")
		}
		if !canConnect6() {
			t.Fatalf("setup: client should connect:\n%s", sh(t, "ip6tables -S"))
		}
		ban := func() {
			t.Helper()
			if added, err := BanIPOnce(clientIP6); err != nil || !added {
				t.Fatalf("ban: added=%v err=%v", added, err)
			}
			if canConnect6() {
				t.Fatalf("banned client could connect:\n%s", sh(t, "ip6tables -S"))
			}
		}
		ban()
		// Its neighbour discovery still works, from an empty cache.
		sh(t, "ip -6 neigh flush dev veth0; ip netns exec cl ip -6 neigh flush dev veth1")
		_ = exec.Command("bash", "-c", "ip netns exec cl ping -6 -c1 -W1 "+hostIP6).Run()
		if n := sh(t, "ip netns exec cl ip -6 neigh show "+hostIP6); !strings.Contains(n, "lladdr") {
			t.Errorf("a banned host cannot resolve the server's address: %q", n)
		}

		// ufw ACCEPTs the port ahead of the jump, after a flush.
		sh(t, "ip6tables -F INPUT && ip6tables -A INPUT -p tcp --dport 8080 -j ACCEPT")
		if !canConnect6() {
			t.Fatal("setup: after the flush the client should get through")
		}
		if missing, err := NeedsRepair(); err != nil || !missing {
			t.Errorf("NeedsRepair = %v %v after the IPv6 flush", missing, err)
		}
		if res := mustEnsure(t); len(res.Repairs) == 0 || canConnect6() {
			t.Fatalf("not repaired: %v", res.Repairs)
		}
		if res := mustEnsure(t); len(res.Repairs) != 0 {
			t.Errorf("repaired again with nothing changed: %v", res.Repairs)
		}

		// A script's chain inserted first, and copies of the agent's jumps
		// left by earlier versions: moved ahead, one copy of each kept,
		// the rules jump after the other two, still blocking.
		sh(t, "ip6tables -N SCRIPT-IN 2>/dev/null; ip6tables -F SCRIPT-IN && ip6tables -A SCRIPT-IN -j RETURN && ip6tables -I INPUT 1 -j SCRIPT-IN")
		for _, j := range []struct{ comment, target string }{{jumpComment, chainName}, {rulesComment, rulesChainName}} {
			sh(t, "for i in $(seq 30); do ip6tables -A INPUT -m comment --comment "+j.comment+" -j "+j.target+"; done")
		}
		mustEnsure(t)
		in6, _ := currentRulesOf("ip6tables", "INPUT")
		main, user := jumpLines("INPUT", jumpComment, chainName), jumpLines("INPUT", rulesComment, rulesChainName)
		if countLines(in6, main) != 1 || countLines(in6, user) != 1 || firstIndexOf(in6, main) > firstIndexOf(in6, []string{"-A INPUT -j SCRIPT-IN"}) ||
			firstIndexOf(in6, user) < firstIndexOf(in6, main) {
			t.Errorf("ip6tables INPUT:\n%s", strings.Join(in6, "\n"))
		}
		if canConnect6() {
			t.Fatal("banned client could connect after the move")
		}
		sh(t, "ip6tables -D INPUT -j SCRIPT-IN && ip6tables -F SCRIPT-IN && ip6tables -X SCRIPT-IN")

		SetAllowList([]string{clientIP6})
		if !canConnect6() {
			t.Fatal("whitelisted client should connect")
		}
		SetAllowList(nil)
		if canConnect6() {
			t.Fatal("client should be blocked again")
		}
		if err := UnbanIP(clientIP6); err != nil || !canConnect6() {
			t.Fatalf("client should connect once unbanned: %v", err)
		}
		ban()
		CleanupStaleBans(map[string]bool{}, map[string]bool{})
		if !canConnect6() {
			t.Fatal("client should connect after its ban expired")
		}
		ApplyBans([]Ban{{IP: clientIP6}, {IP: "198.18.9.9"}})
		if canConnect6() {
			t.Fatal("client in the dashboard's bans could connect")
		}
		_ = UnbanIP(clientIP6)

		// A rule with an IPv6 source and one without, next to an IPv4 one.
		fw.Lock()
		saved := fw.userRules
		fw.userRules = [][]string{
			strings.Fields("-s " + clientIP6 + " -p tcp --dport 8080 -j DROP"),
			strings.Fields("-s 198.18.9.8 -j DROP"),
			strings.Fields("-p tcp --dport 9999 -j DROP"),
		}
		fw.Unlock()
		mustEnsure(t)
		if canConnect6() {
			t.Error("the rule with an IPv6 source does not block")
		}
		v4, v6 := sh(t, "iptables -S "+rulesChainName), sh(t, "ip6tables -S "+rulesChainName)
		if !strings.Contains(v4, "198.18.9.8") || !strings.Contains(v4, "9999") || !strings.Contains(v6, "9999") || strings.Contains(v6, "198.18") {
			t.Errorf("rules by family:\n%s\n%s", v4, v6)
		}
		fw.Lock()
		fw.userRules = saved
		fw.Unlock()
		mustEnsure(t)
		if !canConnect6() {
			t.Fatal("client should connect without the rule")
		}

		if ipset {
			if n, _, err := ApplyThreatSet([]string{"2a00:77::/64", "198.18.10.0/24"}, nil); err != nil || n != 1 {
				// The server's own address is in 2a00:77::/64: left out.
				t.Errorf("threat set: %d entries, %v", n, err)
			}
			if _, _, err := ApplyThreatSet([]string{clientIP6 + "/128", "198.18.10.0/24"}, nil); err != nil {
				t.Fatal(err)
			}
			if canConnect6() {
				t.Fatal("client in the threat feed could connect")
			}
			ClearThreatSet()
			if !canConnect6() {
				t.Fatal("client should connect after the feed is cleared")
			}
			ban()
			sh(t, "ip6tables -F "+chainName+" && ipset destroy "+banSet6Name)
			if res := mustEnsure(t); !strings.Contains(strings.Join(res.Repairs, ","), "set:"+banSet6Name) || canConnect6() {
				t.Errorf("destroyed IPv6 ban set not recreated: %v", res.Repairs)
			}
		}
	})

	t.Run("IPv6: web blocks, egress blocks, countries and the SSH exemption", func(t *testing.T) {
		_ = UnbanIP(clientIP6)
		if _, err := SetPortsEgress(nil, nil); err != nil {
			t.Fatal(err)
		}
		if !canConnect6() {
			t.Fatalf("setup: client should connect:\n%s", sh(t, "ip6tables -S"))
		}

		// A blocked bot loses the web ports over IPv6, and only them.
		web, err := net.Listen("tcp", "["+hostIP6+"]:80")
		if err != nil {
			t.Fatal(err)
		}
		defer web.Close()
		canWeb6 := func() bool {
			return exec.Command("bash", "-c",
				fmt.Sprintf("ip netns exec cl timeout 2 bash -c 'exec 3<>/dev/tcp/%s/80'", hostIP6)).Run() == nil
		}
		if !canWeb6() {
			t.Fatal("setup: the client should reach port 80 over IPv6")
		}
		if err := WebBlock(clientIP6, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if canWeb6() || !canConnect6() {
			t.Fatalf("IPv6 web block: web %v, other port %v\n%s", canWeb6(), canConnect6(), sh(t, "ip6tables -S "+portsChainName))
		}
		if res := mustEnsure(t); len(res.Repairs) != 0 {
			t.Errorf("repairs with nothing wrong: %v", res.Repairs)
		}
		if n := ExpireWebBlocks(time.Now().Add(2 * time.Hour)); n != 1 || !canWeb6() {
			t.Errorf("IPv6 web block not lifted at its end (%d)", n)
		}

		// Egress: the handshake's answer goes out through OUTPUT.
		if skipped, err := SetPortsEgress(nil, []string{clientIP6}); err != nil || len(skipped) != 0 {
			t.Fatalf("IPv6 egress block: %v %v", skipped, err)
		}
		if _, egress := PortsEgress(); len(egress) != 1 || canConnect6() {
			t.Fatalf("IPv6 egress not blocked (%v):\n%s", egress, sh(t, "ip6tables -S"))
		}
		sh(t, "ip6tables -D OUTPUT -m comment --comment "+egressComment+" -j "+egressChainName+" || ip6tables -D OUTPUT -m comment --comment "+egressComment+altSuffix+" -j "+egressChainName)
		if res := mustEnsure(t); !strings.Contains(strings.Join(res.Repairs, ","), "jump:ip6tables:OUTPUT") || canConnect6() {
			t.Fatalf("IPv6 OUTPUT jump not restored: %v", res.Repairs)
		}
		SetAllowList([]string{clientIP6})
		if _, egress := PortsEgress(); len(egress) != 0 || !canConnect6() {
			t.Fatalf("allow-listed IPv6 address still blocked: %v", egress)
		}
		SetAllowList(nil)
		if _, err := SetPortsEgress(nil, nil); err != nil || !canConnect6() {
			t.Fatalf("IPv6 egress block not lifted: %v", err)
		}

		// A block for everyone spares the SSH addresses the agent protects.
		fw.Lock()
		saved := fw.userRules
		fw.userRules = [][]string{strings.Fields("-p tcp --dport 8080 -j DROP")}
		fw.Unlock()
		SetRuleExempt(func() []string { return []string{clientIP6} })
		mustEnsure(t)
		if !canConnect6() {
			t.Error("a block for everyone cut an SSH address off over IPv6")
		}
		SetRuleExempt(nil)
		mustEnsure(t)
		if canConnect6() {
			t.Error("a block for everyone does not block over IPv6")
		}
		fw.Lock()
		fw.userRules = saved
		fw.Unlock()
		mustEnsure(t)

		if !ipset {
			return
		}
		gb := NewGeoBlocker(func(string) ([]string, error) { return []string{"198.18.0.0/24", "2a00:77::/64"}, nil }, "")
		gb.SetExempt(func() []string { return []string{clientIP6} })
		gb.ApplyCountryBlocks([]string{"YY"})
		if !strings.Contains(sh(t, "ipset list -n"), ipsetSetName("YY")+"6") {
			t.Fatal("no IPv6 country set")
		}
		if !canConnect6() {
			t.Fatal("a client with a session open when the country was blocked lost it over IPv6")
		}
		gb.SetExempt(nil)
		gb.Reload()
		gb.ApplyCountryBlocks([]string{"YY"})
		if canConnect6() {
			t.Fatalf("IPv6 client of a blocked country could connect:\n%s", sh(t, "ip6tables -S "+chainName))
		}
		SetAllowList([]string{clientIP6})
		if !canConnect6() {
			t.Fatal("an allow-listed IPv6 client was blocked by its country")
		}
		SetAllowList(nil)
		gb.ApplyCountryBlocks(nil)
		if strings.Contains(sh(t, "ipset list -n"), ipsetSetName("YY")) || !canConnect6() {
			t.Fatal("country sets left after the country was unblocked")
		}
	})

	t.Run("uninstall removes everything InfraFence created, only that", func(t *testing.T) {
		RemoveAll()
		all := sh(t, "iptables -S")
		if strings.Contains(all, chainName) || strings.Contains(all, "infrafence") {
			t.Errorf("leftovers after RemoveAll:\n%s", all)
		}
		if raw := sh(t, "iptables -t raw -S"); strings.Contains(raw, "INFRAFENCE") || strings.Contains(raw, "infrafence") {
			t.Errorf("raw leftovers after RemoveAll:\n%s", raw)
		}
		if hasIp6tables() {
			if all6 := sh(t, "ip6tables -S"); strings.Contains(all6, "INFRAFENCE") || strings.Contains(all6, "infrafence") {
				t.Errorf("IPv6 leftovers after RemoveAll:\n%s", all6)
			}
		}
		if !strings.Contains(all, "-s "+custIP+"/32 -j DROP") || !strings.Contains(all, "ufw-user-input") {
			t.Errorf("RemoveAll touched rules it doesn't own (need %s DROP and ufw-user-input):\n%s", custIP, all)
		}
		if ipset {
			if sets := sh(t, "ipset list -n"); strings.Contains(sets, "infrafence-") {
				t.Errorf("sets left: %s", sets)
			}
		}
	})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
