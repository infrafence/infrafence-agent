package firewall

import (
	"strings"
	"testing"
	"time"
)

func TestWebBlockRules(t *testing.T) {
	s := &fwState{}
	if p, _ := s.portsEgressRules(true); p != nil {
		t.Errorf("rules without a blocked bot: %v", p)
	}
	s.webBlocks = map[string]time.Time{"203.0.113.7": {}}
	s.webBlockUsed = true
	if p, _ := s.portsEgressRules(true); p != nil {
		t.Errorf("rules on a set that is not there: %v", p)
	}
	s.webBlockSet = true
	for ipset, match := range map[bool]string{true: "-m set --match-set infrafence-webblock src", false: "-s 203.0.113.7/32"} {
		p, _ := s.portsEgressRules(ipset)
		if p[0] != "-A INFRAFENCE-PORTS -i lo -j RETURN" {
			t.Errorf("loopback must be exempt first: %v", p)
		}
		drops := 0
		for _, l := range p {
			if strings.HasSuffix(l, "-j DROP") {
				drops++
				if !strings.Contains(l, match) || !strings.Contains(l, "--ctdir ORIGINAL") || !strings.Contains(l, "--ctorigdstport 80 ") && !strings.Contains(l, "--ctorigdstport 443 ") {
					t.Errorf("ipset=%v: a drop not limited to the address and the web ports: %s", ipset, l)
				}
			}
		}
		if drops != 3 {
			t.Errorf("ipset=%v: %d drops, want 3", ipset, drops)
		}
	}
	if bootSetFor(webBlockSetName).typ != "hash:ip" {
		t.Error("boot set type")
	}
}
