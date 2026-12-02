package firewall

import (
	"net"
	"testing"
)

func TestIsReservedIPSharedRange(t *testing.T) {
	for ip, want := range map[string]bool{
		"100.64.0.1": true, "100.127.255.254": true, "100.63.255.255": false, "100.128.0.1": false,
		"10.0.0.1": true, "203.0.113.7": false, "::1": true, "2001:db8::1": false,
	} {
		if got := isReservedIP(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}
