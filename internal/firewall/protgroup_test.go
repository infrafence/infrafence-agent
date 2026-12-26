package firewall

import (
	"net"
	"slices"
	"testing"
)

func TestProtectedGroup(t *testing.T) {
	t.Cleanup(func() { SetProtectedGroup("test-peers", nil); SetProtectedGroup("test-other", nil) })
	SetProtectedGroup("test-peers", []string{"198.51.100.20", "2001:db8::20", "junk"})
	SetProtectedGroup("test-other", []string{"198.51.100.20"})
	if !IsSafeIP(net.ParseIP("198.51.100.20")) || !IsSafeIP(net.ParseIP("2001:db8::20")) {
		t.Fatal("group address not protected")
	}
	if got := ProtectedGroup("test-peers"); len(got) != 2 {
		t.Errorf("group %v", got)
	}
	list := protectedList()
	n := 0
	for _, ip := range list {
		if ip == "198.51.100.20" {
			n++
		}
	}
	if n != 1 || !slices.Contains(list, "2001:db8::20") {
		t.Errorf("protected list %v", list)
	}
	// Replaced: the address the group no longer has is bannable again.
	SetProtectedGroup("test-peers", []string{"198.51.100.21"})
	SetProtectedGroup("test-other", nil)
	if IsSafeIP(net.ParseIP("198.51.100.20")) || IsSafeIP(net.ParseIP("2001:db8::20")) || !IsSafeIP(net.ParseIP("198.51.100.21")) {
		t.Error("group not replaced")
	}
}
