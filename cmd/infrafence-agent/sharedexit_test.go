package main

import (
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/sharedexit"
)

func TestSharedExitBanFor(t *testing.T) {
	old := sharedExits
	sharedExits = &sharedexit.Ladder{}
	t.Cleanup(func() { sharedExits = old })
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	notBanned := func(string) bool { return false }

	// Any other address keeps its duration.
	if d, _, ok := sharedExitBanFor("test", "203.0.113.5", "ssh_brute_force", 0, now, notBanned); ok || d != 0 {
		t.Errorf("ordinary address: %s %v", d, ok)
	}
	// A WARP exit: 1 h instead of the dashboard's 24 h, then 3 h, 6 h.
	for i, want := range []time.Duration{time.Hour, 3 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
		d, took, ok := sharedExitBanFor("test", "104.28.40.2", "wp_login_brute_force", 0, now.Add(time.Duration(i)*8*time.Hour), notBanned)
		if !ok || d != want {
			t.Errorf("ban %d: %s %v, want %s", i+1, d, ok, want)
		}
		took()
	}
	// http_flood's own 30 minutes stay 30 minutes; its 24 h are capped.
	if d, _, _ := sharedExitBanFor("test", "104.28.40.3", "http_flood", 30*time.Minute, now, notBanned); d != 30*time.Minute {
		t.Errorf("shorter flood ban: %s", d)
	}
	if d, _, _ := sharedExitBanFor("test", "104.28.40.4", "http_flood", 24*time.Hour, now, notBanned); d != time.Hour {
		t.Errorf("flood ban: %s", d)
	}
	// Already banned: no ban is added, no step taken.
	banned := func(string) bool { return true }
	if _, _, ok := sharedExitBanFor("test", "104.28.40.5", "port_scan", 0, now, banned); ok {
		t.Error("stepped for an address already banned")
	}
	if d, _, _ := sharedExitBanFor("test", "104.28.40.5", "port_scan", 0, now, notBanned); d != time.Hour {
		t.Errorf("first ban after the banned check: %s", d)
	}
	// A ban that was not added (took not called) takes no step.
	if d, _, _ := sharedExitBanFor("test", "104.28.40.5", "port_scan", 0, now, notBanned); d != time.Hour {
		t.Errorf("step taken for a ban not made: %s", d)
	}
}
