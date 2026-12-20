package sharedexit

import (
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestService(t *testing.T) {
	for ip, want := range map[string]string{
		"104.28.12.34":   "Cloudflare WARP",
		"104.28.255.255": "Cloudflare WARP",
		"2a09:bac5::1":   "Cloudflare WARP",
		"104.29.0.1":     "",
		"104.16.0.1":     "", // Cloudflare's edge: a CDN, not an exit
		"203.0.113.7":    "",
		"not an address": "",
	} {
		if got := Service(ip); got != want {
			t.Errorf("Service(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestLadder(t *testing.T) {
	var l Ladder
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	ip := "104.28.1.2"
	for i, want := range []time.Duration{time.Hour, 3 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
		at := t0.Add(time.Duration(i) * 7 * time.Hour)
		if got := l.Next(ip, at, 0); got != want {
			t.Errorf("ban %d: %s, want %s", i+1, got, want)
		}
		// Asked again before the ban is made: the same step.
		if got := l.Next(ip, at, 0); got != want {
			t.Errorf("ban %d asked twice: %s", i+1, got)
		}
		l.Took(ip, at)
	}
	// Quiet for Forget: back to the first step.
	if got := l.Next(ip, t0.Add(21*time.Hour+Forget), 0); got != time.Hour {
		t.Errorf("after a quiet spell: %s", got)
	}
	// A shorter duration of the detection's own is kept.
	if got := l.Next("104.28.9.9", t0, 30*time.Minute); got != 30*time.Minute {
		t.Errorf("shorter wanted: %s", got)
	}
	if got := l.Next("104.28.9.10", t0, 24*time.Hour); got != time.Hour {
		t.Errorf("longer wanted: %s", got)
	}
}

func TestLadderBounded(t *testing.T) {
	var l Ladder
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for i := range maxTracked + 50 {
		l.Took("104.28.0."+strconv.Itoa(i), t0.Add(time.Duration(i)*time.Second))
	}
	if len(l.seen) > maxTracked {
		t.Fatalf("%d addresses remembered", len(l.seen))
	}
}

func TestLadderConcurrent(t *testing.T) {
	var l Ladder
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 100 {
				ip := "104.28.1." + strconv.Itoa(j%10)
				l.Next(ip, t0, 0)
				l.Took(ip, t0.Add(time.Duration(i)*time.Second))
			}
		}()
	}
	wg.Wait()
	if got := l.Next("104.28.1.1", t0.Add(time.Minute), 0); got != 6*time.Hour {
		t.Errorf("after 80 bans: %s", got)
	}
}
