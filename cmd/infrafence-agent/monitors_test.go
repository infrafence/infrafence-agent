package main

import (
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/monitor"
)

// A stuck scan is left behind, skipped until it returns; a panic is no crash.
func TestBoundedMonitor(t *testing.T) {
	lateCh := make(chan monitor.ScanResult, 1)
	m := newBoundedMonitor("test", 50*time.Millisecond, func(r monitor.ScanResult) { lateCh <- r })
	release := make(chan struct{})
	stuck := func() monitor.ScanResult { <-release; return monitor.ScanResult{Summary: map[string]string{"n": "1"}} }
	start := time.Now()
	if _, ok := m.run(stuck); ok || time.Since(start) > time.Second {
		t.Fatal("a stuck scan must time out")
	}
	if _, ok := m.run(func() monitor.ScanResult { t.Error("ran while the last scan is stuck"); return monitor.ScanResult{} }); ok {
		t.Fatal("ran while busy")
	}
	close(release)
	select {
	case r := <-lateCh:
		if r.Summary["n"] != "1" {
			t.Fatalf("late result %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the late result was lost")
	}
	for i := 0; i < 1000 && m.busy.Load(); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if r, ok := m.run(func() monitor.ScanResult { return monitor.ScanResult{Summary: map[string]string{"n": "2"}} }); !ok || r.Summary["n"] != "2" {
		t.Fatalf("after the stuck scan: %v %v", r, ok)
	}
	start = time.Now()
	if _, ok := m.run(func() monitor.ScanResult { panic("boom") }); ok || time.Since(start) > time.Second {
		t.Fatal("a panic must end the scan at once")
	}
}
