package main

import (
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/monitor"
)

// A stuck scan is left behind, skipped until it returns; a panic is no crash.
func TestBoundedMonitor(t *testing.T) {
	m := newBoundedMonitor("test", 50*time.Millisecond)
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
	for i := 0; i < 100 && m.busy.Load(); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if r, ok := m.run(func() monitor.ScanResult { return monitor.ScanResult{Summary: map[string]string{"n": "2"}} }); !ok || r.Summary["n"] != "2" {
		t.Fatalf("after the stuck scan: %v %v", r, ok)
	}
	start = time.Now()
	if _, ok := m.run(func() monitor.ScanResult { panic("boom") }); ok || time.Since(start) > 40*time.Millisecond {
		t.Fatal("a panic must end the scan at once")
	}
}
