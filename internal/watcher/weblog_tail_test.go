package watcher

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A backlog larger than one read (read over several ticks) is a backlog
// to the end: none of it counts for http_flood. Requests logged after it
// do. An over-long line is dropped up to its end.
func TestTailBacklogOverSeveralReads(t *testing.T) {
	w, rec, _ := newFloodWatcher(t)
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(floodLine("198.51.100.1", "/", "Mozilla/5.0", 200)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caughtUp := make(chan struct{}, 1)
	testHookCaughtUp = func(string) {
		select {
		case caughtUp <- struct{}{}:
		default:
		}
	}
	t.Cleanup(func() { testHookCaughtUp = nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.tailWithContext(ctx, path); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	appendLog := func(s string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	waitFor := func(cond func() bool) bool {
		for range 600 {
			if cond() {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}
	// The tail starts at the end of the log: it has when it reads a new line.
	if !waitFor(func() bool {
		appendLog(floodLine("198.51.100.1", "/", "Mozilla/5.0", 200) + "\n")
		return w.RequestsAnalyzed() > 0
	}) {
		t.Fatal("the tail did not start")
	}

	// The backlog: lines of an hour ago.
	var b strings.Builder
	for i := 0; b.Len() < maxTailRead+maxTailRead/4; i++ {
		fmt.Fprintf(&b, "%s\n", strings.Replace(floodLine("203.0.113.30", fmt.Sprintf("/page?id=%d", i), "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", 200), "10:00:00", "09:00:00", 1))
	}
	// An over-long line whose end looks like a request of its own.
	b.WriteString(strings.Repeat("x", 2*maxTailLine) + floodLine("203.0.113.31", "/", "Mozilla/5.0", 200) + "\n")
	// Renamed into place, as a whole: the tail could see an append of this
	// size half written, still below the backlog threshold, and rightly take
	// those lines for live ones.
	if err := os.WriteFile(path+".new", []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}

	// Caught up: a few live requests count.
	select {
	case <-caughtUp:
	case <-time.After(60 * time.Second):
		t.Fatal("the backlog was not read to its end")
	}
	var live strings.Builder
	for i := range 2 * httpFloodDefault {
		fmt.Fprintf(&live, "%s\n", floodLine("203.0.113.32", fmt.Sprintf("/p%d", i), "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", 200))
	}
	appendLog(live.String())
	if !waitFor(func() bool { _, bans := rec.snapshot(); return len(bans) > 0 }) {
		t.Fatal("live requests after the backlog were not counted")
	}
	settle()
	_, bans := rec.snapshot()
	for _, b := range bans {
		if !strings.HasPrefix(b, "203.0.113.32 ") {
			t.Errorf("ban from the backlog or a dropped line: %s", b)
		}
	}
}

// A log rotated by renaming it and creating a new one is read from the
// start of the new one, even when it is already longer than the old one.
func TestTailRotationByRename(t *testing.T) {
	w := NewWebWatcher(nil, nil, func(string, string, int) {}, func(string, string, string, map[string]string) {})
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	line := func(i int) string {
		return combinedLine("198.51.100.9", "GET", fmt.Sprintf("/p%d", i), 200, chromeUA) + "\n"
	}
	os.WriteFile(path, []byte(line(0)), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.tailWithContext(ctx, path); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(300 * time.Millisecond)

	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(line(1))
	f.Close()
	waitAnalyzed := func(want uint64) {
		t.Helper()
		var got uint64
		for range 50 {
			time.Sleep(100 * time.Millisecond)
			if got += w.RequestsAnalyzed(); got >= want {
				break
			}
		}
		if got != want {
			t.Fatalf("%d lines read, want %d", got, want)
		}
	}
	waitAnalyzed(1)

	os.Rename(path, path+".1")
	var b strings.Builder
	for i := 2; i < 7; i++ {
		b.WriteString(line(i))
	}
	os.WriteFile(path, []byte(b.String()), 0o644)
	waitAnalyzed(5)
}
