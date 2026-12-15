package watcher

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A log rotated and deleted is not held open by its tail.
func TestRotatedLogNotHeldOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "site.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := (&recorder{}).watcher(LogPathInfo{Path: path, Server: "nginx"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.tailWithContext(ctx, path) }()
	defer func() { cancel(); <-done }()

	time.Sleep(700 * time.Millisecond)
	if err := os.Rename(path, path+"_rotate_tmp"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + "_rotate_tmp"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)

	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if l, _ := os.Readlink("/proc/self/fd/" + fd.Name()); strings.HasPrefix(l, dir) && strings.HasSuffix(l, "(deleted)") {
			t.Errorf("still open: %s", l)
		}
	}
}
