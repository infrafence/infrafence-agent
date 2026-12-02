package watcher

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A container's log path never leads out of its mount with "..".
func TestResolveDockerMountNoDotDot(t *testing.T) {
	mounts := map[string]string{"/var/log/nginx": "/srv/site/logs"}
	if got := resolveDockerMount("/var/log/nginx/../../../../etc/shadow", mounts); got != "" {
		t.Errorf("escaped the mount: %s", got)
	}
	if got := resolveDockerMount("/var/log/nginx/access.log", mounts); got != "/srv/site/logs/access.log" {
		t.Errorf("got %q", got)
	}
}

// An access log replaced by a FIFO or a device is refused at once, never
// read (a FIFO would block, /dev/zero never ends).
func TestOpenLogFileRegularOnly(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "access.log")
	if err := syscall.Mkfifo(fifo, 0o666); err != nil {
		t.Fatal(err)
	}
	zero := filepath.Join(dir, "zero.log")
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(dir, "ok.log")
	if err := os.WriteFile(regular, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, p := range []string{fifo, zero} {
			if f, err := openLogFile(p, false); err == nil {
				f.Close()
				t.Errorf("%s opened", p)
			}
		}
		f, err := openLogFile(regular, false)
		if err != nil {
			t.Errorf("regular file: %v", err)
			return
		}
		f.Close()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("openLogFile blocked")
	}
}
