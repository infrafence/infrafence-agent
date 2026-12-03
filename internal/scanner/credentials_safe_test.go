package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A site's .env is read without following a symlink, never as a FIFO or a
// device, and only so far.
func TestReadSiteFileRefusesSymlinksAndFIFOs(t *testing.T) {
	dir := t.TempDir()
	zero := filepath.Join(dir, "zero")
	fifo := filepath.Join(dir, "fifo")
	big := filepath.Join(dir, "big")
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, []byte(strings.Repeat("A", 2*maxEnvFile)), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, p := range []string{zero, fifo, filepath.Join(dir, "missing")} {
			if _, _, err := readSiteFile(p, maxEnvFile); err == nil {
				t.Errorf("%s was read", p)
			}
		}
		data, info, err := readSiteFile(big, maxEnvFile)
		if err != nil || len(data) != maxEnvFile || !info.Mode().IsRegular() {
			t.Errorf("regular file: %d bytes, %v", len(data), err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readSiteFile did not return")
	}
}
