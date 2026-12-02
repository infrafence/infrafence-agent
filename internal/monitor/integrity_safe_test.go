package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A monitored file a user controls can't block the scan, keep it busy or
// make it read another file.
func TestHashMonitoredRefusesUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	oldTrees := userTrees
	userTrees = []string{dir + "/"}
	t.Cleanup(func() { userTrees = oldTrees })

	secret := filepath.Join(t.TempDir(), "id_rsa")
	if err := os.WriteFile(secret, []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	ssh := func(user string) string {
		d := filepath.Join(dir, user, ".ssh")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(d, "authorized_keys")
	}

	ok := ssh("ok")
	if err := os.WriteFile(ok, []byte("ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if h, n, err := hashMonitored(ok); err != nil || n != 17 || len(h) != 64 {
		t.Fatalf("regular file: %q %d %v", h, n, err)
	}

	fifo := ssh("fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	zero := ssh("zero")
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	link := ssh("link")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	// A symlinked .ssh directory.
	if err := os.MkdirAll(filepath.Join(dir, "dirlink"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(secret), filepath.Join(dir, "dirlink", ".ssh")); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "dirlink", ".ssh", "id_rsa")

	for _, p := range []string{fifo, zero, link, dirLink} {
		done := make(chan error, 1)
		go func() { _, _, err := hashMonitored(p); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: read", p)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the read blocked", p)
		}
	}

	big := ssh("big")
	if err := os.Truncate(big, 0); err != nil {
		f, _ := os.Create(big)
		f.Close()
	}
	if err := os.Truncate(big, maxFileSize+1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := hashMonitored(big); !errors.Is(err, errNotMonitored) {
		t.Errorf("over the size limit: %v", err)
	}
}
