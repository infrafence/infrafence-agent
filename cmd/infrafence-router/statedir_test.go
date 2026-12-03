package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A state directory someone else prepared (wrong mode, a symlink, another
// owner) is moved aside and made anew.
func TestEnsureStateDir(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "infrafence")
	if err := ensureStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("new: %v %v", fi, err)
	}
	if err := ensureStateDir(dir); err != nil {
		t.Fatal("an own directory must be kept:", err)
	}

	// Too open.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "block.conf"), []byte("planted"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := ensureStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "block.conf")); !os.IsNotExist(err) {
		t.Fatal("a planted file is still in the state directory")
	}

	// A symlink to elsewhere.
	other := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, dir); err != nil {
		t.Fatal(err)
	}
	if err := ensureStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(dir); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("still a symlink")
	}

	// Another owner.
	old := stateOwner
	stateOwner = func() uint32 { return 12345 }
	err := ensureStateDir(dir)
	stateOwner = old
	if err == nil || !strings.Contains(err.Error(), "could not make it") {
		t.Fatalf("another owner: %v", err)
	}
	entries, _ := os.ReadDir(base)
	aside := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "infrafence.untrusted-") {
			aside++
		}
	}
	if aside != 3 {
		t.Fatalf("%d directories moved aside", aside)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "status.json")
	// A planted fixed temporary name is not used.
	if err := os.Symlink("/etc/passwd", p+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(p, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "{}\n" {
		t.Fatalf("got %q", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
}
