package syspath

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests run as an ordinary user: that user stands in for root, and the
// directories above the test's own are taken as they are.
func asRoot(t *testing.T) string {
	t.Helper()
	me := uint32(os.Getuid())
	old, oldGroup := trustedUID, groupHasMembers
	trustedUID = func(uid uint32) bool { return uid == 0 || uid == me }
	groupHasMembers = func(uint32) bool { return true }
	t.Cleanup(func() { trustedUID, groupHasMembers = old, oldGroup })
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Some systems' temporary directories are shared (1777); this test's
	// own subdirectory is not.
	if err := dirsRootOnly(dir); err != nil {
		t.Skipf("the temporary directory's parents are writable by others here: %v", err)
	}
	return dir
}

func TestExecutable(t *testing.T) {
	dir := asRoot(t)
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(bin, "yara")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Executable(prog); err != nil {
		t.Fatalf("root's program: %v", err)
	}
	if p, err := Find("yara", []string{filepath.Join(dir, "none"), bin}); err != nil || p != prog {
		t.Fatalf("Find: %q %v", p, err)
	}

	// Writable by others: refused.
	if err := os.Chmod(prog, 0o757); err != nil {
		t.Fatal(err)
	}
	if err := Executable(prog); !errors.Is(err, ErrUntrusted) {
		t.Errorf("world-writable program: %v", err)
	}
	if err := os.Chmod(prog, 0o755); err != nil {
		t.Fatal(err)
	}
	// In a directory others can write to (/tmp, /opt/<app> a user owns).
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := Executable(prog); !errors.Is(err, ErrUntrusted) {
		t.Errorf("program in a world-writable directory: %v", err)
	}
	if _, err := Find("yara", []string{bin}); err == nil {
		t.Error("Find accepted it")
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// Through a symlink that leads into a writable directory.
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(open, "x"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(open, "x"), filepath.Join(bin, "x")); err != nil {
		t.Fatal(err)
	}
	if err := Executable(filepath.Join(bin, "x")); !errors.Is(err, ErrUntrusted) {
		t.Errorf("symlink into a writable directory: %v", err)
	}
	// Not executable, relative.
	if err := os.WriteFile(filepath.Join(bin, "data"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Executable(filepath.Join(bin, "data")); err == nil {
		t.Error("a non-executable file passed")
	}
	if err := Executable("bin/yara"); err == nil {
		t.Error("a relative path passed")
	}
}

func TestSocket(t *testing.T) {
	dir := asRoot(t)
	// Unix socket paths are short.
	run, err := os.MkdirTemp("/tmp", "sp")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	if err := os.Chmod(run, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(run, "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	// /tmp itself is writable by everyone: a socket under it is never root's.
	if err := Socket(sock); !errors.Is(err, ErrUntrusted) {
		t.Errorf("socket under /tmp: %v", err)
	}
	if err := Socket(filepath.Join(run, "missing.sock")); err == nil {
		t.Error("missing socket passed")
	}
	// A socket in directories only "root" can write to.
	if s2 := filepath.Join(dir, "d.sock"); len(s2) < 100 {
		if l2, err := net.Listen("unix", s2); err == nil {
			defer l2.Close()
			if err := Socket(s2); err != nil {
				t.Errorf("root's socket: %v", err)
			}
		}
	}
	regular := filepath.Join(dir, "docker.sock")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Socket(regular); err == nil {
		t.Error("a regular file passed as a socket")
	}
}

func TestSafePATH(t *testing.T) {
	dir := asRoot(t)
	good := filepath.Join(dir, "good")
	bad := filepath.Join(dir, "bad")
	for _, d := range []string{good, bad} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(bad, 0o777); err != nil {
		t.Fatal(err)
	}
	path := strings.Join([]string{"", ".", "bin", good, bad, filepath.Join(dir, "missing"), good}, ":")
	safe, dropped := SafePATH(path)
	parts := strings.Split(safe, ":")
	if parts[0] != good || strings.Contains(safe, bad) || strings.Contains(safe, ":.:") || strings.HasPrefix(safe, ":") {
		t.Errorf("safe PATH %q", safe)
	}
	if strings.Join(dropped, ",") != ",.,bin,"+bad {
		t.Errorf("dropped %q", dropped)
	}
}

// A directory writable by a group nobody is in (Debian's /usr/local, 2775
// root:staff) is root's alone; by a group with members, it is not.
func TestGroupWritableEmptyGroup(t *testing.T) {
	dir := asRoot(t)
	bin := filepath.Join(dir, "local")
	if err := os.Mkdir(bin, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o2775); err != nil {
		t.Fatal(err)
	}
	// The test's group (not root's, nor the test user's uid) owns it.
	groupHasMembers = func(uint32) bool { return true }
	if _, _, err := Check(bin); err == nil {
		t.Error("group with members accepted")
	}
	groupHasMembers = func(uint32) bool { return false }
	if _, _, err := Check(bin); err != nil {
		t.Errorf("empty group refused: %v", err)
	}
}
