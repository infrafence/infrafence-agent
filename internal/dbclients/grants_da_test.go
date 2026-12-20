package dbclients

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withDirectAdmin: no /root/.my.cnf, DirectAdmin's option file in a
// temporary conf directory, owned by the test's account standing for
// diradmin.
func withDirectAdmin(t *testing.T) (rootCnf, daCnf string) {
	t.Helper()
	dir := t.TempDir()
	conf := filepath.Join(dir, "conf")
	if err := os.Mkdir(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	oldRoot, oldDA, oldAccount := rootMyCnf, daMyCnf, daAccount
	rootMyCnf, daMyCnf = filepath.Join(dir, "root.my.cnf"), filepath.Join(conf, "my.cnf")
	daAccount = func() (uint32, uint32, bool) { return uint32(os.Getuid()), uint32(os.Getgid()), true }
	t.Cleanup(func() { rootMyCnf, daMyCnf, daAccount = oldRoot, oldDA, oldAccount })
	if err := os.WriteFile(daMyCnf, []byte("[client]\nuser=da_admin\npassword=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return rootMyCnf, daMyCnf
}

func TestMySQLOptionFileDirectAdmin(t *testing.T) {
	rootCnf, daCnf := withDirectAdmin(t)
	if f := mysqlOptionFile(); f != daCnf {
		t.Errorf("without root's: %q", f)
	}
	// Root's own file comes first.
	_ = os.WriteFile(rootCnf, []byte("[client]\n"), 0o600)
	if f := mysqlOptionFile(); f != rootCnf {
		t.Errorf("with root's: %q", f)
	}
	os.Remove(rootCnf)

	// Writable by others.
	_ = os.Chmod(daCnf, 0o602)
	if f := mysqlOptionFile(); f != "" {
		t.Errorf("world-writable: %q", f)
	}
	_ = os.Chmod(daCnf, 0o600)
	// In a directory others can write to.
	_ = os.Chmod(filepath.Dir(daCnf), 0o777)
	if f := mysqlOptionFile(); f != "" {
		t.Errorf("world-writable directory: %q", f)
	}
	_ = os.Chmod(filepath.Dir(daCnf), 0o700)
	// Under a directory others can write to (they could rename conf/).
	above := filepath.Dir(filepath.Dir(daCnf))
	_ = os.Chmod(above, 0o777)
	if f := mysqlOptionFile(); f != "" {
		t.Errorf("world-writable directory above: %q", f)
	}
	// Unless it is sticky, as /tmp: others cannot rename what is not theirs.
	_ = os.Chmod(above, 0o777|os.ModeSticky)
	if f := mysqlOptionFile(); f != daCnf {
		t.Errorf("sticky directory above: %q", f)
	}
	_ = os.Chmod(above, 0o700)
	// Owned by someone else than root or diradmin.
	daAccount = func() (uint32, uint32, bool) { return uint32(os.Getuid()) + 1, uint32(os.Getgid()), true }
	if os.Getuid() != 0 && mysqlOptionFile() != "" {
		t.Error("foreign owner accepted")
	}
	daAccount = func() (uint32, uint32, bool) { return 0, 0, false }
	if os.Getuid() != 0 && mysqlOptionFile() != "" {
		t.Error("no diradmin account: accepted")
	}
	daAccount = func() (uint32, uint32, bool) { return uint32(os.Getuid()), uint32(os.Getgid()), true }
	// A link is not followed.
	target := filepath.Join(t.TempDir(), "elsewhere.cnf")
	_ = os.WriteFile(target, []byte("[client]\n"), 0o600)
	os.Remove(daCnf)
	if err := os.Symlink(target, daCnf); err != nil {
		t.Fatal(err)
	}
	if f := mysqlOptionFile(); f != "" {
		t.Errorf("symlink: %q", f)
	}
	// Missing: the socket's own authentication.
	os.Remove(daCnf)
	if f := mysqlOptionFile(); f != "" {
		t.Errorf("missing: %q", f)
	}
}

// The query runs with DirectAdmin's file, by path only: the credentials
// never reach the arguments.
func TestReadMySQLGrantsDirectAdmin(t *testing.T) {
	dir := withBinDir(t)
	_, daCnf := withDirectAdmin(t)
	args := filepath.Join(dir, "args")
	_ = os.WriteFile(filepath.Join(dir, "mysql"), []byte("#!/bin/sh\necho \"$@\" > "+args+"; printf 'localhost\\n203.0.113.7\\n'\n"), 0o755)
	got, _, err := ReadMySQLGrants()
	if err != nil || len(got) != 1 || got[0].Entry != "203.0.113.7" {
		t.Fatalf("got %v %v", got, err)
	}
	b, _ := os.ReadFile(args)
	a := string(b)
	if !strings.HasPrefix(a, "--defaults-file="+daCnf+" ") || strings.Contains(a, "secret") || strings.Contains(a, "da_admin") {
		t.Errorf("args: %q", a)
	}
}
