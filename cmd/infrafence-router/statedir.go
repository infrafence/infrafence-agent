package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// stateOwner is the uid the state directory must belong to (root); replaced
// in tests.
var stateOwner = func() uint32 { return uint32(os.Geteuid()) }

// ensureStateDir makes dir the agent's private directory: a real directory
// (not a symlink), owned by the agent's user (root), mode 0700. The state
// directory is in /tmp, where any local account can create it first: a
// directory found otherwise is moved aside and a new one made, so nobody
// else can place or swap the files the agent writes there (the DNS block
// list dnsmasq loads, the event spool).
func ensureStateDir(dir string) error {
	ok := func() (bool, error) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return false, err
		}
		st, isStat := fi.Sys().(*syscall.Stat_t)
		return fi.IsDir() && isStat && st.Uid == stateOwner() && fi.Mode().Perm()&0o077 == 0, nil
	}
	good, err := ok()
	if err == nil && good {
		return nil
	}
	if err == nil {
		aside := fmt.Sprintf("%s.untrusted-%d", dir, time.Now().UnixNano())
		if err := os.Rename(dir, aside); err != nil {
			return fmt.Errorf("%s is not the agent's own directory and can't be moved aside: %w", dir, err)
		}
		log.Printf("[agent] %s was not the agent's own directory (owner, mode or a symlink): moved to %s", dir, aside)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if good, err := ok(); err != nil || !good {
		return fmt.Errorf("%s: could not make it the agent's own directory", dir)
	}
	return nil
}

// writeFileAtomic writes data to path through a new temporary file of its
// own (never a fixed name another account could have prepared) and renames
// it into place.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if err := f.Chmod(perm); werr == nil {
		werr = err
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
