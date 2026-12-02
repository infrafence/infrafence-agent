// Package syspath decides whether a program or a socket the agent uses
// (it runs as root) is root's: a binary it executes, a Docker socket it
// believes, a directory on its PATH. Only root may be able to change such a
// file or any directory on the way to it, otherwise a local account could
// put its own program or socket there and have the agent use it.
package syspath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// trustedUID reports whether uid owns files only root controls. Replaced in
// tests (which do not run as root).
var trustedUID = func(uid uint32) bool { return uid == 0 }

// ErrUntrusted is wrapped by the errors of this package's checks.
var ErrUntrusted = errors.New("not controlled by root alone")

// rootOnly reports whether only root can change fi: owned by root, not
// writable by others, and writable by its group only when that group is
// root's too or has no member at all (Debian's /usr/local is 2775
// root:staff, a group nobody is in unless an administrator adds them).
func rootOnly(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !trustedUID(st.Uid) {
		return false
	}
	perm := fi.Mode().Perm()
	if perm&0o002 != 0 {
		return false
	}
	if perm&0o020 != 0 && st.Gid != 0 && groupHasMembers(st.Gid) {
		return false
	}
	return true
}

// groupHasMembers reports whether any account is in group gid (listed in
// /etc/group, or with it as primary group in /etc/passwd); true when that
// can't be read. Replaced in tests.
var groupHasMembers = func(gid uint32) bool {
	g, err1 := os.ReadFile("/etc/group")
	p, err2 := os.ReadFile("/etc/passwd")
	if err1 != nil || err2 != nil {
		return true
	}
	id := strconv.FormatUint(uint64(gid), 10)
	for _, line := range strings.Split(string(g), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 4 && f[2] == id && strings.TrimSpace(f[3]) != "" {
			return true
		}
	}
	for _, line := range strings.Split(string(p), "\n") {
		if f := strings.Split(line, ":"); len(f) >= 4 && f[3] == id {
			return true
		}
	}
	return false
}

// dirsRootOnly checks every directory from "/" down to the parent of the
// clean absolute path p. A symbolic link on the way is fine (the directory
// holding it is checked), as long as the path it leads to passes too: the
// caller checks the resolved path as well.
func dirsRootOnly(p string) error {
	cur := "/"
	elems := strings.Split(strings.Trim(p, "/"), "/")
	for i := 0; i < len(elems); i++ {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.IsDir() && !rootOnly(fi) {
			return fmt.Errorf("%s: %w", cur, ErrUntrusted)
		}
		cur = filepath.Join(cur, elems[i])
	}
	return nil
}

// Check verifies that path (absolute) and every directory on the way to it,
// as given and as resolved through symbolic links, can be changed by root
// only. It returns the file's resolved path and its own (not followed)
// information.
func Check(path string) (string, fs.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", nil, fmt.Errorf("%s: not a clean absolute path", path)
	}
	if err := dirsRootOnly(path); err != nil {
		return "", nil, err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", nil, err
	}
	if resolved != path {
		if err := dirsRootOnly(resolved); err != nil {
			return "", nil, err
		}
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return "", nil, err
	}
	if !rootOnly(fi) {
		return "", nil, fmt.Errorf("%s: %w", resolved, ErrUntrusted)
	}
	return resolved, fi, nil
}

// Executable checks a program the agent is to run: a regular, executable
// file that only root can change, in directories only root can change.
func Executable(path string) error {
	_, fi, err := Check(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s: not an executable file", path)
	}
	return nil
}

// Socket checks a Unix socket the agent is to believe (a Docker or Podman
// API): a socket owned by root, in directories only root can change. Its
// mode may let a group connect (docker's group), which does not let anyone
// put another socket in its place.
func Socket(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%s: not a clean absolute path", path)
	}
	if err := dirsRootOnly(path); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if resolved != path {
		if err := dirsRootOnly(resolved); err != nil {
			return err
		}
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if fi.Mode()&fs.ModeSocket == 0 || !ok || !trustedUID(st.Uid) {
		return fmt.Errorf("%s: not a socket owned by root", path)
	}
	return nil
}

// Find returns the first of dirs holding an executable name that passes
// Executable.
func Find(name string, dirs []string) (string, error) {
	var firstErr error
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if err := Executable(p); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return p, nil
	}
	if firstErr != nil {
		return "", firstErr
	}
	return "", fmt.Errorf("%s: %w", name, fs.ErrNotExist)
}

// StandardDirs are the system's program directories, in PATH order.
var StandardDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}

// SafePATH returns path (a PATH value) without the entries a local account
// could put a program in: relative ones ("" and "." included) and
// directories that are not root's alone (Check). The standard directories
// are added at the end when missing, so the commands the agent runs by
// name are still found. dropped lists what was left out.
func SafePATH(path string) (safe string, dropped []string) {
	var keep []string
	seen := map[string]bool{}
	for _, d := range filepath.SplitList(path) {
		if seen[d] {
			continue
		}
		seen[d] = true
		if !filepath.IsAbs(d) || filepath.Clean(d) != d {
			dropped = append(dropped, d)
			continue
		}
		if _, fi, err := Check(d); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				dropped = append(dropped, d)
			}
			continue
		} else if !fi.IsDir() {
			dropped = append(dropped, d)
			continue
		}
		keep = append(keep, d)
	}
	for _, d := range StandardDirs {
		if seen[d] {
			continue
		}
		if _, fi, err := Check(d); err == nil && fi.IsDir() {
			keep = append(keep, d)
		}
	}
	return strings.Join(keep, string(filepath.ListSeparator)), dropped
}
