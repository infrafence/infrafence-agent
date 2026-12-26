//go:build unix

package api

import "golang.org/x/sys/unix"

// freeBytes returns the bytes an unprivileged user may still write on dir's
// filesystem (the journal leaves the reserved blocks alone).
func freeBytes(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(uint64(st.Bavail) * uint64(st.Bsize)), nil
}
