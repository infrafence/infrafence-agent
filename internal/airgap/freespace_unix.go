//go:build unix

package airgap

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// freeSpaceMargin is left free on the staging file system besides the
// bundle's files.
const freeSpaceMargin = 64 << 20

// checkFreeSpace refuses to stage need bytes in dir when that would leave
// less than freeSpaceMargin free (the agent's own state lives there too).
func checkFreeSpace(dir string, need int64) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return nil // unknown: the writes themselves fail when the disk is full
	}
	free := uint64(st.Bavail) * uint64(st.Bsize)
	if uint64(need)+freeSpaceMargin > free {
		return fmt.Errorf("not enough free space in %s: the bundle needs %d bytes, %d are free", dir, need, free)
	}
	return nil
}
