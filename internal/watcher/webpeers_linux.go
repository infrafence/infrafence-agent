//go:build linux

package watcher

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// watchClosedWebPeers calls fn with the remote address of each TCP connection
// to a web port the kernel closes (as "ss -E" shows them; Linux 4.2 and
// later). Read-only. Returns only on an error.
func watchClosedWebPeers(fn func(net.IP)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	// SKNLGRP_INET_TCP_DESTROY (1) and SKNLGRP_INET6_TCP_DESTROY (3).
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1<<0 | 1<<2}); err != nil {
		return err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	buf := make([]byte, 64<<10)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			// ENOBUFS: some were missed under load; the next ones come.
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOBUFS) {
				continue
			}
			return err
		}
		// Only the kernel's messages (port 0).
		if a, ok := from.(*unix.SockaddrNetlink); !ok || a.Pid != 0 {
			continue
		}
		closedWebPeers(buf[:n], fn)
	}
}
