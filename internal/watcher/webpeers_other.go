//go:build !linux

package watcher

import (
	"errors"
	"net"
)

func watchClosedWebPeers(func(net.IP)) error { return errors.New("only on Linux") }
