//go:build linux

package dfw

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// reusePortSupported reports whether SO_REUSEPORT can be used on this platform.
func reusePortSupported() bool { return true }

// controlReusePort is a net.ListenConfig.Control that sets SO_REUSEPORT on the
// socket before bind, so several sockets can share the same address and the
// kernel load-balances across them.
func controlReusePort(network, address string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return sockErr
}
