//go:build !linux

package dfw

import "syscall"

// reusePortSupported reports whether SO_REUSEPORT can be used on this platform.
// On non-Linux platforms DFW falls back to a single socket.
func reusePortSupported() bool { return false }

// controlReusePort is unused on non-Linux platforms (reusePortSupported is
// false) but is defined so the listener code compiles everywhere.
func controlReusePort(network, address string, c syscall.RawConn) error { return nil }
