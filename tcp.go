package dfw

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// startTCP opens the TCP listener for lc and starts its accept loop.
func (s *Server) startTCP(lc ListenConfig) error {
	addr := lc.AddrPort.String()
	netLC := net.ListenConfig{}
	if !s.cfg.UDP.DisableReusePort && reusePortSupported() {
		// SO_REUSEPORT on TCP spreads accepts across cores too; harmless when
		// only one listener is opened per address.
		netLC.Control = controlReusePort
	}
	ln, err := netLC.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("dfw: cannot listen tcp %s: %w", addr, err)
	}
	tln, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return fmt.Errorf("dfw: listener is not a TCP listener")
	}
	s.addCloser(tln)
	if ta, ok := tln.Addr().(*net.TCPAddr); ok {
		s.recordBound(TCP, ta.AddrPort())
	}
	s.wg.Go(func() { s.acceptTCP(tln) })
	return nil
}

func (s *Server) acceptTCP(ln *net.TCPListener) {
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if isClosedErr(err) {
				return
			}
			continue
		}
		// Enforce the concurrent-connection limit: if full, drop the
		// connection immediately rather than queueing it.
		select {
		case s.tcpSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.wg.Go(func() { s.handleTCPConn(conn) })
	}
}

func (s *Server) handleTCPConn(conn *net.TCPConn) {
	defer func() { <-s.tcpSem }()
	defer func() { _ = conn.Close() }()

	s.stats.connOpened()
	defer s.stats.connClosed()

	local := toAddrPort(conn.LocalAddr())
	remote := toAddrPort(conn.RemoteAddr())

	raw, err := readTCPMessage(conn, s.cfg.TCPIdleTimeout)
	if err != nil {
		return
	}

	rw := &responseWriter{
		srv:       s,
		transport: TCP,
		local:     local,
		remote:    remote,
		tcpConn:   conn,
	}
	s.dispatch(rw, raw)
	// One query, one connection: the connection is closed by the deferred
	// Close. AXFR responses are streamed by the handler's repeated Reply calls
	// before dispatch returns.
}

// readTCPMessage reads one length-prefixed DNS message, applying the idle
// timeout to the read.
func readTCPMessage(conn net.Conn, idle time.Duration) ([]byte, error) {
	if idle > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(lenBuf[:])
	if n == 0 {
		return nil, fmt.Errorf("dfw: zero-length TCP message")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func toAddrPort(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case nil:
		return netip.AddrPort{}
	case *net.TCPAddr:
		return v.AddrPort()
	case *net.UDPAddr:
		return v.AddrPort()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}
