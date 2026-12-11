package dfw

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
)

// startUDP opens the UDP socket(s) for lc and starts a read goroutine per
// socket. With SO_REUSEPORT (and unless disabled) it opens several sockets so
// the kernel load-balances datagrams across cores; otherwise it opens one.
func (s *Server) startUDP(lc ListenConfig) error {
	n := 1
	useReuse := !s.cfg.UDP.DisableReusePort && reusePortSupported()
	if useReuse {
		n = s.cfg.UDP.Sockets
		if n <= 0 {
			n = runtime.GOMAXPROCS(0)
		}
	}

	addr := lc.AddrPort.String()
	opened := 0
	for i := 0; i < n; i++ {
		conn, err := listenUDP(addr, useReuse)
		if err != nil {
			if opened == 0 {
				return fmt.Errorf("dfw: cannot listen udp %s: %w", addr, err)
			}
			// Some sockets opened; log and continue with those.
			s.logger.Warn("partial UDP listen", "addr", addr, "error", err)
			break
		}
		s.addCloser(conn)
		local := lc.AddrPort
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			local = ua.AddrPort()
		}
		if opened == 0 {
			s.recordBound(UDP, local)
		}
		sock := newUDPSocket(conn, lc.AddrPort.Addr().Unmap().Is4())
		s.wg.Go(func() { s.readUDP(sock, local) })
		opened++
	}
	return nil
}

func listenUDP(addr string, reuse bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{}
	if reuse {
		lc.Control = controlReusePort
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("listener is not a UDP connection")
	}
	return conn, nil
}

// readUDP reads datagrams from sock and dispatches each inline. Running one
// such goroutine per SO_REUSEPORT socket spreads the load across cores. When
// the platform reports the datagram's destination (IP_PKTINFO), LocalAddr is
// that destination and the reply is sent from the same address and interface.
func (s *Server) readUDP(sock *udpSocket, bound netip.AddrPort) {
	buf := make([]byte, 65535)
	for {
		n, remote, dst, ifIndex, err := sock.readFrom(buf)
		if err != nil {
			if isClosedErr(err) {
				return
			}
			continue
		}
		local := bound
		if dst.IsValid() {
			local = netip.AddrPortFrom(dst.Unmap(), sock.port)
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		rw := &responseWriter{
			srv:        s,
			transport:  UDP,
			local:      local,
			remote:     remote,
			udpSock:    sock,
			udpSrc:     dst,
			udpIfIndex: ifIndex,
		}
		s.dispatch(rw, raw)
	}
}

func isClosedErr(err error) bool {
	return errors.Is(err, net.ErrClosed)
}
