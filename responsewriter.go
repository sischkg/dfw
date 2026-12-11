package dfw

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/sischkg/dnsmsg"
)

// responseWriter is the ResponseWriter implementation shared by the UDP and
// TCP paths.
type responseWriter struct {
	srv       *Server
	transport Transport
	local     netip.AddrPort
	remote    netip.AddrPort

	// udpSock is set for UDP; replies are datagrams to remote, sent from
	// udpSrc/udpIfIndex when known (IP_PKTINFO).
	udpSock    *udpSocket
	udpSrc     netip.Addr
	udpIfIndex int
	// tcpConn is set for TCP; replies are length-prefixed on the connection.
	tcpConn net.Conn

	req     *Request
	delay   time.Duration
	written bool
	dropped bool
}

func (w *responseWriter) Request() *Request { return w.req }

func (w *responseWriter) Delay(d time.Duration) { w.delay = d }

func (w *responseWriter) Drop() { w.dropped = true }

func (w *responseWriter) Reply(m *dnsmsg.Message, opts ...ReplyOption) error {
	o := buildReplyOptions(opts)
	udpLimit := udpSizeLimit(w.req.EDNS, w.srv.cfg.DefaultEDNSUDPSize)
	var tr *TSIGResult
	if w.req != nil {
		tr = w.req.TSIG
	}
	wire, final, err := encodeResponse(m, tr, w.transport, udpLimit, o)
	if err != nil {
		return err
	}
	if err := w.sendFramed(wire); err != nil {
		return err
	}
	w.srv.qlog.logReply(wire, final)
	w.srv.stats.addReply(w.transport, rcodeName(final.RCODE), len(wire))
	w.written = true
	return nil
}

func (w *responseWriter) ReplyRaw(b []byte) error {
	if err := w.sendFramed(b); err != nil {
		return err
	}
	w.srv.qlog.logReply(b, nil)
	w.srv.stats.addReply(w.transport, "RAW", len(b))
	w.written = true
	return nil
}

func (w *responseWriter) ReplyRawTCP(length uint16, b []byte) error {
	if w.transport != TCP {
		return w.ReplyRaw(b)
	}
	w.applyDelay()
	buf := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(buf[:2], length)
	copy(buf[2:], b)
	if err := w.writeTCP(buf); err != nil {
		return err
	}
	w.srv.qlog.logReply(b, nil)
	w.srv.stats.addReply(w.transport, "RAW", len(b))
	w.written = true
	return nil
}

// sendFramed sends payload as one DNS message: a datagram on UDP, or a
// length-prefixed write on TCP.
func (w *responseWriter) sendFramed(payload []byte) error {
	w.applyDelay()
	if w.transport == TCP {
		buf := make([]byte, 2+len(payload))
		binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
		copy(buf[2:], payload)
		return w.writeTCP(buf)
	}
	return w.writeUDP(payload)
}

func (w *responseWriter) applyDelay() {
	if w.delay > 0 {
		time.Sleep(w.delay)
		w.delay = 0
	}
}

func (w *responseWriter) writeUDP(b []byte) error {
	return w.udpSock.writeTo(b, w.udpSrc, w.udpIfIndex, w.remote)
}

func (w *responseWriter) writeTCP(b []byte) error {
	if idle := w.srv.cfg.TCPIdleTimeout; idle > 0 {
		_ = w.tcpConn.SetWriteDeadline(time.Now().Add(idle))
	}
	_, err := w.tcpConn.Write(b)
	return err
}
