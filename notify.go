package dfw

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sischkg/dnsmsg"
)

// NotifyCallback is called with the reply to a NOTIFY, or with a non-nil error
// (such as a timeout) and a nil reply. A timeout error can be told apart from a
// received reply because reply is nil and err is a timeout.
//
// raw is the reply's wire form, so the caller can verify a TSIG on the reply
// with dnsmsg.VerifyTSIG (passing the request's MAC as RequestMAC). raw is set
// whenever bytes were received, including when parsing them into reply fails;
// it is nil only when no reply arrived (for example on timeout).
type NotifyCallback func(reply *dnsmsg.Message, raw []byte, err error)

// SendNotify sends a DNS NOTIFY to dst over the chosen transport. The caller
// builds msg (the framework sets the NOTIFY opcode and the query bit and fixes
// the section counts). Sending is explicit; the framework never sends NOTIFY
// on its own.
//
// When cb is nil the framework does not wait for a reply. When cb is non-nil it
// waits up to timeout for the reply and then invokes cb; on timeout cb is
// called with a nil reply and a timeout error. The transport (UDP or TCP) is
// the caller's choice.
//
// SendNotify returns once the request has been sent; any reply is delivered to
// cb asynchronously.
func (s *Server) SendNotify(dst netip.AddrPort, transport Transport, msg *dnsmsg.Message, timeout time.Duration, cb NotifyCallback) error {
	m := *msg
	m.OPCODE = dnsmsg.OpcodeNotify
	m.QR = dnsmsg.QRQuery
	setCounts(&m)
	var w dnsmsg.WireFormat
	w.WriteWireFormat(m)
	wire := []byte(w)

	switch transport {
	case UDP:
		return s.sendNotifyUDP(dst, wire, timeout, cb)
	case TCP:
		return s.sendNotifyTCP(dst, wire, timeout, cb)
	default:
		return fmt.Errorf("dfw: unknown transport %d", transport)
	}
}

func (s *Server) sendNotifyUDP(dst netip.AddrPort, wire []byte, timeout time.Duration, cb NotifyCallback) error {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return fmt.Errorf("dfw: NOTIFY dial udp %s: %w", dst, err)
	}
	if _, err := conn.Write(wire); err != nil {
		_ = conn.Close()
		return fmt.Errorf("dfw: NOTIFY write udp %s: %w", dst, err)
	}
	if cb == nil {
		_ = conn.Close()
		return nil
	}
	s.wg.Go(func() {
		defer func() { _ = conn.Close() }()
		if timeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
		}
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		if err != nil {
			cb(nil, nil, err)
			return
		}
		deliverReply(buf[:n], cb)
	})
	return nil
}

func (s *Server) sendNotifyTCP(dst netip.AddrPort, wire []byte, timeout time.Duration, cb NotifyCallback) error {
	dialer := net.Dialer{}
	if timeout > 0 {
		dialer.Timeout = timeout
	}
	conn, err := dialer.Dial("tcp", dst.String())
	if err != nil {
		return fmt.Errorf("dfw: NOTIFY dial tcp %s: %w", dst, err)
	}
	framed := make([]byte, 2+len(wire))
	framed[0] = byte(len(wire) >> 8)
	framed[1] = byte(len(wire))
	copy(framed[2:], wire)
	if _, err := conn.Write(framed); err != nil {
		_ = conn.Close()
		return fmt.Errorf("dfw: NOTIFY write tcp %s: %w", dst, err)
	}
	if cb == nil {
		_ = conn.Close()
		return nil
	}
	s.wg.Go(func() {
		defer func() { _ = conn.Close() }()
		reply, err := readTCPMessage(conn, timeout)
		if err != nil {
			cb(nil, nil, err)
			return
		}
		deliverReply(reply, cb)
	})
	return nil
}

func deliverReply(raw []byte, cb NotifyCallback) {
	reply, err := dnsmsg.ParseWireFormat(raw)
	if err != nil {
		cb(nil, raw, err)
		return
	}
	cb(&reply, raw, nil)
}
