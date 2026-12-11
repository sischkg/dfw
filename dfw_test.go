package dfw

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sischkg/dnsmsg"
)

// testServer starts a server on ephemeral loopback UDP and TCP ports with
// SO_REUSEPORT disabled (so a single socket binds the chosen port) and returns
// it with its addresses. It registers cleanup.
func testServer(t *testing.T, cfg Config, h Handler) (*Server, netip.AddrPort, netip.AddrPort) {
	t.Helper()
	loop := netip.MustParseAddr("127.0.0.1")
	cfg.Listeners = []ListenConfig{
		{Transport: UDP, AddrPort: netip.AddrPortFrom(loop, 0)},
		{Transport: TCP, AddrPort: netip.AddrPortFrom(loop, 0)},
	}
	cfg.UDP.DisableReusePort = true
	cfg.DisableSignals = true
	cfg.Log.Level = slog.Level(100) // silence framework logs during tests
	// Disable the metrics endpoint and periodic logging noise by default.
	if cfg.Metrics.Listeners == nil {
		cfg.Metrics.Listeners = []netip.AddrPort{}
	}
	cfg.Metrics.LogInterval = -1

	srv, err := New(cfg, h)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
	})

	var udp, tcp netip.AddrPort
	for _, b := range srv.Addrs() {
		switch b.Transport {
		case UDP:
			udp = b.AddrPort
		case TCP:
			tcp = b.AddrPort
		}
	}
	return srv, udp, tcp
}

// queryUDP sends raw bytes to addr over UDP and returns the response bytes.
func queryUDP(t *testing.T, addr netip.AddrPort, raw []byte) []byte {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(raw); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return buf[:n]
}

// queryTCP sends one length-prefixed message and returns all response messages
// (as raw payloads) until the server closes the connection.
func queryTCP(t *testing.T, addr netip.AddrPort, raw []byte) [][]byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	framed := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(raw)))
	copy(framed[2:], raw)
	if _, err := conn.Write(framed); err != nil {
		t.Fatalf("write tcp: %v", err)
	}
	var msgs [][]byte
	for {
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			break
		}
		n := binary.BigEndian.Uint16(lb[:])
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			break
		}
		msgs = append(msgs, buf)
	}
	return msgs
}

// buildQuery builds a simple query for name/qtype and returns its wire bytes.
func buildQuery(t *testing.T, id uint16, name string, qtype dnsmsg.ResourceType, edns bool) []byte {
	t.Helper()
	var msg dnsmsg.Message
	msg.ID = id
	msg.QR = dnsmsg.QRQuery
	msg.RD = 1
	if err := msg.SetQuery(name, dnsmsg.CLASS_IN, qtype); err != nil {
		t.Fatalf("SetQuery: %v", err)
	}
	msg.QDCOUNT = 1
	if edns {
		msg.SetEDNS0(dnsmsg.EDNS0DefaultPayloadSize, 0)
		msg.ARCOUNT = uint16(len(msg.AdditionalSection))
	}
	var w dnsmsg.WireFormat
	w.WriteWireFormat(msg)
	return []byte(w)
}

func mustParse(t *testing.T, raw []byte) dnsmsg.Message {
	t.Helper()
	m, err := dnsmsg.ParseWireFormat(raw)
	if err != nil {
		t.Fatalf("ParseWireFormat: %v", err)
	}
	return m
}

func dialUDP(t *testing.T, addr netip.AddrPort) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	return conn
}

func dialTCP(t *testing.T, addr netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	return conn
}

func writeAll(t *testing.T, conn net.Conn, b []byte) {
	t.Helper()
	if _, err := conn.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func writeFramed(t *testing.T, conn net.Conn, raw []byte) {
	t.Helper()
	framed := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(raw)))
	copy(framed[2:], raw)
	writeAll(t, conn, framed)
}

func readFull(t *testing.T, conn net.Conn, b []byte) {
	t.Helper()
	if _, err := io.ReadFull(conn, b); err != nil {
		t.Fatalf("readFull: %v", err)
	}
}

// answerA returns a handler that answers every query with one A record.
func answerA(ip [4]byte) HandlerFunc {
	return func(w ResponseWriter, r *Request) error {
		resp := &dnsmsg.Message{
			ID:              r.Message.ID,
			QR:              dnsmsg.QRResponse,
			AA:              1,
			RD:              r.Message.RD,
			RCODE:           dnsmsg.RCodeNoError,
			QDCOUNT:         uint16(len(r.Message.QuestionSection)),
			QuestionSection: r.Message.QuestionSection,
		}
		if len(r.Message.QuestionSection) > 0 {
			q := r.Message.QuestionSection[0]
			resp.AnswerSection = []dnsmsg.ResourceRecord{{
				Name:  q.QName,
				Class: dnsmsg.CLASS_IN,
				Type:  dnsmsg.TYPE_A,
				TTL:   300,
				RData: dnsmsg.NewRecordA(ip),
			}}
		}
		return w.Reply(resp)
	}
}
