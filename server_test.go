package dfw

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sischkg/dnsmsg"
)

func TestUDPQueryResponse(t *testing.T) {
	_, udp, _ := testServer(t, Config{}, answerA([4]byte{192, 0, 2, 1}))
	raw := buildQuery(t, 0x1234, "example.com.", dnsmsg.TYPE_A, false)
	resp := mustParse(t, queryUDP(t, udp, raw))
	if resp.ID != 0x1234 {
		t.Errorf("ID = %#x, want 0x1234", resp.ID)
	}
	if resp.QR != dnsmsg.QRResponse {
		t.Error("QR not set on response")
	}
	if resp.ANCOUNT != 1 || len(resp.AnswerSection) != 1 {
		t.Fatalf("ANCOUNT = %d, answers = %d, want 1/1", resp.ANCOUNT, len(resp.AnswerSection))
	}
}

func TestTCPQueryResponse(t *testing.T) {
	_, _, tcp := testServer(t, Config{}, answerA([4]byte{192, 0, 2, 2}))
	raw := buildQuery(t, 0x2222, "example.com.", dnsmsg.TYPE_A, false)
	msgs := queryTCP(t, tcp, raw)
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1", len(msgs))
	}
	resp := mustParse(t, msgs[0])
	if resp.ID != 0x2222 || resp.ANCOUNT != 1 {
		t.Errorf("unexpected response: ID=%#x ANCOUNT=%d", resp.ID, resp.ANCOUNT)
	}
}

func TestFormErr(t *testing.T) {
	_, udp, _ := testServer(t, Config{}, answerA([4]byte{192, 0, 2, 1}))
	// 12-byte header with a bogus question count but no question: unparseable.
	raw := make([]byte, 12)
	raw[0], raw[1] = 0xAB, 0xCD
	raw[4], raw[5] = 0x00, 0x01 // QDCOUNT=1 but no question bytes follow
	resp := queryUDP(t, udp, raw)
	// The FORMERR response is a bare 12-octet header; inspect it directly
	// because dnsmsg's parser rejects header-only messages.
	if len(resp) < 12 {
		t.Fatalf("response too short: %d bytes", len(resp))
	}
	if resp[0] != 0xAB || resp[1] != 0xCD {
		t.Errorf("ID = %#x%x, want 0xABCD", resp[0], resp[1])
	}
	if resp[2]&0x80 == 0 {
		t.Error("QR bit not set on FORMERR response")
	}
	if resp[3]&0x0f != dnsmsg.RCodeFormatError {
		t.Errorf("RCODE = %d, want FORMERR(%d)", resp[3]&0x0f, dnsmsg.RCodeFormatError)
	}
}

func TestNotImp(t *testing.T) {
	_, udp, _ := testServer(t, Config{}, answerA([4]byte{192, 0, 2, 1}))
	raw := buildQuery(t, 1, "example.com.", dnsmsg.TYPE_A, false)
	raw[2] |= 2 << 3 // set OPCODE to STATUS(2)
	resp := mustParse(t, queryUDP(t, udp, raw))
	if resp.RCODE != dnsmsg.RCodeNotImplemented {
		t.Errorf("RCODE = %d, want NOTIMP", resp.RCODE)
	}
}

func TestServFailOnHandlerError(t *testing.T) {
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		return errBoom
	})
	_, udp, _ := testServer(t, Config{}, h)
	raw := buildQuery(t, 7, "example.com.", dnsmsg.TYPE_A, false)
	resp := mustParse(t, queryUDP(t, udp, raw))
	if resp.RCODE != dnsmsg.RCodeServerFailure {
		t.Errorf("RCODE = %d, want SERVFAIL", resp.RCODE)
	}
}

func TestServFailOnPanic(t *testing.T) {
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		panic("handler blew up")
	})
	_, udp, _ := testServer(t, Config{}, h)
	raw := buildQuery(t, 8, "example.com.", dnsmsg.TYPE_A, false)
	resp := mustParse(t, queryUDP(t, udp, raw))
	if resp.RCODE != dnsmsg.RCodeServerFailure {
		t.Errorf("RCODE = %d, want SERVFAIL after panic", resp.RCODE)
	}
}

func TestBadVers(t *testing.T) {
	_, udp, _ := testServer(t, Config{}, answerA([4]byte{192, 0, 2, 1}))
	// Build an EDNS query and force the OPT version to 1 (unsupported).
	var msg dnsmsg.Message
	msg.ID = 0x55
	msg.QR = dnsmsg.QRQuery
	if err := msg.SetQuery("example.com.", dnsmsg.CLASS_IN, dnsmsg.TYPE_A); err != nil {
		t.Fatal(err)
	}
	msg.QDCOUNT = 1
	msg.SetEDNS0(dnsmsg.EDNS0DefaultPayloadSize, 0)
	for i := range msg.AdditionalSection {
		if opt, ok := msg.AdditionalSection[i].RData.(dnsmsg.RecordOPT); ok {
			opt.Version = 1
			msg.AdditionalSection[i].RData = opt
		}
	}
	msg.ARCOUNT = uint16(len(msg.AdditionalSection))
	var w dnsmsg.WireFormat
	w.WriteWireFormat(msg)

	resp := mustParse(t, queryUDP(t, udp, []byte(w)))
	if ext := resp.ExtendedRCODE(); ext != dnsmsg.RCodeBadVers {
		t.Errorf("ExtendedRCODE = %d, want BADVERS(16)", ext)
	}
}

func TestDropAndDelay(t *testing.T) {
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		w.Drop()
		return nil
	})
	_, udp, _ := testServer(t, Config{}, h)
	raw := buildQuery(t, 9, "example.com.", dnsmsg.TYPE_A, false)

	conn := dialUDP(t, udp)
	defer func() { _ = conn.Close() }()
	writeAll(t, conn, raw)
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 512)
	if _, err := conn.Read(buf); err == nil {
		t.Error("expected no response for Drop()")
	}
}

func TestReplyRawTCPLength(t *testing.T) {
	// Handler replies with raw bytes and a deliberately wrong TCP length prefix.
	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		return w.ReplyRawTCP(999, payload)
	})
	_, _, tcp := testServer(t, Config{}, h)
	conn := dialTCP(t, tcp)
	defer func() { _ = conn.Close() }()
	raw := buildQuery(t, 1, "example.com.", dnsmsg.TYPE_A, false)
	writeFramed(t, conn, raw)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var lb [2]byte
	readFull(t, conn, lb[:])
	if lb[0] != 0x03 || lb[1] != 0xE7 { // 999
		t.Errorf("length prefix = %d, want 999", int(lb[0])<<8|int(lb[1]))
	}
}

func TestShutdownIsGraceful(t *testing.T) {
	srv, udp, _ := testServer(t, Config{}, answerA([4]byte{192, 0, 2, 1}))
	// one successful query
	_ = queryUDP(t, udp, buildQuery(t, 1, "example.com.", dnsmsg.TYPE_A, false))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}

func TestNewRejectsNilHandler(t *testing.T) {
	if _, err := New(Config{}, nil); err == nil || !strings.Contains(err.Error(), "handler is nil") {
		t.Errorf("New(nil handler) err = %v, want handler is nil", err)
	}
}

var errBoom = errBoomType("boom")

type errBoomType string

func (e errBoomType) Error() string { return string(e) }
