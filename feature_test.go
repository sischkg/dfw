package dfw

import (
	"encoding/base64"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sischkg/dnsmsg"
)

func testTSIGKey(t *testing.T) dnsmsg.TSIGKey {
	t.Helper()
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	key, err := dnsmsg.NewTSIGKeyFromString("key.example.", "hmac-sha256.", secret)
	if err != nil {
		t.Fatalf("NewTSIGKeyFromString: %v", err)
	}
	return key
}

func signedQuery(t *testing.T, key dnsmsg.TSIGKey, id uint16, name string) ([]byte, []byte) {
	t.Helper()
	var msg dnsmsg.Message
	msg.ID = id
	msg.QR = dnsmsg.QRQuery
	if err := msg.SetQuery(name, dnsmsg.CLASS_IN, dnsmsg.TYPE_A); err != nil {
		t.Fatal(err)
	}
	msg.QDCOUNT = 1
	rr, err := msg.SignTSIG(key, &dnsmsg.TSIGOptions{})
	if err != nil {
		t.Fatalf("SignTSIG: %v", err)
	}
	reqMAC := rr.RData.(dnsmsg.RecordTSIG).MAC
	msg.AdditionalSection = append(msg.AdditionalSection, rr)
	msg.ARCOUNT++
	var w dnsmsg.WireFormat
	w.WriteWireFormat(msg)
	return []byte(w), reqMAC
}

func TestTSIGVerifyAndSign(t *testing.T) {
	key := testTSIGKey(t)
	store := NewTSIGKeyStore()
	store.Add(key)

	var sawVerified atomic.Bool
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		if r.TSIG != nil && r.TSIG.Verified {
			sawVerified.Store(true)
		}
		return answerA([4]byte{192, 0, 2, 1})(w, r)
	})
	_, udp, _ := testServer(t, Config{TSIGKeys: store}, h)

	raw, reqMAC := signedQuery(t, key, 0x4242, "example.com.")
	respWire := queryUDP(t, udp, raw)
	if !sawVerified.Load() {
		t.Error("handler did not see a verified TSIG request")
	}
	// The response must carry a valid TSIG that verifies against the request MAC.
	if err := dnsmsg.VerifyTSIG(respWire, key, &dnsmsg.TSIGVerifyOptions{RequestMAC: reqMAC}); err != nil {
		t.Errorf("response TSIG did not verify: %v", err)
	}
}

func TestTSIGBadKey(t *testing.T) {
	serverKey := testTSIGKey(t)
	store := NewTSIGKeyStore()
	store.Add(serverKey)

	// Client signs with a key whose name the server does not know.
	secret := base64.StdEncoding.EncodeToString([]byte("ffffffffffffffffffffffffffffffff"))
	otherKey, err := dnsmsg.NewTSIGKeyFromString("unknown.example.", "hmac-sha256.", secret)
	if err != nil {
		t.Fatal(err)
	}
	_, udp, _ := testServer(t, Config{TSIGKeys: store}, answerA([4]byte{192, 0, 2, 1}))

	raw, _ := signedQuery(t, otherKey, 1, "example.com.")
	resp := mustParse(t, queryUDP(t, udp, raw))
	if resp.RCODE != dnsmsg.RCodeNotAuth {
		t.Errorf("RCODE = %d, want NOTAUTH", resp.RCODE)
	}
	_, rec, ok := findTSIG(&resp)
	if !ok {
		t.Fatal("response has no TSIG record")
	}
	if rec.Error != dnsmsg.TSIGErrorBadKey {
		t.Errorf("TSIG error = %d, want BADKEY", rec.Error)
	}
}

func axfrHandler() HandlerFunc {
	return func(w ResponseWriter, r *Request) error {
		if len(r.Message.QuestionSection) == 0 || r.Message.QuestionSection[0].Type != typeAXFR {
			return answerA([4]byte{192, 0, 2, 1})(w, r)
		}
		q := r.Message.QuestionSection[0]
		soa := dnsmsg.ResourceRecord{
			Name: q.QName, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_SOA, TTL: 3600,
			RData: dnsmsg.NewRecordSOA(q.QName, q.QName, 1, 3600, 600, 86400, 300),
		}
		a := dnsmsg.ResourceRecord{
			Name: q.QName, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A, TTL: 300,
			RData: dnsmsg.NewRecordA([4]byte{192, 0, 2, 10}),
		}
		// Leading SOA, data, trailing SOA, each its own message.
		for _, recs := range [][]dnsmsg.ResourceRecord{{soa}, {a}, {soa}} {
			msg := &dnsmsg.Message{
				ID: r.Message.ID, QR: dnsmsg.QRResponse, AA: 1,
				QDCOUNT:         uint16(len(r.Message.QuestionSection)),
				QuestionSection: r.Message.QuestionSection,
				AnswerSection:   recs,
			}
			if err := w.Reply(msg); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestAXFRDefaultDeny(t *testing.T) {
	_, _, tcp := testServer(t, Config{}, axfrHandler())
	raw := buildQuery(t, 1, "example.com.", typeAXFR, false)
	msgs := queryTCP(t, tcp, raw)
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1 (REFUSED)", len(msgs))
	}
	if resp := mustParse(t, msgs[0]); resp.RCODE != dnsmsg.RCodeRefused {
		t.Errorf("RCODE = %d, want REFUSED", resp.RCODE)
	}
}

func TestAXFRAllowedStreams(t *testing.T) {
	cfg := Config{AXFR: AXFRPolicy{AllowFrom: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}
	_, _, tcp := testServer(t, cfg, axfrHandler())
	raw := buildQuery(t, 1, "example.com.", typeAXFR, false)
	msgs := queryTCP(t, tcp, raw)
	if len(msgs) != 3 {
		t.Fatalf("got %d messages, want 3 (SOA, data, SOA)", len(msgs))
	}
	first := mustParse(t, msgs[0])
	if len(first.AnswerSection) != 1 || first.AnswerSection[0].Type != dnsmsg.TYPE_SOA {
		t.Error("first AXFR message should start with SOA")
	}
}

func TestUDPTruncation(t *testing.T) {
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		q := r.Message.QuestionSection[0]
		resp := &dnsmsg.Message{
			ID: r.Message.ID, QR: dnsmsg.QRResponse, AA: 1,
			QDCOUNT:         1,
			QuestionSection: r.Message.QuestionSection,
		}
		for i := range 60 {
			resp.AnswerSection = append(resp.AnswerSection, dnsmsg.ResourceRecord{
				Name: q.QName, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A, TTL: 300,
				RData: dnsmsg.NewRecordA([4]byte{10, 0, byte(i >> 8), byte(i)}),
			})
		}
		return w.Reply(resp)
	})
	_, udp, _ := testServer(t, Config{}, h)
	// No EDNS -> 512-octet limit -> truncation.
	resp := mustParse(t, queryUDP(t, udp, buildQuery(t, 1, "example.com.", dnsmsg.TYPE_A, false)))
	if resp.TC != 1 {
		t.Error("TC bit not set on oversized UDP response")
	}
	if resp.ANCOUNT != 0 {
		t.Errorf("ANCOUNT = %d, want 0 after truncation", resp.ANCOUNT)
	}
}

func TestSendNotify(t *testing.T) {
	// A minimal "secondary" that answers the NOTIFY.
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 65535)
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		q, err := dnsmsg.ParseWireFormat(buf[:n])
		if err != nil {
			return
		}
		reply := dnsmsg.Message{ID: q.ID, QR: dnsmsg.QRResponse, OPCODE: q.OPCODE, AA: 1}
		reply.QuestionSection = q.QuestionSection
		reply.QDCOUNT = uint16(len(q.QuestionSection))
		var w dnsmsg.WireFormat
		w.WriteWireFormat(reply)
		_, _ = pc.WriteToUDPAddrPort([]byte(w), from)
	}()

	srv, _, _ := testServer(t, Config{}, answerA([4]byte{1, 2, 3, 4}))
	secondary := pc.LocalAddr().(*net.UDPAddr).AddrPort()

	var notifyMsg dnsmsg.Message
	notifyMsg.ID = 0x9999
	if err := notifyMsg.SetQuery("example.com.", dnsmsg.CLASS_IN, dnsmsg.TYPE_SOA); err != nil {
		t.Fatal(err)
	}
	notifyMsg.QDCOUNT = 1

	done := make(chan error, 1)
	var gotID uint16
	err = srv.SendNotify(secondary, UDP, &notifyMsg, 2*time.Second, func(reply *dnsmsg.Message, err error) {
		if reply != nil {
			gotID = reply.ID
		}
		done <- err
	})
	if err != nil {
		t.Fatalf("SendNotify: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("notify callback error: %v", err)
		}
		if gotID != 0x9999 {
			t.Errorf("reply ID = %#x, want 0x9999", gotID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("notify callback not called")
	}
}

func TestMetricsCollector(t *testing.T) {
	st := newStats()
	st.addQuery(UDP, "A", 40, true, false, true)
	st.addQuery(TCP, "AAAA", 50, false, false, false)
	st.addReply(UDP, "NOERROR", 60)
	st.connOpened()
	st.connOpened()
	st.connClosed()

	reg := prometheus.NewRegistry()
	reg.MustRegister(newMetricsCollector(st, "dfw"))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	names := map[string]bool{}
	for _, mf := range mfs {
		names[mf.GetName()] = true
	}
	for _, want := range []string{"dfw_queries_total", "dfw_replies_total", "dfw_tcp_connections", "dfw_tcp_connections_peak", "dfw_do_queries_total"} {
		if !names[want] {
			t.Errorf("missing metric %s", want)
		}
	}
	if peak := st.tcpPeak.Load(); peak != 2 {
		t.Errorf("tcp peak = %d, want 2", peak)
	}
}
