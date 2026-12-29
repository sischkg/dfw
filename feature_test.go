package dfw

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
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

// signedAXFRQuery builds a TSIG-signed AXFR query and returns its wire bytes
// and the request MAC.
func signedAXFRQuery(t *testing.T, key dnsmsg.TSIGKey, id uint16, name string) ([]byte, []byte) {
	t.Helper()
	var msg dnsmsg.Message
	msg.ID = id
	msg.QR = dnsmsg.QRQuery
	if err := msg.SetQuery(name, dnsmsg.CLASS_IN, typeAXFR); err != nil {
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

// TestAXFRTSIGMultiMessageChain checks that a TSIG-signed AXFR streamed as
// several envelopes follows the RFC 8945 Section 5.3.1 MAC chain: the first
// envelope is signed against the request MAC with the full TSIG variables, and
// each later envelope against the preceding envelope's MAC with timers only.
func TestAXFRTSIGMultiMessageChain(t *testing.T) {
	key := testTSIGKey(t)
	store := NewTSIGKeyStore()
	store.Add(key)
	cfg := Config{
		TSIGKeys: store,
		AXFR:     AXFRPolicy{AllowTSIGKeys: []string{"key.example"}},
	}
	_, _, tcp := testServer(t, cfg, axfrHandler())

	raw, reqMAC := signedAXFRQuery(t, key, 0x4243, "example.com.")
	msgs := queryTCP(t, tcp, raw)
	if len(msgs) != 3 {
		t.Fatalf("got %d messages, want 3 (SOA, data, SOA)", len(msgs))
	}

	// The first envelope verifies against the request MAC (full variables);
	// each later one against the prior envelope's MAC with timers only.
	prior := reqMAC
	for i, m := range msgs {
		opts := &dnsmsg.TSIGVerifyOptions{RequestMAC: prior, TimersOnly: i > 0}
		if err := dnsmsg.VerifyTSIG(dnsmsg.WireFormat(m), key, opts); err != nil {
			t.Fatalf("envelope %d TSIG did not verify: %v", i, err)
		}
		resp := mustParse(t, m)
		_, rec, ok := findTSIG(&resp)
		if !ok {
			t.Fatalf("envelope %d has no TSIG record", i)
		}
		prior = rec.MAC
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
	err = srv.SendNotify(secondary, UDP, &notifyMsg, 2*time.Second, func(reply *dnsmsg.Message, raw []byte, err error) {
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

// TestSendNotifyTSIGResponse checks that the NotifyCallback receives the
// reply's raw wire, so the sender can verify a TSIG the secondary put on its
// NOTIFY response against the request's MAC.
func TestSendNotifyTSIGResponse(t *testing.T) {
	key := testTSIGKey(t)

	// A "secondary" that echoes the NOTIFY, signing its response with the
	// request's MAC as RequestMAC (RFC 8945).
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
		var reqMAC []byte
		for _, rr := range q.AdditionalSection {
			if tsig, ok := rr.RData.(dnsmsg.RecordTSIG); ok {
				reqMAC = tsig.MAC
			}
		}
		reply := dnsmsg.Message{ID: q.ID, QR: dnsmsg.QRResponse, OPCODE: q.OPCODE, AA: 1}
		reply.QuestionSection = q.QuestionSection
		reply.QDCOUNT = uint16(len(q.QuestionSection))
		rr, err := reply.SignTSIG(key, &dnsmsg.TSIGOptions{RequestMAC: reqMAC})
		if err != nil {
			return
		}
		reply.AdditionalSection = append(reply.AdditionalSection, rr)
		reply.ARCOUNT++
		var w dnsmsg.WireFormat
		w.WriteWireFormat(reply)
		_, _ = pc.WriteToUDPAddrPort([]byte(w), from)
	}()

	srv, _, _ := testServer(t, Config{}, answerA([4]byte{1, 2, 3, 4}))
	secondary := pc.LocalAddr().(*net.UDPAddr).AddrPort()

	// Build and TSIG-sign the NOTIFY exactly as SendNotify will transmit it:
	// the opcode and QR bit SendNotify sets must already be in place before
	// signing, or the MAC would not match the bytes on the wire.
	var notifyMsg dnsmsg.Message
	notifyMsg.ID = 0x9999
	notifyMsg.OPCODE = dnsmsg.OpcodeNotify
	notifyMsg.QR = dnsmsg.QRQuery
	if err := notifyMsg.SetQuery("example.com.", dnsmsg.CLASS_IN, dnsmsg.TYPE_SOA); err != nil {
		t.Fatal(err)
	}
	notifyMsg.QDCOUNT = 1
	reqRR, err := notifyMsg.SignTSIG(key, nil)
	if err != nil {
		t.Fatalf("SignTSIG: %v", err)
	}
	notifyMsg.AdditionalSection = append(notifyMsg.AdditionalSection, reqRR)
	notifyMsg.ARCOUNT++
	reqMAC := reqRR.RData.(dnsmsg.RecordTSIG).MAC

	done := make(chan error, 1)
	err = srv.SendNotify(secondary, UDP, &notifyMsg, 2*time.Second, func(reply *dnsmsg.Message, raw []byte, err error) {
		if err != nil {
			done <- err
			return
		}
		if raw == nil {
			done <- io.ErrUnexpectedEOF
			return
		}
		done <- dnsmsg.VerifyTSIG(raw, key, &dnsmsg.TSIGVerifyOptions{RequestMAC: reqMAC})
	})
	if err != nil {
		t.Fatalf("SendNotify: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reply TSIG did not verify: %v", err)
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

// freeLoopbackPort returns a currently-free loopback TCP port. There is an
// inherent race between closing the probe listener and the caller binding the
// port, but it is adequate for a loopback test.
func freeLoopbackPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	_ = ln.Close()
	return ap
}

// TestCustomMetricsCollector checks that an application-supplied collector,
// passed via MetricsConfig.Collectors, is served on the metrics endpoint
// alongside the framework's own metrics. It models the "per-zone query count"
// use case.
func TestCustomMetricsCollector(t *testing.T) {
	zoneQueries := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "myapp",
			Name:      "zone_queries_total",
			Help:      "Queries received per zone.",
		},
		[]string{"zone"},
	)

	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		zoneQueries.WithLabelValues("example.com").Inc()
		return answerA([4]byte{192, 0, 2, 1})(w, r)
	})

	mAddr := freeLoopbackPort(t)
	cfg := Config{
		Metrics: MetricsConfig{
			Listeners:  []netip.AddrPort{mAddr},
			Collectors: []prometheus.Collector{zoneQueries},
		},
	}
	_, udp, _ := testServer(t, cfg, h)

	// Drive two queries through the handler so the custom counter advances.
	for i := range 2 {
		queryUDP(t, udp, buildQuery(t, uint16(i), "example.com.", dnsmsg.TYPE_A, false))
	}

	body := scrapeMetrics(t, mAddr)
	// The framework's own metrics are still present...
	if !strings.Contains(body, "dfw_queries_total") {
		t.Errorf("framework metric dfw_queries_total missing from endpoint")
	}
	// ...and so is the application's custom metric with the expected value.
	if !strings.Contains(body, `myapp_zone_queries_total{zone="example.com"} 2`) {
		t.Errorf("custom metric missing or wrong value; body:\n%s", body)
	}
}

// TestCustomMetricsCollectorErrors checks that bad Collectors are reported by
// Start rather than silently ignored.
func TestCustomMetricsCollectorErrors(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	base := func() Config {
		return Config{
			DisableSignals: true,
			Listeners: []ListenConfig{
				{Transport: UDP, AddrPort: netip.AddrPortFrom(loop, 0)},
			},
			Metrics: MetricsConfig{Listeners: []netip.AddrPort{freeLoopbackPort(t)}, LogInterval: -1},
		}
	}
	h := answerA([4]byte{192, 0, 2, 1})

	t.Run("nil", func(t *testing.T) {
		cfg := base()
		cfg.Metrics.Collectors = []prometheus.Collector{nil}
		srv, err := New(cfg, h)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		// On a Start error the framework closes any listeners it already
		// opened, so no Shutdown is needed here.
		if err := srv.Start(); err == nil || !strings.Contains(err.Error(), "Collectors[0] is nil") {
			t.Fatalf("Start error = %v, want nil-collector error", err)
		}
	})

	t.Run("duplicate", func(t *testing.T) {
		dup := func() prometheus.Collector {
			return prometheus.NewCounter(prometheus.CounterOpts{Namespace: "myapp", Name: "dup_total", Help: "x"})
		}
		cfg := base()
		cfg.Metrics.Collectors = []prometheus.Collector{dup(), dup()}
		srv, err := New(cfg, h)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := srv.Start(); err == nil || !strings.Contains(err.Error(), "custom metrics collector 1") {
			t.Fatalf("Start error = %v, want duplicate-registration error", err)
		}
	})
}

// scrapeMetrics fetches the metrics endpoint and returns the body.
func scrapeMetrics(t *testing.T, ap netip.AddrPort) string {
	t.Helper()
	var lastErr error
	// The endpoint goroutine may not be serving the instant Start returns; retry
	// briefly.
	for range 50 {
		resp, err := http.Get("http://" + ap.String() + "/metrics")
		if err != nil {
			lastErr = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /metrics status %d", resp.StatusCode)
		}
		return string(b)
	}
	t.Fatalf("GET /metrics: %v", lastErr)
	return ""
}
