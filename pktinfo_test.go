package dfw

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sischkg/dnsmsg"
)

// TestWildcardLocalAddr checks that with a wildcard UDP bind the handler sees
// the concrete destination address the query arrived on (via IP_PKTINFO), not
// 0.0.0.0, and that the reply still reaches the client.
func TestWildcardLocalAddr(t *testing.T) {
	var gotLocal atomic.Pointer[netip.AddrPort]
	h := HandlerFunc(func(w ResponseWriter, r *Request) error {
		la := r.LocalAddr
		gotLocal.Store(&la)
		return answerA([4]byte{192, 0, 2, 1})(w, r)
	})

	// Bind UDP to the IPv4 wildcard on an ephemeral port.
	cfg := Config{
		Listeners: []ListenConfig{
			{Transport: UDP, AddrPort: netip.AddrPortFrom(netip.IPv4Unspecified(), 0)},
		},
		UDP:            UDPConfig{DisableReusePort: true},
		DisableSignals: true,
	}
	cfg.Metrics.Listeners = []netip.AddrPort{}
	cfg.Metrics.LogInterval = -1
	cfg.Log.Level = 100

	srv, err := New(cfg, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	var port uint16
	for _, b := range srv.Addrs() {
		if b.Transport == UDP {
			port = b.AddrPort.Port()
		}
	}
	if port == 0 {
		t.Fatal("no UDP port bound")
	}

	// Send to 127.0.0.1:port; the destination the server observes should be
	// 127.0.0.1, not 0.0.0.0.
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(buildQuery(t, 0x33, "example.com.", dnsmsg.TYPE_A, false)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	resp := mustParse(t, buf[:n])
	if resp.ANCOUNT != 1 {
		t.Errorf("ANCOUNT = %d, want 1", resp.ANCOUNT)
	}

	la := gotLocal.Load()
	if la == nil {
		t.Fatal("handler did not record LocalAddr")
	}
	if !la.Addr().IsLoopback() {
		t.Errorf("LocalAddr = %s, want the concrete destination 127.0.0.1 (IP_PKTINFO)", la.Addr())
	}
	if la.Addr().IsUnspecified() {
		t.Errorf("LocalAddr is the wildcard %s; IP_PKTINFO did not resolve the destination", la.Addr())
	}
}
