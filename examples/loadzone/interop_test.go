// Interop tests for the loadzone example. They exercise the running server
// over the wire with an independent DNS stack (github.com/miekg/dns) and the
// external `dig` tool — deliberately NOT dnsmsg — to confirm that other
// applications can talk to a DFW server.
package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sischkg/dfw"
)

// startLoadzone starts the loadzone server on ephemeral loopback ports and
// returns the UDP and TCP "host:port" addresses.
func startLoadzone(t *testing.T) (udpAddr, tcpAddr string) {
	t.Helper()
	zones := dfw.NewZoneSet()
	if _, err := zones.LoadReader(bytes.NewReader(defaultZone), "example.com.", 3600); err != nil {
		t.Fatalf("load bundled zone: %v", err)
	}
	return startServer(t, &handler{zones: zones})
}

// startServer starts h on ephemeral loopback UDP+TCP ports, silences framework
// logs and the metrics endpoint, registers shutdown, and returns the bound
// addresses as "host:port" strings.
func startServer(t *testing.T, h dfw.Handler) (udpAddr, tcpAddr string) {
	t.Helper()
	loop := netip.MustParseAddr("127.0.0.1")
	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: netip.AddrPortFrom(loop, 0)},
			{Transport: dfw.TCP, AddrPort: netip.AddrPortFrom(loop, 0)},
		},
		DisableSignals: true,
	}
	cfg.UDP.DisableReusePort = true
	cfg.Log.Level = slog.Level(100)
	cfg.Metrics.Listeners = []netip.AddrPort{}
	cfg.Metrics.LogInterval = -1

	srv, err := dfw.New(cfg, h)
	if err != nil {
		t.Fatalf("dfw.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	for _, b := range srv.Addrs() {
		switch b.Transport {
		case dfw.UDP:
			udpAddr = b.AddrPort.String()
		case dfw.TCP:
			tcpAddr = b.AddrPort.String()
		}
	}
	if udpAddr == "" || tcpAddr == "" {
		t.Fatalf("missing bound address: udp=%q tcp=%q", udpAddr, tcpAddr)
	}
	return udpAddr, tcpAddr
}

// exchange sends a query to addr over the given network ("udp"/"tcp") using
// miekg/dns and returns the response.
func exchange(t *testing.T, network, addr, name string, qtype uint16, do bool) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	if do {
		m.SetEdns0(1232, true)
	}
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s exchange %s %s: %v", network, name, dns.TypeToString[qtype], err)
	}
	return r
}

func hasType(rrs []dns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

func TestLoadzoneInteropUDP(t *testing.T) {
	udp, _ := startLoadzone(t)

	t.Run("positive A", func(t *testing.T) {
		r := exchange(t, "udp", udp, "www.example.com", dns.TypeA, false)
		if r.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
		}
		if !r.Authoritative {
			t.Errorf("AA not set on authoritative answer")
		}
		var got string
		for _, rr := range r.Answer {
			if a, ok := rr.(*dns.A); ok {
				got = a.A.String()
			}
		}
		if got != "192.0.2.10" {
			t.Errorf("A = %q, want 192.0.2.10", got)
		}
	})

	t.Run("CNAME chase", func(t *testing.T) {
		r := exchange(t, "udp", udp, "ftp.example.com", dns.TypeA, false)
		if !hasType(r.Answer, dns.TypeCNAME) || !hasType(r.Answer, dns.TypeA) {
			t.Errorf("want CNAME + A in answer, got %v", r.Answer)
		}
	})

	t.Run("apex MX", func(t *testing.T) {
		r := exchange(t, "udp", udp, "example.com", dns.TypeMX, false)
		if !hasType(r.Answer, dns.TypeMX) {
			t.Errorf("want MX, got %v", r.Answer)
		}
	})

	t.Run("apex NS", func(t *testing.T) {
		r := exchange(t, "udp", udp, "example.com", dns.TypeNS, false)
		n := 0
		for _, rr := range r.Answer {
			if _, ok := rr.(*dns.NS); ok {
				n++
			}
		}
		if n != 2 {
			t.Errorf("NS count = %d, want 2", n)
		}
	})

	t.Run("delegation referral", func(t *testing.T) {
		r := exchange(t, "udp", udp, "a.sub.example.com", dns.TypeA, false)
		if r.Authoritative {
			t.Errorf("AA set on a referral")
		}
		if !hasType(r.Ns, dns.TypeNS) {
			t.Errorf("want NS in authority (referral), got %v", r.Ns)
		}
	})

	t.Run("NODATA", func(t *testing.T) {
		r := exchange(t, "udp", udp, "www.example.com", dns.TypeTXT, false)
		if r.Rcode != dns.RcodeSuccess {
			t.Errorf("rcode = %s, want NOERROR (NODATA)", dns.RcodeToString[r.Rcode])
		}
		if len(r.Answer) != 0 {
			t.Errorf("NODATA has answers: %v", r.Answer)
		}
		if !hasType(r.Ns, dns.TypeSOA) {
			t.Errorf("want SOA in authority, got %v", r.Ns)
		}
	})

	t.Run("NXDOMAIN", func(t *testing.T) {
		r := exchange(t, "udp", udp, "nope.example.com", dns.TypeA, false)
		if r.Rcode != dns.RcodeNameError {
			t.Errorf("rcode = %s, want NXDOMAIN", dns.RcodeToString[r.Rcode])
		}
		if !hasType(r.Ns, dns.TypeSOA) {
			t.Errorf("want SOA in authority, got %v", r.Ns)
		}
	})
}

func TestLoadzoneInteropTCP(t *testing.T) {
	_, tcp := startLoadzone(t)
	r := exchange(t, "tcp", tcp, "www.example.com", dns.TypeA, false)
	if r.Rcode != dns.RcodeSuccess || !hasType(r.Answer, dns.TypeA) {
		t.Errorf("TCP www A failed: rcode=%s answer=%v", dns.RcodeToString[r.Rcode], r.Answer)
	}
}

// TestLoadzoneDig verifies the server answers the external `dig` tool. It is
// skipped when dig is not installed.
func TestLoadzoneDig(t *testing.T) {
	dig, err := exec.LookPath("dig")
	if err != nil {
		t.Skip("dig not installed")
	}
	udp, _ := startLoadzone(t)
	host, port, _ := strings.Cut(udp, ":")
	out, err := exec.Command(dig, "@"+host, "-p", port, "+noall", "+answer", "www.example.com", "A").CombinedOutput()
	if err != nil {
		t.Fatalf("dig: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "192.0.2.10") {
		t.Errorf("dig output missing A 192.0.2.10:\n%s", out)
	}
}
