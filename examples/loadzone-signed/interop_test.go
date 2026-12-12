// Interop tests for the loadzone-signed example. They drive the running
// server over the wire with an independent DNS stack (github.com/miekg/dns)
// and the external `delv` validator — deliberately NOT dnsmsg — to confirm
// that other applications, including a validating resolver, accept what a DFW
// server serves from a pre-signed zone.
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

func startSigned(t *testing.T) (udpAddr, tcpAddr string) {
	t.Helper()
	zones := dfw.NewZoneSet()
	if _, err := zones.LoadReader(bytes.NewReader(signedZone), "example.com.", 3600); err != nil {
		t.Fatalf("load bundled signed zone: %v", err)
	}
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

	srv, err := dfw.New(cfg, &handler{zones: zones})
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

func exchange(t *testing.T, addr, name string, qtype uint16, do bool) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	if do {
		m.SetEdns0(4096, true)
	}
	c := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange %s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return r
}

// rrsigCovering reports whether rrs contains an RRSIG covering type covered.
func rrsigCovering(rrs []dns.RR, covered uint16) bool {
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == covered {
			return true
		}
	}
	return false
}

func hasType(rrs []dns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

func TestSignedInterop(t *testing.T) {
	udp, _ := startSigned(t)

	t.Run("positive A with RRSIG (DO)", func(t *testing.T) {
		r := exchange(t, udp, "www.example.com", dns.TypeA, true)
		if r.Rcode != dns.RcodeSuccess || !r.Authoritative {
			t.Fatalf("rcode=%s aa=%v", dns.RcodeToString[r.Rcode], r.Authoritative)
		}
		if !hasType(r.Answer, dns.TypeA) {
			t.Errorf("no A in answer")
		}
		if !rrsigCovering(r.Answer, dns.TypeA) {
			t.Errorf("no RRSIG(A) in answer: %v", r.Answer)
		}
	})

	t.Run("no RRSIG without DO", func(t *testing.T) {
		r := exchange(t, udp, "www.example.com", dns.TypeA, false)
		if rrsigCovering(r.Answer, dns.TypeA) {
			t.Errorf("RRSIG returned although DO was not set")
		}
	})

	t.Run("DNSKEY with RRSIG", func(t *testing.T) {
		r := exchange(t, udp, "example.com", dns.TypeDNSKEY, true)
		if !hasType(r.Answer, dns.TypeDNSKEY) || !rrsigCovering(r.Answer, dns.TypeDNSKEY) {
			t.Errorf("want DNSKEY + RRSIG, got %v", r.Answer)
		}
	})

	t.Run("NODATA with NSEC", func(t *testing.T) {
		r := exchange(t, udp, "www.example.com", dns.TypeTXT, true)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Fatalf("rcode=%s answers=%d, want NOERROR/0", dns.RcodeToString[r.Rcode], len(r.Answer))
		}
		if !hasType(r.Ns, dns.TypeSOA) || !rrsigCovering(r.Ns, dns.TypeSOA) {
			t.Errorf("want SOA + RRSIG in authority, got %v", r.Ns)
		}
		if !hasType(r.Ns, dns.TypeNSEC) || !rrsigCovering(r.Ns, dns.TypeNSEC) {
			t.Errorf("want NSEC + RRSIG in authority, got %v", r.Ns)
		}
	})

	t.Run("NXDOMAIN with NSEC", func(t *testing.T) {
		r := exchange(t, udp, "nope.example.com", dns.TypeA, true)
		if r.Rcode != dns.RcodeNameError {
			t.Fatalf("rcode=%s, want NXDOMAIN", dns.RcodeToString[r.Rcode])
		}
		if !hasType(r.Ns, dns.TypeSOA) || !rrsigCovering(r.Ns, dns.TypeSOA) {
			t.Errorf("want SOA + RRSIG, got %v", r.Ns)
		}
		if !hasType(r.Ns, dns.TypeNSEC) || !rrsigCovering(r.Ns, dns.TypeNSEC) {
			t.Errorf("want NSEC + RRSIG, got %v", r.Ns)
		}
	})
}

// TestSignedDelv validates responses with the external delv tool (island of
// trust, using the bundled trust anchor). Skipped when delv is not installed.
// If it fails with an expiry error, regenerate the fixture (see README.md).
func TestSignedDelv(t *testing.T) {
	delv, err := exec.LookPath("delv")
	if err != nil {
		t.Skip("delv not installed")
	}
	udp, _ := startSigned(t)
	host, port, _ := strings.Cut(udp, ":")

	run := func(name, qtype string) string {
		t.Helper()
		out, _ := exec.Command(delv, "@"+host, "-p", port,
			"-a", "example.com.anchor", "+root=example.com", name, qtype).CombinedOutput()
		return string(out)
	}

	t.Run("positive fully validated", func(t *testing.T) {
		out := run("www.example.com", "A")
		if !strings.Contains(out, "; fully validated") {
			t.Errorf("delv did not fully validate:\n%s", out)
		}
	})
	t.Run("DNSKEY fully validated", func(t *testing.T) {
		out := run("example.com", "DNSKEY")
		if !strings.Contains(out, "; fully validated") {
			t.Errorf("delv did not fully validate DNSKEY:\n%s", out)
		}
	})
	t.Run("NXDOMAIN negative validated", func(t *testing.T) {
		out := run("nope.example.com", "A")
		if !strings.Contains(out, "; negative response, fully validated") {
			t.Errorf("delv did not validate NXDOMAIN:\n%s", out)
		}
	})
	t.Run("NODATA negative validated", func(t *testing.T) {
		out := run("www.example.com", "TXT")
		if !strings.Contains(out, "; negative response, fully validated") {
			t.Errorf("delv did not validate NODATA:\n%s", out)
		}
	})
}
