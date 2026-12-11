package authzone

import (
	"testing"

	"github.com/sischkg/dnsmsg"
)

// buildTestZone returns a small NSEC3-signed zone for proof tests.
func buildTestNSEC3Zone(t *testing.T) *Zone {
	t.Helper()
	z, err := New("example.com.", 3600).
		SOA("ns1.example.com.", "hostmaster.example.com.", 1).
		NS("example.com.", "ns1.example.com.").
		A("example.com.", "192.0.2.1").
		A("ns1.example.com.", "192.0.2.53").
		A("www.example.com.", "192.0.2.80").
		SignNSEC3(0)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func mustName(t *testing.T, s string) dnsmsg.DomainName {
	t.Helper()
	d, err := dnsmsg.NewDomainNameFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestNSEC3NoData checks that a NODATA answer carries the NSEC3 that matches the
// queried (existing) name.
func TestNSEC3NoData(t *testing.T) {
	z := buildTestNSEC3Zone(t)
	resp := &dnsmsg.Message{}
	z.denyNoData(resp, mustName(t, "www.example.com."), true)

	match := z.nsec3Match(z.hashName(mustName(t, "www.example.com.")))
	if match == nil {
		t.Fatal("no matching NSEC3 for www.example.com.")
	}
	if !hasNSEC3Owner(resp, match.rr.Name) {
		t.Errorf("NODATA proof missing the matching NSEC3 (owner %s)", match.rr.Name.String())
	}
}

// TestNSEC3NXDomain checks the closest-encloser proof: a match for the closest
// encloser, a cover for the next closer name, and a cover for the wildcard.
func TestNSEC3NXDomain(t *testing.T) {
	z := buildTestNSEC3Zone(t)
	qname := mustName(t, "does-not-exist.example.com.")
	resp := &dnsmsg.Message{}
	z.denyNXDomain(resp, qname, true)

	ce := mustName(t, "example.com.")
	matchCE := z.nsec3Match(z.hashName(ce))
	coverNC := z.nsec3Cover(z.hashName(qname)) // next closer == qname here
	coverWC := z.nsec3Cover(z.hashName(wildcard(ce)))

	for _, want := range []*nsec3Entry{matchCE, coverNC, coverWC} {
		if want == nil {
			t.Fatal("expected NSEC3 entry was nil")
		}
		if !hasNSEC3Owner(resp, want.rr.Name) {
			t.Errorf("NXDOMAIN proof missing NSEC3 owner %s", want.rr.Name.String())
		}
	}
	// Each NSEC3 appears at most once.
	counts := map[string]int{}
	for _, rr := range resp.AuthoritySection {
		if rr.Type == dnsmsg.TYPE_NSEC3 {
			counts[rr.Name.String()]++
		}
	}
	for owner, n := range counts {
		if n != 1 {
			t.Errorf("NSEC3 owner %s appears %d times, want 1", owner, n)
		}
	}
}

func hasNSEC3Owner(resp *dnsmsg.Message, owner dnsmsg.DomainName) bool {
	for _, rr := range resp.AuthoritySection {
		if rr.Type == dnsmsg.TYPE_NSEC3 && rr.Name.Equal(owner) {
			return true
		}
	}
	return false
}
