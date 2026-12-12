package dfw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sischkg/dnsmsg"
)

const exampleComZone = `$ORIGIN example.com.
$TTL 1h
@   IN SOA ns1.example.com. admin.example.com. (
            2026121201 3600 900 1209600 300 )
    IN NS   ns1.example.com.
ns1 IN A    192.0.2.1
www IN A    192.0.2.10
www IN AAAA 2001:db8::10
`

const subZone = `$ORIGIN sub.example.com.
$TTL 300
@    IN SOA ns1.sub.example.com. admin.sub.example.com. (
             1 3600 900 1209600 300 )
     IN NS  ns1.sub.example.com.
host IN A   203.0.113.1
`

func mustName(t *testing.T, s string) dnsmsg.DomainName {
	t.Helper()
	n, err := dnsmsg.NewDomainNameFromString(s)
	if err != nil {
		t.Fatalf("name %q: %v", s, err)
	}
	return n
}

func TestZoneSetLoadReader(t *testing.T) {
	s := NewZoneSet()
	z, err := s.LoadReader(strings.NewReader(exampleComZone), "example.com.", 0)
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}
	if z.DefaultTTL != 3600 {
		t.Errorf("DefaultTTL = %d, want 3600 ($TTL 1h)", z.DefaultTTL)
	}
	if _, ok := z.FindRRSet(mustName(t, "www.example.com."), dnsmsg.TYPE_A); !ok {
		t.Errorf("www A missing in parsed zone")
	}
}

func TestZoneSetLoadReaderBadOrigin(t *testing.T) {
	s := NewZoneSet()
	// A label longer than 63 octets is not a valid domain name.
	badOrigin := strings.Repeat("a", 64) + ".example.com."
	if _, err := s.LoadReader(strings.NewReader(exampleComZone), badOrigin, 0); err == nil {
		t.Fatalf("expected error for invalid origin")
	}
	if s.Len() != 0 {
		t.Errorf("Len = %d after failed load, want 0", s.Len())
	}
}

func TestZoneSetLoadReaderParseError(t *testing.T) {
	s := NewZoneSet()
	bad := "$ORIGIN example.com.\n$INCLUDE other.zone\n"
	if _, err := s.LoadReader(strings.NewReader(bad), "example.com.", 300); err == nil {
		t.Fatalf("expected parse error ($INCLUDE unsupported)")
	} else if !strings.Contains(err.Error(), "load zone") {
		t.Errorf("error not wrapped by dfw: %v", err)
	}
}

func TestZoneSetLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example.com.zone")
	if err := os.WriteFile(path, []byte(exampleComZone), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewZoneSet()
	if _, err := s.LoadFile(path, "example.com.", 0); err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if _, ok := s.Zone(mustName(t, "example.com.")); !ok {
		t.Errorf("zone not found by origin after LoadFile")
	}
}

func TestZoneSetLoadFileMissing(t *testing.T) {
	s := NewZoneSet()
	_, err := s.LoadFile(filepath.Join(t.TempDir(), "nope.zone"), "example.com.", 0)
	if err == nil {
		t.Fatalf("expected error for missing file")
	}
}

func TestZoneSetFindLongestMatch(t *testing.T) {
	s := NewZoneSet()
	if _, err := s.LoadReader(strings.NewReader(exampleComZone), "example.com.", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadReader(strings.NewReader(subZone), "sub.example.com.", 0); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		wantOrigin string
		wantFound  bool
	}{
		{"www.example.com.", "example.com.", true},
		{"example.com.", "example.com.", true},
		{"host.sub.example.com.", "sub.example.com.", true}, // child wins over parent
		{"sub.example.com.", "sub.example.com.", true},
		{"deep.host.sub.example.com.", "sub.example.com.", true},
		{"WWW.EXAMPLE.COM.", "example.com.", true}, // case-insensitive
		{"other.net.", "", false},
	}
	for _, c := range cases {
		z, ok := s.Find(mustName(t, c.name))
		if ok != c.wantFound {
			t.Errorf("Find(%s) found = %v, want %v", c.name, ok, c.wantFound)
			continue
		}
		if ok && !z.Origin.Equal(mustName(t, c.wantOrigin)) {
			t.Errorf("Find(%s) origin = %v, want %s", c.name, z.Origin, c.wantOrigin)
		}
	}
}

func TestZoneSetAddReplacesSameOrigin(t *testing.T) {
	s := NewZoneSet()
	if _, err := s.LoadReader(strings.NewReader(exampleComZone), "example.com.", 0); err != nil {
		t.Fatal(err)
	}
	// Re-load the same origin with a different case; must replace, not duplicate.
	if _, err := s.LoadReader(strings.NewReader(exampleComZone), "EXAMPLE.COM.", 0); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 {
		t.Errorf("Len = %d after re-loading same origin, want 1", s.Len())
	}
	if n := len(s.Zones()); n != 1 {
		t.Errorf("Zones() len = %d, want 1", n)
	}
}

func TestZoneSetAddZeroValue(t *testing.T) {
	// Add must work on a zero-value ZoneSet (nil map) without panicking.
	var s ZoneSet
	z := dnsmsg.NewZone(mustName(t, "example.com."), 300)
	s.Add(z)
	if s.Len() != 1 {
		t.Errorf("Len = %d, want 1", s.Len())
	}
}
