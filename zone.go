package dfw

import (
	"fmt"
	"io"
	"os"

	"github.com/sischkg/dnsmsg"
)

// ZoneSet is a collection of authoritative zones indexed by origin.
//
// It is a thin convenience layer over the dnsmsg master-file reader
// (dnsmsg.ParseZone / dnsmsg.ReadZoneFile): the Load methods parse a zone and
// add it to the set, and Find selects the zone that is authoritative for a
// query name by longest-origin match. ZoneSet holds dnsmsg.Zone values; it
// does not itself answer queries, sign, or serve referrals. A handler reads
// the set and builds responses from the zones it returns.
//
// A ZoneSet is not safe for concurrent modification. The intended use is to
// load every zone during start-up and then only read the set (Find, Zone,
// Zones, Len) from handlers, which is safe for concurrent readers.
type ZoneSet struct {
	// zones is keyed by the canonical wire form of each origin, so lookup and
	// replacement are case-insensitive and escape-correct.
	zones map[string]dnsmsg.Zone
}

// NewZoneSet returns an empty ZoneSet.
func NewZoneSet() *ZoneSet {
	return &ZoneSet{zones: make(map[string]dnsmsg.Zone)}
}

// originKey returns the canonical lookup key for an origin.
func originKey(origin dnsmsg.DomainName) string {
	return string(origin.CanonicalWireFormat())
}

// Add inserts z into the set, replacing any existing zone with the same origin
// (compared case-insensitively). The zone's origin is taken from z.Origin.
func (s *ZoneSet) Add(z dnsmsg.Zone) {
	if s.zones == nil {
		s.zones = make(map[string]dnsmsg.Zone)
	}
	s.zones[originKey(z.Origin)] = z
}

// LoadReader parses one RFC 1035 master-file zone from r and adds it to the
// set (replacing any zone with the same origin), returning the parsed zone.
//
// origin and defaultTTL are the defaults in effect before the file sets its
// own: a leading $ORIGIN or $TTL in the file overrides them and becomes the
// zone's apex origin and default TTL. Parsing is delegated to
// dnsmsg.ParseZone; see its documentation for the supported syntax and
// limitations ($INCLUDE and $GENERATE are not supported).
func (s *ZoneSet) LoadReader(r io.Reader, origin string, defaultTTL uint32) (dnsmsg.Zone, error) {
	name, err := dnsmsg.NewDomainNameFromString(origin)
	if err != nil {
		return dnsmsg.Zone{}, fmt.Errorf("dfw: zone origin %q: %w", origin, err)
	}
	z, err := dnsmsg.ParseZone(r, name, defaultTTL)
	if err != nil {
		return dnsmsg.Zone{}, fmt.Errorf("dfw: load zone %q: %w", origin, err)
	}
	s.Add(z)
	return z, nil
}

// LoadFile reads an RFC 1035 master-file zone from path and adds it to the set
// (replacing any zone with the same origin), returning the parsed zone. It is
// LoadReader applied to the file at path; see LoadReader for the meaning of
// origin and defaultTTL.
func (s *ZoneSet) LoadFile(path, origin string, defaultTTL uint32) (dnsmsg.Zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return dnsmsg.Zone{}, fmt.Errorf("dfw: load zone %q: %w", origin, err)
	}
	defer func() { _ = f.Close() }()
	z, err := s.LoadReader(f, origin, defaultTTL)
	if err != nil {
		return dnsmsg.Zone{}, fmt.Errorf("%w (file %q)", err, path)
	}
	return z, nil
}

// Find returns the zone whose origin is the closest ancestor of name, that is
// the authoritative zone for name by longest-origin match. ok is false when no
// zone in the set is an ancestor of name.
//
// When the set holds both a parent and a child zone (a delegation point),
// Find returns the child for names at or below the child's origin, so a
// handler sees the most specific zone. The handler is still responsible for
// returning a referral for names below an in-zone cut point within a zone.
func (s *ZoneSet) Find(name dnsmsg.DomainName) (dnsmsg.Zone, bool) {
	var best dnsmsg.Zone
	bestLabels := -1
	found := false
	for _, z := range s.zones {
		if !name.IsSubdomainOf(z.Origin) {
			continue
		}
		// ParentDomainNames lists the name itself and its ancestors (root
		// excluded), so its length is the label count of the origin: a longer
		// origin is the more specific zone.
		if n := len(z.Origin.ParentDomainNames()); n > bestLabels {
			best = z
			bestLabels = n
			found = true
		}
	}
	return best, found
}

// Zone returns the zone with exactly this origin (compared case-insensitively).
func (s *ZoneSet) Zone(origin dnsmsg.DomainName) (dnsmsg.Zone, bool) {
	z, ok := s.zones[originKey(origin)]
	return z, ok
}

// Zones returns every zone in the set. The order is unspecified.
func (s *ZoneSet) Zones() []dnsmsg.Zone {
	out := make([]dnsmsg.Zone, 0, len(s.zones))
	for _, z := range s.zones {
		out = append(out, z)
	}
	return out
}

// Len returns the number of zones in the set.
func (s *ZoneSet) Len() int { return len(s.zones) }
