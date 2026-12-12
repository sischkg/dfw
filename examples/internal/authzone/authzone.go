// Package authzone is a tiny authoritative zone server shared by the DFW
// examples. It is deliberately small and illustrative, not a full
// implementation, but the answers it does produce are RFC-correct.
//
// It supports:
//   - building a zone from records,
//   - online pre-signing with the DFW DNSSEC key store (NSEC or NSEC3),
//   - complete NSEC3 denial of existence (RFC 5155 Section 7.2): the matching
//     NSEC3 for NODATA, and the closest-encloser proof (match + next-closer
//     cover + wildcard cover) for NXDOMAIN, which delv validates fully,
//   - NSEC denial of existence (the matching NSEC for NODATA, the covering NSEC
//     for NXDOMAIN),
//   - serving several zones at once with longest-origin matching, and
//   - returning a delegation referral for names below an in-zone cut point.
//
// The example zones have no empty non-terminals, wildcards, opt-out or in-zone
// delegations in a signed zone, so the proofs above are sufficient. Both NSEC
// and NSEC3 negative answers validate in a resolver: delv reports
// "; negative response, fully validated" for NXDOMAIN and NODATA.
//
// The denial-of-existence and name arithmetic use dnsmsg helpers directly:
// NSEC3Hash, Zone.NSEC3Match / Zone.NSEC3Cover, RecordNSEC.Covers,
// DomainName.IsSubdomainOf / WildcardName / ParentDomainNames.
package authzone

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

// Mode selects how a zone proves non-existence.
type Mode int

const (
	// Unsigned leaves the zone without DNSSEC.
	Unsigned Mode = iota
	// NSEC signs the zone with NSEC records (RFC 4034).
	NSEC
	// NSEC3 signs the zone with NSEC3 records (RFC 5155).
	NSEC3
)

// Zone is a buildable authoritative zone.
type Zone struct {
	origin   dnsmsg.DomainName
	originLC string
	ttl      uint32
	zone     dnsmsg.Zone
	mode     Mode
	err      error

	// delegations are non-apex owner names that carry NS records (cut points).
	delegations []dnsmsg.DomainName

	// Filled by finalize/sign.
	index  map[string]map[dnsmsg.ResourceType][]dnsmsg.ResourceRecord
	rrsigs map[string][]dnsmsg.ResourceRecord
	soa    []dnsmsg.ResourceRecord
	keys   *dfw.DNSSECKeyStore
	dnskey *dnsmsg.DNSSECKey

	// NSEC3 parameters used to sign (NSEC3 mode). The NSEC3 proofs call
	// z.zone.NSEC3Match / NSEC3Cover, which recompute the chain from the
	// authoritative owner names in z.zone (no NSEC3/RRSIG records, so the
	// chain is not polluted by the hashed-label owner names).
	nsec3Salt []byte
	nsec3Iter uint16
}

// New starts a zone with the given origin (for example "example.com.") and
// default TTL.
func New(origin string, ttl uint32) *Zone {
	o, err := dnsmsg.NewDomainNameFromString(origin)
	z := &Zone{origin: o, originLC: lower(origin), ttl: ttl, err: err}
	z.zone = dnsmsg.NewZone(o, ttl)
	return z
}

func (z *Zone) name(s string) dnsmsg.DomainName {
	d, err := dnsmsg.NewDomainNameFromString(s)
	if err != nil && z.err == nil {
		z.err = fmt.Errorf("authzone %s: bad name %q: %w", z.originLC, s, err)
	}
	return d
}

// SOA sets the apex SOA record.
func (z *Zone) SOA(mname, rname string, serial uint32) *Zone {
	soa := dnsmsg.NewRecordSOA(z.name(mname), z.name(rname), serial, 7200, 3600, 1209600, z.ttl)
	z.zone.AddRRSet(dnsmsg.NewRRSet(z.origin, dnsmsg.CLASS_IN, dnsmsg.TYPE_SOA, z.ttl, soa))
	return z
}

// NS adds an NS record at owner. A non-apex owner marks a delegation point.
func (z *Zone) NS(owner string, nsdname string) *Zone {
	on := z.name(owner)
	z.zone.AddRRSet(dnsmsg.NewRRSet(on, dnsmsg.CLASS_IN, dnsmsg.TYPE_NS, z.ttl, dnsmsg.NewRecordNS(z.name(nsdname))))
	if !on.Equal(z.origin) {
		z.delegations = append(z.delegations, on)
	}
	return z
}

// A adds an A record.
func (z *Zone) A(owner, addr string) *Zone {
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() {
		if z.err == nil {
			z.err = fmt.Errorf("authzone %s: bad IPv4 %q", z.originLC, addr)
		}
		return z
	}
	z.zone.AddRRSet(dnsmsg.NewRRSet(z.name(owner), dnsmsg.CLASS_IN, dnsmsg.TYPE_A, z.ttl, dnsmsg.NewRecordA(ip.As4())))
	return z
}

// AAAA adds an AAAA record.
func (z *Zone) AAAA(owner, addr string) *Zone {
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is6() {
		if z.err == nil {
			z.err = fmt.Errorf("authzone %s: bad IPv6 %q", z.originLC, addr)
		}
		return z
	}
	z.zone.AddRRSet(dnsmsg.NewRRSet(z.name(owner), dnsmsg.CLASS_IN, dnsmsg.TYPE_AAAA, z.ttl, dnsmsg.NewRecordAAAA(ip.As16())))
	return z
}

// TXT adds a TXT record with a single string.
func (z *Zone) TXT(owner, text string) *Zone {
	z.zone.AddRRSet(dnsmsg.NewRRSet(z.name(owner), dnsmsg.CLASS_IN, dnsmsg.TYPE_TXT, z.ttl, dnsmsg.NewRecordTXT([]byte(text))))
	return z
}

// Finalize builds an unsigned zone ready to serve.
func (z *Zone) Finalize() (*Zone, error) {
	if z.err != nil {
		return nil, z.err
	}
	z.mode = Unsigned
	z.build(nil)
	return z, nil
}

// SignNSEC generates an Ed25519 key, publishes its DNSKEY, signs the zone with
// NSEC and returns the ready-to-serve zone.
func (z *Zone) SignNSEC() (*Zone, error) { return z.sign(NSEC, 0) }

// SignNSEC3 is like SignNSEC but uses NSEC3. Pass 0 iterations and no salt for
// the RFC 9276 recommendation.
func (z *Zone) SignNSEC3(iterations uint16) (*Zone, error) { return z.sign(NSEC3, iterations) }

func (z *Zone) sign(mode Mode, iterations uint16) (*Zone, error) {
	if z.err != nil {
		return nil, z.err
	}
	z.mode = mode
	z.keys = dfw.NewDNSSECKeyStore()

	// Generate a combined signing key (CSK, flags 257) with Ed25519.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key := &dnsmsg.DNSSECKey{
		Name:          z.origin,
		Flags:         257, // KSK/CSK: secure entry point + zone key
		Protocol:      3,
		Algorithm:     15, // Ed25519
		PublicKey:     pub,
		PrivateParams: map[string][]byte{"PrivateKey": priv.Seed()},
	}
	z.keys.AddKey(key)
	z.dnskey = key

	// Publish the DNSKEY in the zone so it is signed too.
	z.zone.AddRRSet(dnsmsg.NewRRSet(z.origin, dnsmsg.CLASS_IN, dnsmsg.TYPE_DNSKEY, z.ttl, key.ToDNSKEY()))

	var signRRs []dnsmsg.ResourceRecord
	if mode == NSEC {
		signRRs, err = z.keys.SignZone(z.zone, key)
	} else {
		params := dfw.NSEC3Params{Iterations: iterations}
		z.nsec3Iter = params.Iterations
		z.nsec3Salt = params.Salt
		signRRs, err = z.keys.SignZoneNSEC3(z.zone, key, params)
	}
	if err != nil {
		return nil, err
	}
	z.build(signRRs)
	return z, nil
}

// build flattens the original and signing records into the lookup index.
func (z *Zone) build(extra []dnsmsg.ResourceRecord) {
	z.index = map[string]map[dnsmsg.ResourceType][]dnsmsg.ResourceRecord{}
	z.rrsigs = map[string][]dnsmsg.ResourceRecord{}
	add := func(rr dnsmsg.ResourceRecord) {
		owner := lower(rr.Name.String())
		if rr.Type == dnsmsg.TYPE_RRSIG {
			z.rrsigs[owner] = append(z.rrsigs[owner], rr)
			return
		}
		if z.index[owner] == nil {
			z.index[owner] = map[dnsmsg.ResourceType][]dnsmsg.ResourceRecord{}
		}
		z.index[owner][rr.Type] = append(z.index[owner][rr.Type], rr)
	}
	for _, rs := range z.zone.RRsets {
		for _, rd := range rs.RData {
			add(dnsmsg.ResourceRecord{Name: rs.Name, Class: rs.Class, Type: rs.Type, TTL: rs.TTL, RData: rd})
		}
	}
	for _, rr := range extra {
		add(rr)
	}
	// SOA for authority sections.
	z.soa = z.index[z.originLC][dnsmsg.TYPE_SOA]
}

// TrustAnchorLine returns the zone's DNSKEY in presentation form, suitable as a
// delv/named trust anchor. It is empty for an unsigned zone.
func (z *Zone) TrustAnchorLine() string {
	if z.dnskey == nil {
		return ""
	}
	return fmt.Sprintf("%s %d IN DNSKEY %s", z.originLC, z.ttl, z.dnskey.ToDNSKEY().String())
}

// Origin returns the zone's origin as a lowercase string.
func (z *Zone) Origin() string { return z.originLC }

// Run starts a DFW server on listen (UDP+TCP) serving zones, logs each signed
// zone's trust anchor, and blocks until SIGINT/SIGTERM.
func Run(listen string, zones ...*Zone) error {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listen, err)
	}
	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: ap},
			{Transport: dfw.TCP, AddrPort: ap},
		},
		DisableSignals: true,
	}
	srv, err := dfw.New(cfg, NewServer(zones...))
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	for _, z := range zones {
		if anchor := z.TrustAnchorLine(); anchor != "" {
			log.Printf("zone %s trust anchor: %s", z.Origin(), anchor)
		} else {
			log.Printf("zone %s (unsigned)", z.Origin())
		}
	}
	log.Printf("listening on %s (UDP+TCP)", ap)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	return srv.Shutdown(context.Background())
}

// Server serves one or more zones as a dfw.Handler.
type Server struct{ zones []*Zone }

// NewServer builds a handler for the given zones.
func NewServer(zones ...*Zone) *Server { return &Server{zones: zones} }

// ServeDNS implements dfw.Handler.
func (s *Server) ServeDNS(w dfw.ResponseWriter, r *dfw.Request) error {
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		RD:              r.Message.RD,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	}
	do := r.EDNS != nil && r.EDNS.DO
	if r.EDNS != nil {
		resp.SetEDNS0(1232, ednsFlags(do))
	}
	if len(r.Message.QuestionSection) == 0 {
		resp.RCODE = dnsmsg.RCodeRefused
		return w.Reply(resp)
	}
	q := r.Message.QuestionSection[0]
	z := s.selectZone(q.QName)
	if z == nil {
		resp.RCODE = dnsmsg.RCodeRefused
		return w.Reply(resp)
	}
	z.answer(resp, q, do)
	return w.Reply(resp)
}

// selectZone returns the hosted zone whose origin is the longest suffix of name.
func (s *Server) selectZone(name dnsmsg.DomainName) *Zone {
	var best *Zone
	bestLabels := -1
	for _, z := range s.zones {
		if name.IsSubdomainOf(z.origin) {
			if n := len(z.origin.ParentDomainNames()); n > bestLabels {
				best, bestLabels = z, n
			}
		}
	}
	return best
}

// answer fills resp for a query within z.
func (z *Zone) answer(resp *dnsmsg.Message, q dnsmsg.QuestionSectionEntry, do bool) {
	resp.AA = 1
	qn := lower(q.QName.String())

	// Delegation referral: a cut point above the name, not the apex.
	if dp := z.delegationFor(q.QName); dp != "" {
		resp.AA = 0
		resp.AuthoritySection = append(resp.AuthoritySection, z.index[dp][dnsmsg.TYPE_NS]...)
		return
	}

	owner, ok := z.index[qn]
	if ok {
		if recs := owner[q.Type]; len(recs) > 0 {
			resp.AnswerSection = append(resp.AnswerSection, recs...)
			if do {
				resp.AnswerSection = append(resp.AnswerSection, z.rrsigFor(qn, q.Type)...)
			}
			return
		}
		// NODATA: name exists, type does not.
		z.addSOA(resp, do)
		z.denyNoData(resp, q.QName, do)
		return
	}

	// NXDOMAIN.
	resp.RCODE = dnsmsg.RCodeNameError
	z.addSOA(resp, do)
	z.denyNXDomain(resp, q.QName, do)
}

// delegationFor returns the lowercase owner of the delegation cut point at or
// above qname, or "" when none applies.
func (z *Zone) delegationFor(qname dnsmsg.DomainName) string {
	for _, dp := range z.delegations {
		if qname.IsSubdomainOf(dp) {
			return lower(dp.String())
		}
	}
	return ""
}

func (z *Zone) rrsigFor(owner string, covered dnsmsg.ResourceType) []dnsmsg.ResourceRecord {
	var out []dnsmsg.ResourceRecord
	for _, rr := range z.rrsigs[owner] {
		if sig, ok := rr.RData.(dnsmsg.RecordRRSIG); ok && sig.TypeCovered == uint16(covered) {
			out = append(out, rr)
		}
	}
	return out
}

func (z *Zone) addSOA(resp *dnsmsg.Message, do bool) {
	resp.AuthoritySection = append(resp.AuthoritySection, z.soa...)
	if do {
		resp.AuthoritySection = append(resp.AuthoritySection, z.rrsigFor(z.originLC, dnsmsg.TYPE_SOA)...)
	}
}

// denyNoData proves that qname exists but the queried type does not.
//
//   - NSEC: the qname's own NSEC record (its type bitmap lacks the type).
//   - NSEC3: the NSEC3 that matches qname (RFC 5155 Section 7.2.3).
func (z *Zone) denyNoData(resp *dnsmsg.Message, qname dnsmsg.DomainName, do bool) {
	if !do {
		return
	}
	switch z.mode {
	case NSEC:
		owner := lower(qname.String())
		resp.AuthoritySection = append(resp.AuthoritySection, z.index[owner][dnsmsg.TYPE_NSEC]...)
		resp.AuthoritySection = append(resp.AuthoritySection, z.rrsigFor(owner, dnsmsg.TYPE_NSEC)...)
	case NSEC3:
		if h, ok := z.nsec3Hash(qname); ok {
			if owner, ok := z.zone.NSEC3Match(h, z.nsec3Iter, z.nsec3Salt); ok {
				z.addNSEC3(resp, lower(owner.String()))
			}
		}
	}
}

// denyNXDomain proves that qname does not exist.
//
//   - NSEC: the NSEC whose interval covers qname.
//   - NSEC3: the closest-encloser proof (RFC 5155 Section 7.2.1): an NSEC3 that
//     matches the closest encloser, one that covers the next closer name, and
//     one that covers the source of synthesis (the wildcard at the closest
//     encloser). Duplicates are collapsed.
func (z *Zone) denyNXDomain(resp *dnsmsg.Message, qname dnsmsg.DomainName, do bool) {
	if !do {
		return
	}
	switch z.mode {
	case NSEC:
		if owner, ok := z.nsecCover(qname); ok {
			resp.AuthoritySection = append(resp.AuthoritySection, z.index[owner][dnsmsg.TYPE_NSEC]...)
			resp.AuthoritySection = append(resp.AuthoritySection, z.rrsigFor(owner, dnsmsg.TYPE_NSEC)...)
		}
	case NSEC3:
		ce, nextCloser, ok := z.closestEncloser(qname)
		if !ok {
			return
		}
		seen := map[string]bool{}
		addOnce := func(owner string, ok bool) {
			if !ok || owner == "" || seen[owner] {
				return
			}
			seen[owner] = true
			z.addNSEC3(resp, owner)
		}
		addOnce(z.nsec3MatchName(ce))         // closest encloser exists
		addOnce(z.nsec3CoverName(nextCloser)) // next closer does not
		if wc, err := ce.WildcardName(); err == nil {
			addOnce(z.nsec3CoverName(wc)) // no wildcard synthesis
		}
	}
}

// nsec3Hash hashes name with the zone's NSEC3 parameters.
func (z *Zone) nsec3Hash(name dnsmsg.DomainName) ([]byte, bool) {
	h, err := dnsmsg.NSEC3Hash(name, dnsmsg.HashAlgorithmSHA1, z.nsec3Iter, z.nsec3Salt)
	if err != nil {
		return nil, false
	}
	return h, true
}

// nsec3MatchName returns the lowercase owner of the NSEC3 matching name.
func (z *Zone) nsec3MatchName(name dnsmsg.DomainName) (string, bool) {
	h, ok := z.nsec3Hash(name)
	if !ok {
		return "", false
	}
	owner, ok := z.zone.NSEC3Match(h, z.nsec3Iter, z.nsec3Salt)
	if !ok {
		return "", false
	}
	return lower(owner.String()), true
}

// nsec3CoverName returns the lowercase owner of the NSEC3 covering name.
func (z *Zone) nsec3CoverName(name dnsmsg.DomainName) (string, bool) {
	h, ok := z.nsec3Hash(name)
	if !ok {
		return "", false
	}
	owner, _, ok := z.zone.NSEC3Cover(h, z.nsec3Iter, z.nsec3Salt)
	if !ok {
		return "", false
	}
	return lower(owner.String()), true
}

// addNSEC3 appends the NSEC3 record at owner and its RRSIGs to the authority
// section.
func (z *Zone) addNSEC3(resp *dnsmsg.Message, owner string) {
	resp.AuthoritySection = append(resp.AuthoritySection, z.index[owner][dnsmsg.TYPE_NSEC3]...)
	resp.AuthoritySection = append(resp.AuthoritySection, z.rrsigFor(owner, dnsmsg.TYPE_NSEC3)...)
}

// nsecCover returns the lowercase owner of the NSEC record whose interval
// covers qname (RecordNSEC.Covers handles canonical order and wrap-around).
func (z *Zone) nsecCover(qname dnsmsg.DomainName) (string, bool) {
	for owner, types := range z.index {
		recs := types[dnsmsg.TYPE_NSEC]
		if len(recs) == 0 {
			continue
		}
		if n, ok := recs[0].RData.(dnsmsg.RecordNSEC); ok && n.Covers(recs[0].Name, qname) {
			return owner, true
		}
	}
	return "", false
}

// closestEncloser returns the longest ancestor of qname that exists in the zone
// (the closest encloser) and the next closer name (one label longer, toward
// qname). It assumes qname does not exist.
func (z *Zone) closestEncloser(qname dnsmsg.DomainName) (ce, nextCloser dnsmsg.DomainName, ok bool) {
	// ParentDomainNames yields [qname, parent, ..., origin, ...], most
	// specific first. qname does not exist, so start at its first parent.
	parents := qname.ParentDomainNames()
	for i := 1; i < len(parents); i++ {
		cand := parents[i]
		if !cand.IsSubdomainOf(z.origin) {
			break
		}
		if _, matched := z.nsec3MatchName(cand); matched {
			return cand, parents[i-1], true
		}
	}
	return ce, nextCloser, false
}

// ednsFlags returns the EDNS flags for a response, mirroring the DO bit.
func ednsFlags(do bool) uint16 {
	if do {
		return dnsmsg.EDNS0FlagDO
	}
	return 0
}

func lower(s string) string {
	s = strings.ToLower(s)
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
