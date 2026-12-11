// Package authzone is a tiny authoritative zone server shared by the DFW
// examples. It is deliberately small and illustrative, not a full
// implementation: positive answers (including their RRSIGs when a zone is
// signed) are correct and validate, but the denial-of-existence proofs for
// NODATA and NXDOMAIN are best-effort and simplified (see Server.answer).
//
// It supports:
//   - building a zone from records,
//   - online pre-signing with the DFW DNSSEC key store (NSEC or NSEC3),
//   - serving several zones at once with longest-origin matching, and
//   - returning a delegation referral for names below an in-zone cut point.
package authzone

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"sort"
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
	index   map[string]map[dnsmsg.ResourceType][]dnsmsg.ResourceRecord
	rrsigs  map[string][]dnsmsg.ResourceRecord
	soa     []dnsmsg.ResourceRecord
	nsecOwn []dnsmsg.DomainName // owners carrying an NSEC/NSEC3, canonical order
	keys    *dfw.DNSSECKeyStore
	dnskey  *dnsmsg.DNSSECKey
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

// SignNSEC3 is like SignNSEC but uses NSEC3. iterations must be non-zero for
// this dnsmsg version (RFC 9276 recommends 0, which the library does not yet
// accept, so pass 1).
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
		signRRs, err = z.keys.SignZoneNSEC3(z.zone, key, dfw.NSEC3Params{Iterations: iterations})
	}
	if err != nil {
		return nil, err
	}
	if mode == NSEC3 {
		if signRRs, err = z.fixNSEC3PARAM(signRRs, key, iterations); err != nil {
			return nil, err
		}
	}
	z.build(signRRs)
	return z, nil
}

// fixNSEC3PARAM replaces the NSEC3PARAM record (and its RRSIG) produced by this
// dnsmsg version, which incorrectly appends a type bitmap to the NSEC3PARAM
// RDATA (RFC 5155 Section 4 defines none, so resolvers reject the record). It
// publishes a bitmap-free NSEC3PARAM and signs it afresh so it still validates.
func (z *Zone) fixNSEC3PARAM(rrs []dnsmsg.ResourceRecord, key *dnsmsg.DNSSECKey, iterations uint16) ([]dnsmsg.ResourceRecord, error) {
	kept := rrs[:0]
	for _, rr := range rrs {
		if rr.Type == dnsmsg.TYPE_NSEC3PARAM {
			continue
		}
		if rr.Type == dnsmsg.TYPE_RRSIG {
			if sig, ok := rr.RData.(dnsmsg.RecordRRSIG); ok && sig.TypeCovered == uint16(dnsmsg.TYPE_NSEC3PARAM) {
				continue
			}
		}
		kept = append(kept, rr)
	}
	param := dnsmsg.NewRecordNSEC3PARAM(1, 0, iterations, nil, nil)
	rs := dnsmsg.NewRRSet(z.origin, dnsmsg.CLASS_IN, dnsmsg.TYPE_NSEC3PARAM, z.ttl, param)
	sig, err := z.keys.SignRRSet(&rs, key)
	if err != nil {
		return nil, err
	}
	kept = append(kept,
		dnsmsg.ResourceRecord{Name: z.origin, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_NSEC3PARAM, TTL: z.ttl, RData: param},
		dnsmsg.ResourceRecord{Name: z.origin, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_RRSIG, TTL: z.ttl, RData: *sig},
	)
	return kept, nil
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
	// Owners that carry a denial record, in canonical order.
	denial := dnsmsg.TYPE_NSEC
	if z.mode == NSEC3 {
		denial = dnsmsg.TYPE_NSEC3
	}
	for owner, types := range z.index {
		if len(types[denial]) > 0 {
			z.nsecOwn = append(z.nsecOwn, types[denial][0].Name)
			_ = owner
		}
	}
	sort.Slice(z.nsecOwn, func(i, j int) bool {
		return bytes.Compare(z.nsecOwn[i].CanonicalWireFormat(), z.nsecOwn[j].CanonicalWireFormat()) < 0
	})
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
	nl := lower(name.String())
	var best *Zone
	bestLabels := -1
	for _, z := range s.zones {
		if nl == z.originLC || inZone(nl, z.originLC) {
			if n := labelCount(z.originLC); n > bestLabels {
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
	if dp := z.delegationFor(qn); dp != "" {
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
		z.addDenial(resp, q.QName, do)
		return
	}

	// NXDOMAIN.
	resp.RCODE = dnsmsg.RCodeNameError
	z.addSOA(resp, do)
	z.addDenial(resp, q.QName, do)
}

func (z *Zone) delegationFor(qn string) string {
	for _, dp := range z.delegations {
		d := lower(dp.String())
		if qn == d || inZone(qn, d) {
			return d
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

// addDenial appends a best-effort NSEC/NSEC3 proof. This is illustrative: for an
// existing owner (NODATA) it is the owner's own record and is correct; for
// NXDOMAIN it is the canonical predecessor's record, which a strict validator
// may still reject because the full closest-encloser and wildcard proofs are
// not generated.
func (z *Zone) addDenial(resp *dnsmsg.Message, qname dnsmsg.DomainName, do bool) {
	if !do || z.mode == Unsigned {
		return
	}
	denial := dnsmsg.TYPE_NSEC
	if z.mode == NSEC3 {
		denial = dnsmsg.TYPE_NSEC3
	}
	owner := z.denialOwner(qname)
	if owner == "" {
		return
	}
	resp.AuthoritySection = append(resp.AuthoritySection, z.index[owner][denial]...)
	resp.AuthoritySection = append(resp.AuthoritySection, z.rrsigFor(owner, denial)...)
}

// denialOwner returns the owner whose denial record covers qname: the exact
// owner when it exists, otherwise the canonical predecessor (wrapping to the
// last owner when qname sorts before the first).
func (z *Zone) denialOwner(qname dnsmsg.DomainName) string {
	if len(z.nsecOwn) == 0 {
		return ""
	}
	qc := qname.CanonicalWireFormat()
	var pred dnsmsg.DomainName
	found := false
	for _, o := range z.nsecOwn {
		if o.Equal(qname) {
			return lower(o.String())
		}
		if bytes.Compare(o.CanonicalWireFormat(), qc) < 0 {
			pred, found = o, true
		}
	}
	if !found {
		pred = z.nsecOwn[len(z.nsecOwn)-1]
	}
	return lower(pred.String())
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

// inZone reports whether name (lowercase, trailing dot) is a proper subdomain
// of origin (lowercase, trailing dot).
func inZone(name, origin string) bool {
	if origin == "." {
		return name != "."
	}
	return strings.HasSuffix(name, "."+origin)
}

func labelCount(fqdn string) int {
	if fqdn == "." {
		return 0
	}
	return strings.Count(strings.TrimSuffix(fqdn, "."), ".") + 1
}
