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
// delegations in a signed zone, so the proofs above are sufficient. NSEC
// negative answers currently do not validate in a resolver because this dnsmsg
// version numbers NSEC as type 32 (NIMLOC) instead of 47; see
// docs/dnsmsg-fix-request.md. NSEC3 (types 50/51) is unaffected.
package authzone

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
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

// nsec3HexEncoding is the base32hex alphabet (RFC 4648 Section 7), no padding,
// used for NSEC3 owner-name labels (RFC 5155).
var nsec3HexEncoding = base32.HexEncoding.WithPadding(base32.NoPadding)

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
	nsecOwn []dnsmsg.DomainName // NSEC owners, canonical order (NSEC mode)
	keys    *dfw.DNSSECKeyStore
	dnskey  *dnsmsg.DNSSECKey

	// NSEC3 chain (NSEC3 mode), sorted by hashed owner.
	nsec3     []nsec3Entry
	nsec3Salt []byte
	nsec3Iter uint16
}

// nsec3Entry is one link of the NSEC3 hash chain: the hashed owner interval
// (ownerHash, nextHash] and the NSEC3 record (plus its RRSIGs) to serve.
type nsec3Entry struct {
	ownerHash []byte
	nextHash  []byte
	rr        dnsmsg.ResourceRecord
	rrsig     []dnsmsg.ResourceRecord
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
		signRRs, err = z.keys.SignZoneNSEC3(z.zone, key, dfw.NSEC3Params{Iterations: iterations})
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

	switch z.mode {
	case NSEC:
		// NSEC owners in canonical order, for the covering search.
		for _, types := range z.index {
			if len(types[dnsmsg.TYPE_NSEC]) > 0 {
				z.nsecOwn = append(z.nsecOwn, types[dnsmsg.TYPE_NSEC][0].Name)
			}
		}
		sort.Slice(z.nsecOwn, func(i, j int) bool {
			return bytes.Compare(z.nsecOwn[i].CanonicalWireFormat(), z.nsecOwn[j].CanonicalWireFormat()) < 0
		})
	case NSEC3:
		z.buildNSEC3Chain()
	}
}

// buildNSEC3Chain collects the NSEC3 records into a hash-sorted chain whose
// intervals the denial-of-existence proofs search.
func (z *Zone) buildNSEC3Chain() {
	for owner, types := range z.index {
		recs := types[dnsmsg.TYPE_NSEC3]
		if len(recs) == 0 {
			continue
		}
		n3, ok := recs[0].RData.(dnsmsg.RecordNSEC3)
		if !ok {
			continue
		}
		label, _, _ := strings.Cut(owner, ".")
		ownerHash, err := nsec3HexEncoding.DecodeString(strings.ToUpper(label))
		if err != nil {
			continue
		}
		z.nsec3Salt = n3.Salt
		z.nsec3Iter = n3.Iterations
		z.nsec3 = append(z.nsec3, nsec3Entry{
			ownerHash: ownerHash,
			nextHash:  n3.NextHashedName,
			rr:        recs[0],
			rrsig:     z.rrsigFor(owner, dnsmsg.TYPE_NSEC3),
		})
	}
	sort.Slice(z.nsec3, func(i, j int) bool {
		return bytes.Compare(z.nsec3[i].ownerHash, z.nsec3[j].ownerHash) < 0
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
		z.denyNoData(resp, q.QName, do)
		return
	}

	// NXDOMAIN.
	resp.RCODE = dnsmsg.RCodeNameError
	z.addSOA(resp, do)
	z.denyNXDomain(resp, q.QName, do)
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
		if e := z.nsec3Match(z.hashName(qname)); e != nil {
			z.addNSEC3(resp, e)
		}
	}
}

// denyNXDomain proves that qname does not exist.
//
//   - NSEC: the NSEC whose interval covers qname (canonical predecessor).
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
		if owner := z.nsecCover(qname); owner != "" {
			resp.AuthoritySection = append(resp.AuthoritySection, z.index[owner][dnsmsg.TYPE_NSEC]...)
			resp.AuthoritySection = append(resp.AuthoritySection, z.rrsigFor(owner, dnsmsg.TYPE_NSEC)...)
		}
	case NSEC3:
		ce, nextCloser, ok := z.closestEncloser(qname)
		if !ok {
			return
		}
		seen := map[string]bool{}
		addOnce := func(e *nsec3Entry) {
			if e == nil {
				return
			}
			key := e.rr.Name.String()
			if seen[key] {
				return
			}
			seen[key] = true
			z.addNSEC3(resp, e)
		}
		addOnce(z.nsec3Match(z.hashName(ce)))           // closest encloser exists
		addOnce(z.nsec3Cover(z.hashName(nextCloser)))   // next closer does not
		addOnce(z.nsec3Cover(z.hashName(wildcard(ce)))) // no wildcard synthesis
	}
}

// nsecCover returns the NSEC owner whose interval covers qname: the canonical
// predecessor, wrapping to the last owner when qname sorts before the first.
func (z *Zone) nsecCover(qname dnsmsg.DomainName) string {
	if len(z.nsecOwn) == 0 {
		return ""
	}
	qc := qname.CanonicalWireFormat()
	pred := z.nsecOwn[len(z.nsecOwn)-1] // wrap-around default
	for _, o := range z.nsecOwn {
		if bytes.Compare(o.CanonicalWireFormat(), qc) < 0 {
			pred = o
		}
	}
	return lower(pred.String())
}

// hashName returns the NSEC3 hash of name using the zone's salt and iterations.
func (z *Zone) hashName(name dnsmsg.DomainName) []byte {
	wire := name.CanonicalWireFormat()
	h := sha1.New()
	h.Write(wire)
	h.Write(z.nsec3Salt)
	digest := h.Sum(nil)
	for i := uint16(1); i < z.nsec3Iter; i++ {
		h = sha1.New()
		h.Write(digest)
		h.Write(z.nsec3Salt)
		digest = h.Sum(nil)
	}
	return digest
}

// nsec3Match returns the chain entry whose hashed owner equals hash.
func (z *Zone) nsec3Match(hash []byte) *nsec3Entry {
	for i := range z.nsec3 {
		if bytes.Equal(z.nsec3[i].ownerHash, hash) {
			return &z.nsec3[i]
		}
	}
	return nil
}

// nsec3Cover returns the chain entry whose interval (ownerHash, nextHash)
// covers hash, honoring the one wrap-around link where ownerHash >= nextHash.
func (z *Zone) nsec3Cover(hash []byte) *nsec3Entry {
	for i := range z.nsec3 {
		e := &z.nsec3[i]
		cmpOwner := bytes.Compare(e.ownerHash, hash)
		cmpNext := bytes.Compare(hash, e.nextHash)
		if bytes.Compare(e.ownerHash, e.nextHash) < 0 {
			if cmpOwner < 0 && cmpNext < 0 {
				return e
			}
		} else {
			// Wrap-around link (largest owner): covers the gap past the end
			// and before the first owner.
			if cmpOwner < 0 || cmpNext < 0 {
				return e
			}
		}
	}
	return nil
}

// addNSEC3 appends an NSEC3 record and its RRSIGs to the authority section.
func (z *Zone) addNSEC3(resp *dnsmsg.Message, e *nsec3Entry) {
	resp.AuthoritySection = append(resp.AuthoritySection, e.rr)
	resp.AuthoritySection = append(resp.AuthoritySection, e.rrsig...)
}

// closestEncloser returns the longest ancestor of qname that exists in the zone
// (the closest encloser) and the next closer name (one label longer, toward
// qname). It assumes qname does not exist.
func (z *Zone) closestEncloser(qname dnsmsg.DomainName) (ce, nextCloser dnsmsg.DomainName, ok bool) {
	labels := strings.Split(strings.TrimSuffix(lower(qname.String()), "."), ".")
	originLabels := labelCount(z.originLC)
	// Try ancestors from the longest proper suffix down to the origin.
	for start := 1; start <= len(labels)-originLabels; start++ {
		cand := strings.Join(labels[start:], ".") + "."
		cn, err := dnsmsg.NewDomainNameFromString(cand)
		if err != nil {
			continue
		}
		if z.nsec3Match(z.hashName(cn)) != nil {
			nc, err := dnsmsg.NewDomainNameFromString(strings.Join(labels[start-1:], ".") + ".")
			if err != nil {
				return ce, nextCloser, false
			}
			return cn, nc, true
		}
	}
	return ce, nextCloser, false
}

// wildcard returns the "*.name" source of synthesis for name.
func wildcard(name dnsmsg.DomainName) dnsmsg.DomainName {
	w, _ := dnsmsg.NewDomainNameFromString("*." + lower(name.String()))
	return w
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
