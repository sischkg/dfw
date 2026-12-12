// Command loadzone-signed is a DFW example that loads an *already-signed*
// zone file (produced offline by dnssec-keygen + dnssec-signzone) and serves
// it as-is.
//
// Unlike the dnssec-nsec / dnssec-nsec3 examples, this program does not sign
// anything at run time. It loads a static master file that already contains
// the DNSKEY, RRSIG and NSEC records (see README.md for how the fixture was
// produced) with dfw.ZoneSet, and answers from those records:
//
//   - positive answers carry their RRSIGs when the query has the DO bit set;
//   - NODATA returns the name's own NSEC (+RRSIG) in the authority section;
//   - NXDOMAIN returns the covering NSEC(s) (+RRSIG) plus the SOA (+RRSIG).
//
// The zone is signed with NSEC (RFC 4034). Because the signatures are static,
// they expire; regenerate the fixture per README.md when delv reports an
// expired signature.
//
// Run and validate with delv (island of trust):
//
//	go run ./examples/loadzone-signed -listen 127.0.0.1:8053
//	delv @127.0.0.1 -p 8053 -a examples/loadzone-signed/example.com.anchor +root=example.com www.example.com A
//	delv @127.0.0.1 -p 8053 -a examples/loadzone-signed/example.com.anchor +root=example.com nope.example.com A
package main

import (
	"bytes"
	"context"
	_ "embed"
	"flag"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

//go:embed example.com.signed
var signedZone []byte

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	zoneFile := flag.String("zone", "", "path to a signed zone file (default: the bundled example.com.signed)")
	origin := flag.String("origin", "example.com.", "zone origin, used when the file has no $ORIGIN")
	flag.Parse()

	zones := dfw.NewZoneSet()
	var z dnsmsg.Zone
	var err error
	if *zoneFile != "" {
		z, err = zones.LoadFile(*zoneFile, *origin, 3600)
	} else {
		z, err = zones.LoadReader(bytes.NewReader(signedZone), *origin, 3600)
	}
	if err != nil {
		log.Fatalf("load signed zone: %v", err)
	}
	log.Printf("loaded signed zone %s (%d RRsets)", z.Origin, len(z.RRsets))

	ap, err := netip.ParseAddrPort(*listen)
	if err != nil {
		log.Fatalf("invalid listen address %q: %v", *listen, err)
	}
	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: ap},
			{Transport: dfw.TCP, AddrPort: ap},
		},
		DisableSignals: true,
	}
	srv, err := dfw.New(cfg, &handler{zones: zones})
	if err != nil {
		log.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start: %v", err)
	}
	log.Printf("listening on %s (UDP+TCP)", ap)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	if err := srv.Shutdown(context.Background()); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

// handler answers from a loaded, pre-signed zone.
type handler struct {
	zones *dfw.ZoneSet
}

func (h *handler) ServeDNS(w dfw.ResponseWriter, r *dfw.Request) error {
	do := r.EDNS != nil && r.EDNS.DO
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		RD:              r.Message.RD,
		QuestionSection: r.Message.QuestionSection,
	}
	if r.EDNS != nil {
		resp.SetEDNS0(1232, ednsFlags(do))
	}
	if len(r.Message.QuestionSection) == 0 {
		resp.RCODE = dnsmsg.RCodeRefused
		return w.Reply(resp)
	}
	q := r.Message.QuestionSection[0]

	z, ok := h.zones.Find(q.QName)
	if !ok {
		resp.RCODE = dnsmsg.RCodeRefused
		return w.Reply(resp)
	}
	answer(z, resp, q, do)
	return w.Reply(resp)
}

// answer fills resp for query q within the signed zone z.
func answer(z dnsmsg.Zone, resp *dnsmsg.Message, q dnsmsg.QuestionSectionEntry, do bool) {
	resp.AA = 1

	// Exact-type match (RRSIG is requested explicitly only via q.Type==RRSIG).
	if rrset, ok := z.FindRRSet(q.QName, q.Type); ok {
		resp.AnswerSection = append(resp.AnswerSection, expand(q.QName, rrset)...)
		if do && q.Type != dnsmsg.TYPE_RRSIG {
			resp.AnswerSection = append(resp.AnswerSection, rrsigFor(z, q.QName, q.Type)...)
		}
		return
	}

	// The name exists (some other type) → NODATA; otherwise NXDOMAIN.
	if nameExists(z, q.QName) {
		addSOA(z, resp, do)
		if do {
			// NODATA: the name's own NSEC proves the type is absent.
			denyNoData(z, resp, q.QName)
		}
		return
	}

	resp.RCODE = dnsmsg.RCodeNameError
	addSOA(z, resp, do)
	if do {
		denyNXDomain(z, resp, q.QName)
	}
}

// denyNoData appends the NSEC at qname (+RRSIG): its type bitmap lacks q.Type.
func denyNoData(z dnsmsg.Zone, resp *dnsmsg.Message, qname dnsmsg.DomainName) {
	if nsec, ok := z.FindRRSet(qname, dnsmsg.TYPE_NSEC); ok {
		resp.AuthoritySection = append(resp.AuthoritySection, expand(qname, nsec)...)
		resp.AuthoritySection = append(resp.AuthoritySection, rrsigFor(z, qname, dnsmsg.TYPE_NSEC)...)
	}
}

// denyNXDomain appends the NSEC(s) (+RRSIG) that prove qname does not exist:
// one covering qname, and one covering the wildcard at the closest encloser
// (often the same record; duplicates are collapsed).
func denyNXDomain(z dnsmsg.Zone, resp *dnsmsg.Message, qname dnsmsg.DomainName) {
	seen := map[string]bool{}
	add := func(owner dnsmsg.DomainName, ok bool) {
		if !ok || seen[owner.String()] {
			return
		}
		seen[owner.String()] = true
		if nsec, ok := z.FindRRSet(owner, dnsmsg.TYPE_NSEC); ok {
			resp.AuthoritySection = append(resp.AuthoritySection, expand(owner, nsec)...)
			resp.AuthoritySection = append(resp.AuthoritySection, rrsigFor(z, owner, dnsmsg.TYPE_NSEC)...)
		}
	}
	add(nsecCovering(z, qname))                  // qname does not exist
	if ce, ok := closestEncloser(z, qname); ok { // no wildcard synthesis
		if wc, err := ce.WildcardName(); err == nil {
			add(nsecCovering(z, wc))
		}
	}
}

// nsecCovering returns the owner of the NSEC whose interval covers name.
func nsecCovering(z dnsmsg.Zone, name dnsmsg.DomainName) (dnsmsg.DomainName, bool) {
	for _, rs := range z.RRsets {
		if rs.Type != dnsmsg.TYPE_NSEC || len(rs.RData) == 0 {
			continue
		}
		if nsec, ok := rs.RData[0].(dnsmsg.RecordNSEC); ok && nsec.Covers(rs.Name, name) {
			return rs.Name, true
		}
	}
	return dnsmsg.DomainName{}, false
}

// closestEncloser returns the longest ancestor of qname that exists in z.
func closestEncloser(z dnsmsg.Zone, qname dnsmsg.DomainName) (dnsmsg.DomainName, bool) {
	parents := qname.ParentDomainNames()
	for i := 1; i < len(parents); i++ { // qname itself does not exist
		if !parents[i].IsSubdomainOf(z.Origin) {
			break
		}
		if nameExists(z, parents[i]) {
			return parents[i], true
		}
	}
	return dnsmsg.DomainName{}, false
}

// rrsigFor returns the RRSIGs at owner that cover type t.
func rrsigFor(z dnsmsg.Zone, owner dnsmsg.DomainName, t dnsmsg.ResourceType) []dnsmsg.ResourceRecord {
	rs, ok := z.FindRRSet(owner, dnsmsg.TYPE_RRSIG)
	if !ok {
		return nil
	}
	var out []dnsmsg.ResourceRecord
	for _, rd := range rs.RData {
		if sig, ok := rd.(dnsmsg.RecordRRSIG); ok && sig.TypeCovered == uint16(t) {
			out = append(out, dnsmsg.ResourceRecord{Name: owner, Class: rs.Class, Type: rs.Type, TTL: rs.TTL, RData: rd})
		}
	}
	return out
}

func addSOA(z dnsmsg.Zone, resp *dnsmsg.Message, do bool) {
	if soa, ok := z.FindRRSet(z.Origin, dnsmsg.TYPE_SOA); ok {
		resp.AuthoritySection = append(resp.AuthoritySection, expand(z.Origin, soa)...)
		if do {
			resp.AuthoritySection = append(resp.AuthoritySection, rrsigFor(z, z.Origin, dnsmsg.TYPE_SOA)...)
		}
	}
}

func nameExists(z dnsmsg.Zone, name dnsmsg.DomainName) bool {
	for _, rs := range z.RRsets {
		if rs.Type == dnsmsg.TYPE_RRSIG || rs.Type == dnsmsg.TYPE_NSEC {
			continue // DNSSEC meta-records do not make a name "exist" for this check
		}
		if rs.Name.Equal(name) {
			return true
		}
	}
	return false
}

func expand(owner dnsmsg.DomainName, rs dnsmsg.RRSet) []dnsmsg.ResourceRecord {
	out := make([]dnsmsg.ResourceRecord, 0, len(rs.RData))
	for _, rd := range rs.RData {
		out = append(out, dnsmsg.ResourceRecord{Name: owner, Class: rs.Class, Type: rs.Type, TTL: rs.TTL, RData: rd})
	}
	return out
}

func ednsFlags(do bool) uint16 {
	if do {
		return dnsmsg.EDNS0FlagDO
	}
	return 0
}
