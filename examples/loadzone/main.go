// Command loadzone is a DFW example that loads an unsigned zone from an RFC
// 1035 master file and serves it.
//
// It demonstrates the zone-loading convenience layer, dfw.ZoneSet:
//
//   - LoadFile parses a master file (delegating to dnsmsg) and indexes the
//     resulting zone by origin;
//   - Find selects the authoritative zone for a query name by longest-origin
//     match;
//   - a small handler answers from the loaded dnsmsg.Zone: positive answers,
//     CNAME, a delegation referral at an in-zone cut point, and NODATA /
//     NXDOMAIN with the SOA in the authority section.
//
// This example serves an unsigned zone (no DNSSEC). For a signed zone see the
// loadzone-signed example.
//
// Run:
//
//	go run ./examples/loadzone -listen 127.0.0.1:8053
//	dig @127.0.0.1 -p 8053 www.example.com A      # 192.0.2.10 (aa)
//	dig @127.0.0.1 -p 8053 ftp.example.com A      # CNAME -> www + A
//	dig @127.0.0.1 -p 8053 example.com MX         # apex MX (aa)
//	dig @127.0.0.1 -p 8053 a.sub.example.com A    # referral (no aa)
//	dig @127.0.0.1 -p 8053 www.example.com TXT    # NODATA (NOERROR, SOA)
//	dig @127.0.0.1 -p 8053 nope.example.com A     # NXDOMAIN (SOA)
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

// defaultZone is the bundled unsigned zone, so `go run ./examples/loadzone`
// works from any directory. Override it with -zone.
//
//go:embed example.com.zone
var defaultZone []byte

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	zoneFile := flag.String("zone", "", "path to a zone file to load (default: the bundled example.com.zone)")
	origin := flag.String("origin", "example.com.", "zone origin, used when the file has no $ORIGIN")
	ttl := flag.Int("ttl", 3600, "default TTL, used when the file has no $TTL")
	flag.Parse()

	zones := dfw.NewZoneSet()
	var z dnsmsg.Zone
	var err error
	if *zoneFile != "" {
		z, err = zones.LoadFile(*zoneFile, *origin, uint32(*ttl))
	} else {
		z, err = zones.LoadReader(bytes.NewReader(defaultZone), *origin, uint32(*ttl))
	}
	if err != nil {
		log.Fatalf("load zone: %v", err)
	}
	log.Printf("loaded zone %s (%d RRsets)", z.Origin, len(z.RRsets))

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

// handler answers queries from a set of loaded, unsigned zones.
type handler struct {
	zones *dfw.ZoneSet
}

func (h *handler) ServeDNS(w dfw.ResponseWriter, r *dfw.Request) error {
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		RD:              r.Message.RD,
		QuestionSection: r.Message.QuestionSection,
	}
	if r.EDNS != nil {
		resp.SetEDNS0(1232, 0)
	}
	if len(r.Message.QuestionSection) == 0 {
		resp.RCODE = dnsmsg.RCodeRefused
		return w.Reply(resp)
	}
	q := r.Message.QuestionSection[0]

	z, ok := h.zones.Find(q.QName)
	if !ok {
		resp.RCODE = dnsmsg.RCodeRefused // not authoritative for this name
		return w.Reply(resp)
	}
	answer(z, resp, q)
	return w.Reply(resp)
}

// answer fills resp for query q within zone z (unsigned).
func answer(z dnsmsg.Zone, resp *dnsmsg.Message, q dnsmsg.QuestionSectionEntry) {
	resp.AA = 1

	// Delegation referral: an NS record at a non-apex cut point at or above the
	// query name. Respond with the NS set, not authoritatively.
	if dp, ns, ok := delegation(z, q.QName); ok {
		resp.AA = 0
		resp.AuthoritySection = append(resp.AuthoritySection, expand(dp, ns)...)
		return
	}

	// Exact-type match.
	if rrset, ok := z.FindRRSet(q.QName, q.Type); ok {
		resp.AnswerSection = append(resp.AnswerSection, expand(q.QName, rrset)...)
		return
	}

	// CNAME: present at the name but a different type was asked for.
	if q.Type != dnsmsg.TYPE_CNAME {
		if cname, ok := z.FindRRSet(q.QName, dnsmsg.TYPE_CNAME); ok {
			resp.AnswerSection = append(resp.AnswerSection, expand(q.QName, cname)...)
			// Chase the target if it is in this zone.
			if cn, ok2 := cname.RData[0].(dnsmsg.RecordCNAME); ok2 {
				if target, ok3 := z.FindRRSet(cn.CNAME, q.Type); ok3 {
					resp.AnswerSection = append(resp.AnswerSection, expand(cn.CNAME, target)...)
				}
			}
			return
		}
	}

	// The name exists (some other type) → NODATA; otherwise NXDOMAIN.
	if !nameExists(z, q.QName) {
		resp.RCODE = dnsmsg.RCodeNameError
	}
	addSOA(z, resp)
}

// delegation returns the cut-point owner and its NS RRset when a non-apex NS
// record at or above qname delegates it out of the zone.
func delegation(z dnsmsg.Zone, qname dnsmsg.DomainName) (dnsmsg.DomainName, dnsmsg.RRSet, bool) {
	var best dnsmsg.RRSet
	var bestOwner dnsmsg.DomainName
	bestLabels := -1
	found := false
	for _, rs := range z.RRsets {
		if rs.Type != dnsmsg.TYPE_NS || rs.Name.Equal(z.Origin) {
			continue // apex NS is not a delegation
		}
		if !qname.IsSubdomainOf(rs.Name) {
			continue
		}
		if n := len(rs.Name.ParentDomainNames()); n > bestLabels {
			best, bestOwner, bestLabels, found = rs, rs.Name, n, true
		}
	}
	return bestOwner, best, found
}

// nameExists reports whether any RRset in z has owner name exactly equal to
// name (an empty non-terminal is not considered here; the example zone has
// none).
func nameExists(z dnsmsg.Zone, name dnsmsg.DomainName) bool {
	for _, rs := range z.RRsets {
		if rs.Name.Equal(name) {
			return true
		}
	}
	return false
}

// addSOA puts the apex SOA in the authority section (negative answers).
func addSOA(z dnsmsg.Zone, resp *dnsmsg.Message) {
	if soa, ok := z.FindRRSet(z.Origin, dnsmsg.TYPE_SOA); ok {
		resp.AuthoritySection = append(resp.AuthoritySection, expand(z.Origin, soa)...)
	}
}

// expand turns an RRset into individual resource records at the given owner.
func expand(owner dnsmsg.DomainName, rs dnsmsg.RRSet) []dnsmsg.ResourceRecord {
	out := make([]dnsmsg.ResourceRecord, 0, len(rs.RData))
	for _, rd := range rs.RData {
		out = append(out, dnsmsg.ResourceRecord{
			Name:  owner,
			Class: rs.Class,
			Type:  rs.Type,
			TTL:   rs.TTL,
			RData: rd,
		})
	}
	return out
}
