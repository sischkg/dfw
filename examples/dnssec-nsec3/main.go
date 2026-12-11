// Command dnssec-nsec3 is a DFW example: a single DNSSEC-signed zone using
// NSEC3 (RFC 5155). It generates an Ed25519 signing key at startup, publishes
// its DNSKEY and an NSEC3PARAM record, pre-signs the zone, and serves signed
// answers. Queries with the DNSSEC OK (DO) bit receive the matching RRSIGs.
//
// Run:
//
//	go run ./examples/dnssec-nsec3 -listen 127.0.0.1:8053
//	dig @127.0.0.1 -p 8053 +dnssec www.example.com A      # answer carries an RRSIG
//	dig @127.0.0.1 -p 8053 +dnssec example.com NSEC3PARAM
//	dig @127.0.0.1 -p 8053 +dnssec example.com DNSKEY
//	dig @127.0.0.1 -p 8053 +dnssec nope.example.com A    # NXDOMAIN with NSEC3 proof
//
// NSEC3 uses 0 iterations and an empty salt (the RFC 9276 recommendation).
// Both positive answers and the NSEC3 denial-of-existence proofs (NODATA and
// the NXDOMAIN closest-encloser proof, RFC 5155 Section 7.2) are complete and
// validate fully with delv; see the authzone doc.
package main

import (
	"flag"
	"log"

	"github.com/sischkg/dfw/examples/internal/authzone"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	flag.Parse()

	z, err := authzone.New("example.com.", 3600).
		SOA("ns1.example.com.", "hostmaster.example.com.", 2026121101).
		NS("example.com.", "ns1.example.com.").
		A("example.com.", "192.0.2.1").
		A("ns1.example.com.", "192.0.2.53").
		A("www.example.com.", "192.0.2.80").
		AAAA("www.example.com.", "2001:db8::80").
		TXT("example.com.", "dfw dnssec nsec3 example").
		SignNSEC3(0)
	if err != nil {
		log.Fatalf("build zone: %v", err)
	}
	if err := authzone.Run(*listen, z); err != nil {
		log.Fatal(err)
	}
}
