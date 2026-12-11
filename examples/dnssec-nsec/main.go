// Command dnssec-nsec is a DFW example: a single DNSSEC-signed zone using NSEC
// (RFC 4034). It generates an Ed25519 signing key at startup, publishes its
// DNSKEY, pre-signs the zone, and serves signed answers. Queries with the
// DNSSEC OK (DO) bit receive the matching RRSIGs.
//
// Run:
//
//	go run ./examples/dnssec-nsec -listen 127.0.0.1:8053
//	dig @127.0.0.1 -p 8053 +dnssec www.example.com A     # answer carries an RRSIG
//	dig @127.0.0.1 -p 8053 +dnssec example.com DNSKEY
//	dig @127.0.0.1 -p 8053 +dnssec example.com SOA
//
// The server logs the zone's DNSKEY as a trust anchor. Because the zone is not
// in the public DNS chain, a validator must be told to trust example.com as an
// island of trust, for example with delv:
//
//	delv @127.0.0.1 -p 8053 -a anchor.key +root=example.com www.example.com A
//
// where anchor.key holds the logged DNSKEY as a static-key trust anchor. The
// signatures are RFC-valid (the authzone package has a test that verifies them
// with the dnsmsg verifier); denial-of-existence (NXDOMAIN/NODATA) proofs are
// simplified, so a strict validator may reject negative answers. See the
// authzone package doc.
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
		TXT("example.com.", "dfw dnssec nsec example").
		SignNSEC()
	if err != nil {
		log.Fatalf("build zone: %v", err)
	}
	if err := authzone.Run(*listen, z); err != nil {
		log.Fatal(err)
	}
}
