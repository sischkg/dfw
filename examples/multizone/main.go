// Command multizone is a DFW example: one server authoritative for several
// zones at once, including a co-located parent and child.
//
// Three zones are served:
//
//	example.com       (parent)
//	sub.example.com   (child, hosted on the same server as the parent)
//	example.net       (an unrelated zone)
//
// It demonstrates:
//   - longest-origin matching: a query for a.sub.example.com is answered by the
//     sub.example.com zone, not by example.com;
//   - a delegation referral: example.com delegates deleg.example.com to a name
//     server it does not host, so such a query returns a referral (AA=0, NS in
//     the authority section);
//   - serving an unrelated zone (example.net) from the same process.
//
// Run:
//
//	go run ./examples/multizone -listen 127.0.0.1:8053
//	dig @127.0.0.1 -p 8053 www.example.com A        # from example.com (aa)
//	dig @127.0.0.1 -p 8053 a.sub.example.com A      # from sub.example.com (aa)
//	dig @127.0.0.1 -p 8053 host.deleg.example.com A # referral (no aa)
//	dig @127.0.0.1 -p 8053 www.example.net A        # from example.net (aa)
package main

import (
	"flag"
	"log"

	"github.com/sischkg/dfw/examples/internal/authzone"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	flag.Parse()

	// Parent zone. It delegates sub.example.com to the co-located child and
	// deleg.example.com to a name server it does not host.
	parent, err := authzone.New("example.com.", 3600).
		SOA("ns1.example.com.", "hostmaster.example.com.", 2026121101).
		NS("example.com.", "ns1.example.com.").
		A("example.com.", "192.0.2.1").
		A("ns1.example.com.", "192.0.2.53").
		A("www.example.com.", "192.0.2.80").
		NS("sub.example.com.", "ns1.sub.example.com."). // delegation to the child
		NS("deleg.example.com.", "ns1.example.net.").   // delegation we do not host
		Finalize()
	if err != nil {
		log.Fatalf("build example.com: %v", err)
	}

	// Child zone, hosted on the same server (parent-child co-location).
	child, err := authzone.New("sub.example.com.", 3600).
		SOA("ns1.sub.example.com.", "hostmaster.example.com.", 2026121101).
		NS("sub.example.com.", "ns1.sub.example.com.").
		A("sub.example.com.", "192.0.2.2").
		A("ns1.sub.example.com.", "192.0.2.54").
		A("a.sub.example.com.", "192.0.2.81").
		Finalize()
	if err != nil {
		log.Fatalf("build sub.example.com: %v", err)
	}

	// An unrelated zone.
	other, err := authzone.New("example.net.", 3600).
		SOA("ns1.example.net.", "hostmaster.example.net.", 2026121101).
		NS("example.net.", "ns1.example.net.").
		A("example.net.", "198.51.100.1").
		A("ns1.example.net.", "198.51.100.53").
		A("www.example.net.", "198.51.100.80").
		Finalize()
	if err != nil {
		log.Fatalf("build example.net: %v", err)
	}

	if err := authzone.Run(*listen, parent, child, other); err != nil {
		log.Fatal(err)
	}
}
