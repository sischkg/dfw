// Command custom-metrics is a DFW example showing how an application exports
// its own statistics alongside the framework's built-in metrics.
//
// It serves two zones and counts queries per zone in a custom Prometheus
// metric, myapp_zone_queries_total{zone}. The counter is a plain
// prometheus.CounterVec that the program owns: it is handed to the framework
// through dfw.Config.Metrics.Collectors so it is served on the same /metrics
// endpoint as dfw_queries_total and friends, and it is incremented from a thin
// handler wrapper on every query.
//
// The same pattern works for any application statistic: create a collector
// (counter, gauge, histogram, with or without labels), list it in
// Metrics.Collectors, keep a reference, and update it from your handler.
//
// Run:
//
//	go run ./examples/custom-metrics -listen 127.0.0.1:8053 -metrics 127.0.0.1:9153
//	dig @127.0.0.1 -p 8053 www.example.com A
//	dig @127.0.0.1 -p 8053 www.example.net A
//	curl -s http://127.0.0.1:9153/metrics | grep zone_queries
package main

import (
	"flag"
	"log"
	"net/netip"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sischkg/dfw"
	"github.com/sischkg/dfw/examples/internal/authzone"
	"github.com/sischkg/dnsmsg"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to serve DNS on (UDP and TCP)")
	metrics := flag.String("metrics", "127.0.0.1:9153", "address:port to serve Prometheus metrics on")
	flag.Parse()

	dnsAddr, err := netip.ParseAddrPort(*listen)
	if err != nil {
		log.Fatalf("invalid -listen: %v", err)
	}
	metricsAddr, err := netip.ParseAddrPort(*metrics)
	if err != nil {
		log.Fatalf("invalid -metrics: %v", err)
	}

	comZone, err := authzone.New("example.com.", 3600).
		SOA("ns1.example.com.", "hostmaster.example.com.", 2026121101).
		NS("example.com.", "ns1.example.com.").
		A("example.com.", "192.0.2.1").
		A("www.example.com.", "192.0.2.80").
		Finalize()
	if err != nil {
		log.Fatalf("build example.com: %v", err)
	}
	netZone, err := authzone.New("example.net.", 3600).
		SOA("ns1.example.net.", "hostmaster.example.net.", 2026121101).
		NS("example.net.", "ns1.example.net.").
		A("example.net.", "198.51.100.1").
		A("www.example.net.", "198.51.100.80").
		Finalize()
	if err != nil {
		log.Fatalf("build example.net: %v", err)
	}

	// The custom metric. It uses the application's own namespace ("myapp"), not
	// the framework's, so its name never collides with a dfw_* metric.
	zoneQueries := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "myapp",
			Name:      "zone_queries_total",
			Help:      "DNS queries received, by zone.",
		},
		[]string{"zone"},
	)

	inner := authzone.NewServer(comZone, netZone)
	handler := countByZone(zoneQueries, inner, "example.com.", "example.net.")

	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: dnsAddr},
			{Transport: dfw.TCP, AddrPort: dnsAddr},
		},
		Metrics: dfw.MetricsConfig{
			Listeners: []netip.AddrPort{metricsAddr},
			// Register the application's collector next to the framework's own.
			Collectors: []prometheus.Collector{zoneQueries},
		},
	}

	srv, err := dfw.New(cfg, handler)
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("DNS on %s (UDP+TCP), metrics on http://%s/metrics", dnsAddr, metricsAddr)
	<-srv.Done()
}

// countByZone wraps next, incrementing counter with the zone label of each
// query before delegating. A query that matches none of origins is counted as
// zone="other", keeping the label cardinality bounded.
func countByZone(counter *prometheus.CounterVec, next dfw.Handler, origins ...string) dfw.HandlerFunc {
	type zone struct {
		label string
		name  dnsmsg.DomainName
	}
	zones := make([]zone, 0, len(origins))
	for _, o := range origins {
		n, err := dnsmsg.NewDomainNameFromString(o)
		if err != nil {
			log.Fatalf("invalid origin %q: %v", o, err)
		}
		zones = append(zones, zone{label: o, name: n})
	}

	return func(w dfw.ResponseWriter, r *dfw.Request) error {
		label := "other"
		if len(r.Message.QuestionSection) > 0 {
			qname := r.Message.QuestionSection[0].QName
			best := -1
			for _, z := range zones {
				if qname.IsSubdomainOf(z.name) {
					if n := len(z.name.String()); n > best {
						label, best = z.label, n
					}
				}
			}
		}
		counter.WithLabelValues(label).Inc()
		return next.ServeDNS(w, r)
	}
}
