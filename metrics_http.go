package dfw

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// startMetrics registers the metrics collector and starts the Prometheus HTTP
// endpoint(s). A nil Metrics.Listeners means loopback defaults; an empty
// (non-nil) slice keeps counters but serves no endpoint.
func (s *Server) startMetrics() error {
	mc := s.cfg.Metrics

	ns := mc.Namespace
	if ns == "" {
		ns = DefaultMetricsNamespace
	}
	reg := prometheus.NewRegistry()
	if err := reg.Register(newMetricsCollector(s.stats, ns)); err != nil {
		return fmt.Errorf("dfw: cannot register metrics: %w", err)
	}
	// Register any application-supplied collectors so their metrics appear on
	// the same endpoint as the framework's own.
	for i, c := range mc.Collectors {
		if c == nil {
			return fmt.Errorf("dfw: Metrics.Collectors[%d] is nil", i)
		}
		if err := reg.Register(c); err != nil {
			return fmt.Errorf("dfw: cannot register custom metrics collector %d: %w", i, err)
		}
	}

	listeners := mc.Listeners
	if listeners == nil {
		listeners = []netip.AddrPort{
			netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 9153),
			netip.AddrPortFrom(netip.MustParseAddr("::1"), 9153),
		}
	}
	if len(listeners) == 0 {
		return nil
	}

	allow := mc.AllowFrom
	if allow == nil {
		allow = []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		}
	}
	path := mc.Path
	if path == "" {
		path = "/metrics"
	}

	handler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	mux := http.NewServeMux()
	mux.Handle(path, ipAllowlist(allow, handler))

	for _, ap := range listeners {
		ln, err := net.Listen("tcp", ap.String())
		if err != nil {
			return fmt.Errorf("dfw: cannot listen for metrics on %s: %w", ap, err)
		}
		srv := &http.Server{Handler: mux}
		s.addCloser(ln)
		s.addCloser(closerFunc(srv.Close))
		s.wg.Go(func() { _ = srv.Serve(ln) })
	}
	return nil
}

// ipAllowlist wraps next so only clients in one of the prefixes are served;
// others get 403.
func ipAllowlist(prefixes []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !prefixesContain(prefixes, addr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
