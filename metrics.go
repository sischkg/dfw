package dfw

import (
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// labelCount is a concurrent map of label-tuple to counter, used for the
// queries{transport,qtype} and replies{transport,rcode} metrics so each query
// increments exactly one time series.
type labelCount struct {
	mu sync.RWMutex
	m  map[[2]string]*atomic.Uint64
}

func newLabelCount() *labelCount { return &labelCount{m: make(map[[2]string]*atomic.Uint64)} }

func (l *labelCount) add(a, b string) {
	k := [2]string{a, b}
	l.mu.RLock()
	c, ok := l.m[k]
	l.mu.RUnlock()
	if !ok {
		l.mu.Lock()
		if c, ok = l.m[k]; !ok {
			c = new(atomic.Uint64)
			l.m[k] = c
		}
		l.mu.Unlock()
	}
	c.Add(1)
}

func (l *labelCount) snapshot() map[[2]string]uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make(map[[2]string]uint64, len(l.m))
	for k, v := range l.m {
		out[k] = v.Load()
	}
	return out
}

// stats holds the server's statistics counters and gauges. All operations are
// safe for concurrent use.
type stats struct {
	queries *labelCount // {transport, qtype}
	replies *labelCount // {transport, rcode}

	zoneTransfers atomic.Uint64
	ednsQueries   atomic.Uint64
	tsigQueries   atomic.Uint64
	doQueries     atomic.Uint64
	dnssecSigns   atomic.Uint64
	querySize     atomic.Uint64
	replySize     atomic.Uint64

	tcpConns atomic.Int64
	tcpPeak  atomic.Int64
}

func newStats() *stats {
	return &stats{queries: newLabelCount(), replies: newLabelCount()}
}

func (s *stats) addQuery(t Transport, qtype string, size int, edns, tsig, do bool) {
	s.queries.add(t.String(), qtype)
	s.querySize.Add(uint64(size))
	if edns {
		s.ednsQueries.Add(1)
	}
	if tsig {
		s.tsigQueries.Add(1)
	}
	if do {
		s.doQueries.Add(1)
	}
}

func (s *stats) addReply(t Transport, rcode string, size int) {
	s.replies.add(t.String(), rcode)
	s.replySize.Add(uint64(size))
}

func (s *stats) addZoneTransfer() { s.zoneTransfers.Add(1) }
func (s *stats) addDNSSECSign()   { s.dnssecSigns.Add(1) }

func (s *stats) connOpened() {
	n := s.tcpConns.Add(1)
	for {
		peak := s.tcpPeak.Load()
		if n <= peak || s.tcpPeak.CompareAndSwap(peak, n) {
			break
		}
	}
}

func (s *stats) connClosed() { s.tcpConns.Add(-1) }

// resetPeak resets the peak TCP concurrent-connection gauge to the current
// value.
func (s *stats) resetPeak() { s.tcpPeak.Store(s.tcpConns.Load()) }

// totalQueries returns the total query count (summed over all label tuples).
func (s *stats) totalQueries() uint64 {
	var n uint64
	for _, v := range s.queries.snapshot() {
		n += v
	}
	return n
}

// metricsCollector exposes a stats as Prometheus metrics following the naming
// rules in docs/api-design.md §11.
type metricsCollector struct {
	s *stats

	queries      *prometheus.Desc
	replies      *prometheus.Desc
	tcpConns     *prometheus.Desc
	tcpPeak      *prometheus.Desc
	zoneTransfer *prometheus.Desc
	ednsQueries  *prometheus.Desc
	tsigQueries  *prometheus.Desc
	doQueries    *prometheus.Desc
	dnssecSigns  *prometheus.Desc
	querySize    *prometheus.Desc
	replySize    *prometheus.Desc
}

func newMetricsCollector(s *stats, namespace string) *metricsCollector {
	fq := func(name string) string { return namespace + "_" + name }
	return &metricsCollector{
		s:            s,
		queries:      prometheus.NewDesc(fq("queries_total"), "Total DNS queries received.", []string{"transport", "qtype"}, nil),
		replies:      prometheus.NewDesc(fq("replies_total"), "Total DNS replies sent.", []string{"transport", "rcode"}, nil),
		tcpConns:     prometheus.NewDesc(fq("tcp_connections"), "Current number of open TCP connections.", nil, nil),
		tcpPeak:      prometheus.NewDesc(fq("tcp_connections_peak"), "Peak number of concurrent TCP connections.", nil, nil),
		zoneTransfer: prometheus.NewDesc(fq("zone_transfers_total"), "Total AXFR requests received.", nil, nil),
		ednsQueries:  prometheus.NewDesc(fq("edns_queries_total"), "Total queries carrying EDNS(0).", nil, nil),
		tsigQueries:  prometheus.NewDesc(fq("tsig_queries_total"), "Total queries carrying TSIG.", nil, nil),
		doQueries:    prometheus.NewDesc(fq("do_queries_total"), "Total queries with the DNSSEC OK bit set.", nil, nil),
		dnssecSigns:  prometheus.NewDesc(fq("dnssec_signs_total"), "Total DNSSEC signing operations performed.", nil, nil),
		querySize:    prometheus.NewDesc(fq("query_size_bytes_total"), "Total size of received queries in bytes.", nil, nil),
		replySize:    prometheus.NewDesc(fq("reply_size_bytes_total"), "Total size of sent replies in bytes.", nil, nil),
	}
}

func (c *metricsCollector) Describe(ch chan<- *prometheus.Desc) {
	prometheus.DescribeByCollect(c, ch)
}

func (c *metricsCollector) Collect(ch chan<- prometheus.Metric) {
	counter := func(d *prometheus.Desc, v uint64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), labels...)
	}
	gauge := func(d *prometheus.Desc, v float64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v)
	}
	for k, v := range c.s.queries.snapshot() {
		counter(c.queries, v, k[0], k[1])
	}
	for k, v := range c.s.replies.snapshot() {
		counter(c.replies, v, k[0], k[1])
	}
	gauge(c.tcpConns, float64(c.s.tcpConns.Load()))
	gauge(c.tcpPeak, float64(c.s.tcpPeak.Load()))
	counter(c.zoneTransfer, c.s.zoneTransfers.Load())
	counter(c.ednsQueries, c.s.ednsQueries.Load())
	counter(c.tsigQueries, c.s.tsigQueries.Load())
	counter(c.doQueries, c.s.doQueries.Load())
	counter(c.dnssecSigns, c.s.dnssecSigns.Load())
	counter(c.querySize, c.s.querySize.Load())
	counter(c.replySize, c.s.replySize.Load())
}
