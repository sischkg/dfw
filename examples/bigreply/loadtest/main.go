// Command loadtest measures DNS-over-TCP throughput against a server that
// returns large replies (see the parent ./examples/bigreply). It exists because
// dnsperf cannot measure near-limit TCP responses: its internal receive buffer
// caps TCP messages at about 16 KiB and it then reports 100% loss. This client
// reads the full 2-octet length prefix and the entire reply, so it works up to
// the 65535-byte protocol limit.
//
// Each query uses a fresh TCP connection, matching DFW's one-query-per-connection
// model. It reports completed queries, errors, queries per second, the average
// reply size actually received, and latency percentiles.
//
// Run (with ./examples/bigreply already listening):
//
//	go run ./examples/bigreply -listen 127.0.0.1:8053 -size 64000
//	go run ./examples/bigreply/loadtest -server 127.0.0.1:8053 -c 30 -d 10s
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sischkg/dnsmsg"
)

func main() {
	server := flag.String("server", "127.0.0.1:8053", "server address:port")
	conc := flag.Int("c", 30, "number of concurrent connections")
	dur := flag.Duration("d", 10*time.Second, "test duration")
	name := flag.String("name", "big.example.com.", "query name")
	flag.Parse()

	framed := buildQuery(*name)

	var done atomic.Bool
	var completed, errs, bytesTotal atomic.Int64
	var mu sync.Mutex
	var lats []time.Duration
	var wg sync.WaitGroup

	start := time.Now()
	for range *conc {
		wg.Go(func() {
			buf := make([]byte, 65535)
			var local []time.Duration
			for !done.Load() {
				t0 := time.Now()
				n, err := oneQuery(*server, framed, buf)
				if err != nil {
					errs.Add(1)
					continue
				}
				completed.Add(1)
				bytesTotal.Add(int64(n))
				local = append(local, time.Since(t0))
			}
			mu.Lock()
			lats = append(lats, local...)
			mu.Unlock()
		})
	}
	time.Sleep(*dur)
	done.Store(true)
	wg.Wait()
	elapsed := time.Since(start).Seconds()

	slices.Sort(lats)
	pct := func(p float64) time.Duration {
		if len(lats) == 0 {
			return 0
		}
		idx := int(p * float64(len(lats)))
		if idx >= len(lats) {
			idx = len(lats) - 1
		}
		return lats[idx]
	}
	total, errCount := completed.Load(), errs.Load()
	var avgBytes int64
	if total > 0 {
		avgBytes = bytesTotal.Load() / total
	}
	fmt.Printf("concurrency:              %d\n", *conc)
	fmt.Printf("duration:                 %.1fs\n", elapsed)
	fmt.Printf("completed:                %d\n", total)
	fmt.Printf("errors:                   %d\n", errCount)
	fmt.Printf("queries per second:       %.1f\n", float64(total)/elapsed)
	fmt.Printf("reply size (avg):         %d bytes\n", avgBytes)
	fmt.Printf("latency p50/p90/p99/max:  %.3f / %.3f / %.3f / %.3f ms\n",
		ms(pct(0.50)), ms(pct(0.90)), ms(pct(0.99)), ms(pct(1.0)))
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }

func buildQuery(name string) []byte {
	qn, _ := dnsmsg.NewDomainNameFromString(name)
	q := dnsmsg.Message{
		ID: 0x1234, RD: 1, QDCOUNT: 1,
		QuestionSection: []dnsmsg.QuestionSectionEntry{
			{QName: qn, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A},
		},
	}
	var wf dnsmsg.WireFormat
	wf.WriteWireFormat(q)
	framed := make([]byte, 2+len(wf))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(wf)))
	copy(framed[2:], wf)
	return framed
}

func oneQuery(server string, framed, buf []byte) (int, error) {
	conn, err := net.Dial("tcp", server)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(framed); err != nil {
		return 0, err
	}
	var lenb [2]byte
	if _, err := io.ReadFull(conn, lenb[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lenb[:]))
	if _, err := io.ReadFull(conn, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}
