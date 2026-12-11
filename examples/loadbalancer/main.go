// Command loadbalancer is a DFW example: a tiny DNS-based load balancer.
//
// It answers every A query for any name with one address chosen round-robin
// from a pool, the way gdnsd-style load balancers hand clients a rotating
// backend. Other query types get an empty NOERROR answer.
//
// Run:
//
//	go run ./examples/loadbalancer -listen 127.0.0.1:8053 -pool 192.0.2.1,192.0.2.2,192.0.2.3
//	dig @127.0.0.1 -p 8053 www.example.com A
package main

import (
	"context"
	"flag"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	poolArg := flag.String("pool", "192.0.2.1,192.0.2.2,192.0.2.3", "comma-separated pool of IPv4 addresses")
	flag.Parse()

	pool, err := parsePool(*poolArg)
	if err != nil {
		log.Fatalf("invalid pool: %v", err)
	}
	ap, err := netip.ParseAddrPort(*listen)
	if err != nil {
		log.Fatalf("invalid listen address: %v", err)
	}

	lb := &balancer{pool: pool}
	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: ap},
			{Transport: dfw.TCP, AddrPort: ap},
		},
		DisableSignals: true,
	}
	srv, err := dfw.New(cfg, dfw.HandlerFunc(lb.serve))
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("load balancer listening on %s, pool of %d addresses", ap, len(pool))

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	_ = srv.Shutdown(context.Background())
}

type balancer struct {
	pool []netip.Addr
	next atomic.Uint64
}

func (b *balancer) pick() netip.Addr {
	i := b.next.Add(1) - 1
	return b.pool[int(i%uint64(len(b.pool)))]
}

func (b *balancer) serve(w dfw.ResponseWriter, r *dfw.Request) error {
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		AA:              1,
		RD:              r.Message.RD,
		RCODE:           dnsmsg.RCodeNoError,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	}
	if len(r.Message.QuestionSection) > 0 {
		q := r.Message.QuestionSection[0]
		if q.Type == dnsmsg.TYPE_A {
			resp.AnswerSection = []dnsmsg.ResourceRecord{{
				Name:  q.QName,
				Class: dnsmsg.CLASS_IN,
				Type:  dnsmsg.TYPE_A,
				TTL:   10,
				RData: dnsmsg.NewRecordA(b.pick().As4()),
			}}
		}
	}
	return w.Reply(resp)
}

func parsePool(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}
