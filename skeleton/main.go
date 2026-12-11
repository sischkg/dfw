// Command skeleton is a starting point for a DFW-based DNS server. Copy this
// directory, then fill in serve() with your response logic. Everything else —
// listening, parsing, EDNS, TSIG, statistics, logging and graceful shutdown —
// is handled by the framework.
//
// Run:
//
//	go run ./skeleton -listen 127.0.0.1:8053
//	dig @127.0.0.1 -p 8053 example.com A
package main

import (
	"flag"
	"log"
	"net/netip"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	flag.Parse()
	ap, err := netip.ParseAddrPort(*listen)
	if err != nil {
		log.Fatalf("invalid listen address: %v", err)
	}

	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: ap},
			{Transport: dfw.TCP, AddrPort: ap},
		},
		// HandleSignals is on by default: the framework shuts down on
		// SIGTERM/SIGINT. Done() unblocks when that happens.
	}

	srv, err := dfw.New(cfg, dfw.HandlerFunc(serve))
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", ap)

	<-srv.Done()
}

// serve builds the response to each query. This is the only function you need
// to write. Replace the body with your own logic.
func serve(w dfw.ResponseWriter, r *dfw.Request) error {
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		AA:              1,
		RD:              r.Message.RD,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	}

	// TODO: inspect r.Message.QuestionSection and build an answer. As a
	// placeholder we answer every A query with 192.0.2.1 and everything else
	// with an empty NOERROR response.
	if len(r.Message.QuestionSection) > 0 {
		q := r.Message.QuestionSection[0]
		if q.Type == dnsmsg.TYPE_A {
			resp.AnswerSection = []dnsmsg.ResourceRecord{{
				Name:  q.QName,
				Class: dnsmsg.CLASS_IN,
				Type:  dnsmsg.TYPE_A,
				TTL:   300,
				RData: dnsmsg.NewRecordA([4]byte{192, 0, 2, 1}),
			}}
		}
	}

	return w.Reply(resp)
}
