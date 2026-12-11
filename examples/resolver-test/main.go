// Command resolver-test is a DFW example that produces deliberately abnormal
// responses, to exercise how a full resolver behaves against a misbehaving
// authoritative server. It shows the low-level ResponseWriter interface.
//
// The first label of the queried name selects the behaviour:
//
//	normal.*     a well-formed A answer (192.0.2.1)
//	drop.*       no response at all
//	slow.*       a normal answer after a 2s delay
//	truncate.*   a large answer over UDP (forces the TC bit)
//	badid.*      a normal answer but with the wrong message ID
//	garbage.*    raw bytes that are not a valid DNS message
//	formerr.*    (send a malformed query to see the framework's FORMERR)
//
// Run:
//
//	go run ./examples/resolver-test -listen 127.0.0.1:8053
//	dig @127.0.0.1 -p 8053 drop.example.com A
//	dig @127.0.0.1 -p 8053 garbage.example.com A
package main

import (
	"context"
	"flag"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
		DisableSignals: true,
	}
	srv, err := dfw.New(cfg, dfw.HandlerFunc(serve))
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("resolver-test listening on %s", ap)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	_ = srv.Shutdown(context.Background())
}

func serve(w dfw.ResponseWriter, r *dfw.Request) error {
	behavior := "normal"
	if len(r.Message.QuestionSection) > 0 {
		name := r.Message.QuestionSection[0].QName.String()
		if i := strings.IndexByte(name, '.'); i > 0 {
			behavior = strings.ToLower(name[:i])
		}
	}

	switch behavior {
	case "drop":
		w.Drop()
		return nil
	case "slow":
		w.Delay(2 * time.Second)
		return w.Reply(normalAnswer(r))
	case "truncate":
		return w.Reply(largeAnswer(r))
	case "badid":
		resp := normalAnswer(r)
		resp.ID = r.Message.ID ^ 0xFFFF // wrong ID
		return w.Reply(resp)
	case "garbage":
		// Raw bytes that are not a valid DNS message.
		return w.ReplyRaw([]byte{0xFF, 0x00, 0x13, 0x37, 0xDE, 0xAD})
	default:
		return w.Reply(normalAnswer(r))
	}
}

func normalAnswer(r *dfw.Request) *dnsmsg.Message {
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		AA:              1,
		RD:              r.Message.RD,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	}
	if len(r.Message.QuestionSection) > 0 {
		q := r.Message.QuestionSection[0]
		resp.AnswerSection = []dnsmsg.ResourceRecord{{
			Name: q.QName, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A, TTL: 60,
			RData: dnsmsg.NewRecordA([4]byte{192, 0, 2, 1}),
		}}
	}
	return resp
}

func largeAnswer(r *dfw.Request) *dnsmsg.Message {
	resp := normalAnswer(r)
	if len(r.Message.QuestionSection) == 0 {
		return resp
	}
	q := r.Message.QuestionSection[0]
	resp.AnswerSection = nil
	for i := range 80 {
		resp.AnswerSection = append(resp.AnswerSection, dnsmsg.ResourceRecord{
			Name: q.QName, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A, TTL: 60,
			RData: dnsmsg.NewRecordA([4]byte{10, 0, byte(i >> 8), byte(i)}),
		})
	}
	return resp
}
