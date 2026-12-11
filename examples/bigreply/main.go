// Command bigreply is a DFW example that answers every query with a response
// whose wire size is close to the DNS-over-TCP limit (the 2-octet length prefix
// caps a TCP message at 65535 bytes). It is meant for full-resolver testing:
// exercising how a resolver fetches, reassembles and parses a maximum-size TCP
// answer, and for measuring large-reply throughput (see ./loadtest).
//
// The answer is filled with A records until the serialized message reaches the
// target size. At startup the record count is tuned once and the resulting size
// is logged. The reply is always kept safely below 65535 bytes.
//
// Run:
//
//	go run ./examples/bigreply -listen 127.0.0.1:8053 -size 64000
//	dig @127.0.0.1 -p 8053 +tcp big.example.com A        # full answer, no TC bit
//	go run ./examples/bigreply/loadtest -server 127.0.0.1:8053 -c 30 -d 10s
//
// dnsperf cannot be used here: its internal receive buffer caps TCP responses
// at about 16 KiB, so it reports 100% loss for near-limit replies. Use dig to
// check correctness and ./loadtest to measure throughput.
package main

import (
	"flag"
	"log"
	"net/netip"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

// maxTCPReply is the hard protocol ceiling for a DNS-over-TCP message.
const maxTCPReply = 65535

func main() {
	listen := flag.String("listen", "127.0.0.1:8053", "address:port to listen on (UDP and TCP)")
	size := flag.Int("size", 64000, "target reply size in bytes (capped safely below 65535)")
	maxTCP := flag.Int("max-tcp-conns", 400, "maximum concurrent TCP connections")
	flag.Parse()

	ap, err := netip.ParseAddrPort(*listen)
	if err != nil {
		log.Fatalf("invalid -listen: %v", err)
	}

	target := min(*size, maxTCPReply-500)
	n := tuneCount(target)
	srv, err := dfw.New(dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: ap},
			{Transport: dfw.TCP, AddrPort: ap},
		},
		MaxTCPConns: *maxTCP,
	}, &bigHandler{records: n})
	if err != nil {
		log.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start: %v", err)
	}
	log.Printf("bigreply listening on %s (UDP+TCP); %d A records => ~%d byte replies",
		ap, n, replySize("big.example.com.", n))
	<-srv.Done()
}

// bigHandler answers every query with records A records for the queried name.
type bigHandler struct{ records int }

func (h *bigHandler) ServeDNS(w dfw.ResponseWriter, r *dfw.Request) error {
	name := "big.example.com."
	if len(r.Message.QuestionSection) > 0 {
		name = r.Message.QuestionSection[0].QName.String()
	}
	resp := build(name, h.records)
	resp.ID = r.Message.ID
	return w.Reply(resp)
}

// build returns a response for name carrying n A records.
func build(name string, n int) *dnsmsg.Message {
	qn, _ := dnsmsg.NewDomainNameFromString(name)
	m := &dnsmsg.Message{
		ID: 1, QR: dnsmsg.QRResponse, AA: 1, QDCOUNT: 1,
		QuestionSection: []dnsmsg.QuestionSectionEntry{
			{QName: qn, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A},
		},
	}
	for i := range n {
		m.AnswerSection = append(m.AnswerSection, dnsmsg.ResourceRecord{
			Name: qn, Class: dnsmsg.CLASS_IN, Type: dnsmsg.TYPE_A, TTL: 60,
			RData: dnsmsg.NewRecordA([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}),
		})
	}
	m.ANCOUNT = uint16(len(m.AnswerSection))
	return m
}

// replySize serializes the response and returns its wire length.
func replySize(name string, n int) int {
	var w dnsmsg.WireFormat
	w.WriteWireFormat(*build(name, n))
	return len(w)
}

// tuneCount finds the largest A-record count whose serialized reply stays at or
// below target bytes, so the message never exceeds the 65535-byte TCP limit.
func tuneCount(target int) int {
	n := 1
	for replySize("big.example.com.", n) < target {
		n += 50
	}
	for n > 1 && replySize("big.example.com.", n) > target {
		n--
	}
	if n < 1 {
		n = 1
	}
	return n
}
