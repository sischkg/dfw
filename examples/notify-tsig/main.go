// Command notify-tsig is a DFW example that sends a TSIG-signed DNS NOTIFY and
// verifies the TSIG on the reply.
//
// It shows the sender (primary) side of NOTIFY with TSIG:
//
//   - Build the NOTIFY and set the opcode and QR bit *before* signing. The
//     framework also sets them in SendNotify, but TSIG signs the header, so the
//     bytes signed must match the bytes sent. Signing after setting them (as
//     here) keeps the MAC valid on the wire.
//   - Sign with dnsmsg.Message.SignTSIG, append the TSIG record to the
//     additional section and bump ARCOUNT, then keep the request's MAC.
//   - In the NotifyCallback, verify the reply's TSIG from the raw wire the
//     callback now receives, passing the request MAC as RequestMAC (RFC 8945).
//
// By default it also starts an in-process "secondary" (another dfw.Server) that
// shares the key, so the whole exchange runs with no external setup. The
// framework verifies the incoming NOTIFY against the key store and signs the
// reply with the request MAC automatically; the handler only has to answer.
//
// Run the self-contained demo:
//
//	go run ./examples/notify-tsig
//
// Point at a real secondary instead (one that knows the same key):
//
//	go run ./examples/notify-tsig -run-demo-secondary=false -secondary 192.0.2.53:53
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

const (
	keyName      = "notify-key.example."
	keyAlgorithm = "hmac-sha256."
	// Demo secret only; use a real, secret key in production.
	keySecretRaw = "0123456789abcdef0123456789abcdef"
	zone         = "example.com."
)

func main() {
	secondary := flag.String("secondary", "127.0.0.1:8053", "address:port to send the NOTIFY to")
	runDemo := flag.Bool("run-demo-secondary", true, "start an in-process secondary that shares the key and answers the NOTIFY")
	flag.Parse()

	dst, err := netip.ParseAddrPort(*secondary)
	if err != nil {
		log.Fatalf("invalid -secondary %q: %v", *secondary, err)
	}

	secret := base64.StdEncoding.EncodeToString([]byte(keySecretRaw))
	key, err := dnsmsg.NewTSIGKeyFromString(keyName, keyAlgorithm, secret)
	if err != nil {
		log.Fatalf("build key: %v", err)
	}

	if *runDemo {
		stop, err := startDemoSecondary(dst, key)
		if err != nil {
			log.Fatalf("start demo secondary: %v", err)
		}
		defer stop()
	}

	// The primary needs a Server to call SendNotify; it serves nothing itself.
	// SendNotify dials out on its own, but a Server always opens its configured
	// listeners, so bind a throwaway loopback port (an empty Listeners list
	// would default to 0.0.0.0:53, which needs privileges).
	primary, err := dfw.New(dfw.Config{
		Listeners:      []dfw.ListenConfig{{Transport: dfw.UDP, AddrPort: netip.MustParseAddrPort("127.0.0.1:0")}},
		Metrics:        dfw.MetricsConfig{Listeners: []netip.AddrPort{}}, // no metrics endpoint
		DisableSignals: true,
	}, dfw.HandlerFunc(
		func(w dfw.ResponseWriter, r *dfw.Request) error { return nil }))
	if err != nil {
		log.Fatalf("build primary: %v", err)
	}
	if err := primary.Start(); err != nil {
		log.Fatalf("start primary: %v", err)
	}
	defer func() { _ = primary.Shutdown(context.Background()) }()

	notify, reqMAC, err := buildSignedNotify(key)
	if err != nil {
		log.Fatalf("build NOTIFY: %v", err)
	}

	done := make(chan error, 1)
	err = primary.SendNotify(dst, dfw.UDP, notify, 3*time.Second,
		func(reply *dnsmsg.Message, raw []byte, err error) {
			if err != nil {
				done <- fmt.Errorf("no usable reply: %w", err)
				return
			}
			// raw is the reply's wire form; verify its TSIG against the MAC of
			// the request we sent.
			if verr := dnsmsg.VerifyTSIG(raw, key, &dnsmsg.TSIGVerifyOptions{RequestMAC: reqMAC}); verr != nil {
				done <- fmt.Errorf("reply TSIG did not verify: %w", verr)
				return
			}
			log.Printf("reply from %s: rcode=%s, TSIG verified against request MAC",
				dst, rcodeName(reply.RCODE))
			done <- nil
		})
	if err != nil {
		log.Fatalf("SendNotify: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			log.Fatalf("NOTIFY exchange failed: %v", err)
		}
		log.Printf("NOTIFY for %s acknowledged and authenticated", zone)
	case <-time.After(4 * time.Second):
		log.Fatal("timed out waiting for the NOTIFY callback")
	}
}

// buildSignedNotify builds a NOTIFY for the zone's SOA and signs it with the
// key. It returns the message (with the TSIG record appended) and the request
// MAC, which the caller needs to verify the reply's TSIG.
func buildSignedNotify(key dnsmsg.TSIGKey) (*dnsmsg.Message, []byte, error) {
	var msg dnsmsg.Message
	msg.ID = 0x9999
	// Set the opcode and QR bit before signing, matching what SendNotify puts
	// on the wire, so the TSIG MAC covers the transmitted header.
	msg.OPCODE = dnsmsg.OpcodeNotify
	msg.QR = dnsmsg.QRQuery
	if err := msg.SetQuery(zone, dnsmsg.CLASS_IN, dnsmsg.TYPE_SOA); err != nil {
		return nil, nil, err
	}
	msg.QDCOUNT = 1

	rr, err := msg.SignTSIG(key, nil)
	if err != nil {
		return nil, nil, err
	}
	msg.AdditionalSection = append(msg.AdditionalSection, rr)
	msg.ARCOUNT++

	tsig, ok := rr.RData.(dnsmsg.RecordTSIG)
	if !ok {
		return nil, nil, fmt.Errorf("signed record is %T, not RecordTSIG", rr.RData)
	}
	return &msg, tsig.MAC, nil
}

// startDemoSecondary starts a dfw.Server on dst that shares the key. With a
// TSIG key store configured, the framework verifies the incoming NOTIFY and
// signs the reply with the request MAC; the handler only answers NOERROR. It
// disables the default NOTIMP answer so the handler is reached for the NOTIFY
// opcode. It returns a function that shuts the secondary down.
func startDemoSecondary(dst netip.AddrPort, key dnsmsg.TSIGKey) (func(), error) {
	keys := dfw.NewTSIGKeyStore()
	keys.Add(key)

	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: dst},
			{Transport: dfw.TCP, AddrPort: dst},
		},
		TSIGKeys:         keys,
		Metrics:          dfw.MetricsConfig{Listeners: []netip.AddrPort{}}, // no metrics endpoint
		DisableSignals:   true,
		DefaultResponses: dfw.DefaultResponseConfig{DisableNotImp: true},
	}
	srv, err := dfw.New(cfg, dfw.HandlerFunc(ackNotify))
	if err != nil {
		return nil, err
	}
	if err := srv.Start(); err != nil {
		return nil, err
	}
	log.Printf("demo secondary listening on %s (UDP+TCP), key %s", dst, keyName)
	return func() { _ = srv.Shutdown(context.Background()) }, nil
}

// ackNotify answers a NOTIFY with an empty NOERROR response. The framework
// signs it with TSIG because the request verified.
func ackNotify(w dfw.ResponseWriter, r *dfw.Request) error {
	if r.Message.OPCODE != dnsmsg.OpcodeNotify {
		return w.Reply(&dnsmsg.Message{
			ID: r.Message.ID, QR: dnsmsg.QRResponse, RCODE: dnsmsg.RCodeRefused,
			QDCOUNT: uint16(len(r.Message.QuestionSection)), QuestionSection: r.Message.QuestionSection,
		})
	}
	return w.Reply(&dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		OPCODE:          dnsmsg.OpcodeNotify,
		AA:              1,
		RCODE:           dnsmsg.RCodeNoError,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	})
}

func rcodeName(rcode uint8) string {
	switch rcode {
	case dnsmsg.RCodeNoError:
		return "NOERROR"
	case dnsmsg.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmsg.RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("rcode=%d", rcode)
	}
}
