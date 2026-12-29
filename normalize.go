package dfw

import "github.com/sischkg/dnsmsg"

// setCounts sets the header section counts from the actual section lengths.
func setCounts(m *dnsmsg.Message) {
	m.QDCOUNT = uint16(len(m.QuestionSection))
	m.ANCOUNT = uint16(len(m.AnswerSection))
	m.NSCOUNT = uint16(len(m.AuthoritySection))
	m.ARCOUNT = uint16(len(m.AdditionalSection))
}

// encodeResponse applies the enabled normalization steps to a response message
// and returns its wire bytes and the final message (after TSIG and any
// truncation) for logging.
//
// Steps, each on unless suppressed by o:
//   - count fixup: set section counts from section lengths;
//   - TSIG: sign with the request's key when the request verified;
//   - EDNS: on UDP, truncate with the TC bit when the response exceeds the
//     size limit, re-signing TSIG over the truncated message.
//
// prefixMAC and timersOnly carry the TSIG multi-message chaining state for an
// AXFR answer (see signResponse); for a standalone response prefixMAC is the
// request MAC and timersOnly is false.
func encodeResponse(msg *dnsmsg.Message, tr *TSIGResult, transport Transport, udpLimit int, o replyOptions, prefixMAC []byte, timersOnly bool) ([]byte, *dnsmsg.Message, error) {
	prepare := func(m *dnsmsg.Message) ([]byte, error) {
		if !o.noCountFixup {
			setCounts(m)
		}
		if !o.noTSIG {
			if err := signResponse(m, tr, prefixMAC, timersOnly); err != nil {
				return nil, err
			}
		}
		var w dnsmsg.WireFormat
		w.WriteWireFormat(*m)
		return []byte(w), nil
	}

	wire, err := prepare(msg)
	if err != nil {
		return nil, nil, err
	}

	if !o.noEDNS && transport == UDP && len(wire) > udpLimit {
		tmsg := truncate(msg)
		wire, err = prepare(tmsg)
		if err != nil {
			return nil, nil, err
		}
		return wire, tmsg, nil
	}
	return wire, msg, nil
}
