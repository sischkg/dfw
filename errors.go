package dfw

import "github.com/sischkg/dnsmsg"

// headerErrorResponse builds a minimal 12-octet response header for a query
// that could not be parsed as a DNS message. It copies the ID, OPCODE and RD
// bit from the raw query, sets QR and the given header RCODE, and leaves all
// section counts zero. rawQuery must be at least 12 octets.
func headerErrorResponse(rawQuery []byte, rcode uint8) []byte {
	resp := make([]byte, 12)
	resp[0] = rawQuery[0]
	resp[1] = rawQuery[1]
	const qr = 0x80
	opcode := rawQuery[2] & 0x78
	rd := rawQuery[2] & 0x01
	resp[2] = qr | opcode | rd
	resp[3] = rcode & 0x0f
	return resp
}

// errorResponseMessage builds a response Message echoing the query's ID,
// OPCODE and (optionally) question, with QR set and the given header RCODE.
func errorResponseMessage(q *dnsmsg.Message, rcode uint8, echoQuestion bool) *dnsmsg.Message {
	resp := &dnsmsg.Message{
		ID:     q.ID,
		QR:     dnsmsg.QRResponse,
		OPCODE: q.OPCODE,
		RD:     q.RD,
		RCODE:  rcode,
	}
	if echoQuestion && len(q.QuestionSection) > 0 {
		resp.QuestionSection = q.QuestionSection
		resp.QDCOUNT = uint16(len(q.QuestionSection))
	}
	return resp
}

// badVersResponse builds a BADVERS (extended RCODE 16) response, which needs an
// OPT record to carry the extended RCODE's upper bits.
func badVersResponse(q *dnsmsg.Message, udpSize uint16) (*dnsmsg.Message, error) {
	resp := errorResponseMessage(q, dnsmsg.RCodeNoError, true)
	resp.SetEDNS0(uint32(udpSize), 0)
	if err := resp.SetExtendedRCODE(dnsmsg.RCodeBadVers); err != nil {
		return nil, err
	}
	return resp, nil
}

// notAuthTSIGResponse builds a NOTAUTH response carrying an unsigned TSIG
// record that reports the TSIG error (BADKEY/BADSIG/BADTIME).
func notAuthTSIGResponse(q *dnsmsg.Message, tr *TSIGResult) (*dnsmsg.Message, error) {
	resp := errorResponseMessage(q, dnsmsg.RCodeNotAuth, true)
	if err := unsignedTSIGError(resp, tr, q.ID); err != nil {
		return nil, err
	}
	return resp, nil
}
