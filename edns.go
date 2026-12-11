package dfw

import "github.com/sischkg/dnsmsg"

// parseEDNS extracts EDNS(0) information from a query's OPT record, or returns
// nil when there is none.
func parseEDNS(q *dnsmsg.Message) *EDNSInfo {
	for _, rr := range q.AdditionalSection {
		if rr.Type != dnsmsg.TYPE_OPT {
			continue
		}
		opt, ok := rr.RData.(dnsmsg.RecordOPT)
		if !ok {
			continue
		}
		// dnsmsg stores the requestor's UDP payload size in the OPT record's
		// TTL field in memory (the wire CLASS field).
		return &EDNSInfo{
			UDPPayloadSize: uint16(rr.TTL),
			Version:        opt.Version,
			DO:             opt.Flags&dnsmsg.EDNS0FlagDO != 0,
			Options:        opt.Options,
		}
	}
	return nil
}

// udpSizeLimit returns the maximum UDP response size for a query: the client's
// advertised EDNS payload size capped by the configured default, or the classic
// 512 octets when the query carried no EDNS.
func udpSizeLimit(edns *EDNSInfo, configuredDefault uint16) int {
	if edns == nil {
		return 512
	}
	limit := edns.UDPPayloadSize
	if limit == 0 {
		limit = 512
	}
	if configuredDefault != 0 && limit > configuredDefault {
		limit = configuredDefault
	}
	if limit < 512 {
		limit = 512
	}
	return int(limit)
}

// truncate returns a copy of msg reduced to fit a UDP size limit, with the TC
// bit set. It keeps the question and any OPT record and drops the answer,
// authority and (non-OPT) additional records, which is a valid truncated
// response that prompts the client to retry over TCP.
func truncate(msg *dnsmsg.Message) *dnsmsg.Message {
	t := *msg
	t.TC = 1
	t.AnswerSection = nil
	t.ANCOUNT = 0
	t.AuthoritySection = nil
	t.NSCOUNT = 0

	// Preserve only the OPT record in the additional section.
	var opt []dnsmsg.ResourceRecord
	for _, rr := range msg.AdditionalSection {
		if rr.Type == dnsmsg.TYPE_OPT {
			opt = append(opt, rr)
		}
	}
	t.AdditionalSection = opt
	t.ARCOUNT = uint16(len(opt))
	return &t
}
