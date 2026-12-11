package dfw

import (
	"net/netip"

	"github.com/sischkg/dnsmsg"
)

// Request carries a parsed query and the information the framework collected
// about it. A Request is passed to Handler.ServeDNS and must not be retained
// or mutated after ServeDNS returns.
type Request struct {
	// Message is the parsed query. Its header, flags and sections may be
	// read freely; the handler typically copies the ID and question into the
	// response it builds.
	Message *dnsmsg.Message

	// Raw is the exact wire-format bytes received, before any parsing. It is
	// the input to TSIG verification and is useful for query logging.
	Raw dnsmsg.WireFormat

	// Transport is the transport the query arrived on (UDP or TCP).
	Transport Transport

	// LocalAddr is the address and port the query was received on (the
	// response's source). For a wildcard listener this is the concrete local
	// address the packet arrived on when the platform can report it.
	LocalAddr netip.AddrPort

	// RemoteAddr is the client's address and port (the response's
	// destination).
	RemoteAddr netip.AddrPort

	// TSIG is the result of verifying a TSIG signature on the query, or nil
	// when the query carried no TSIG. See TSIGResult.
	TSIG *TSIGResult

	// EDNS holds the parsed EDNS(0) information of the query, or nil when the
	// query carried no OPT record. See EDNSInfo.
	EDNS *EDNSInfo
}

// EDNSInfo is the EDNS(0) information parsed from a query's OPT record.
type EDNSInfo struct {
	// UDPPayloadSize is the requestor's advertised UDP payload size (the OPT
	// record's CLASS field).
	UDPPayloadSize uint16

	// Version is the EDNS version from the OPT record. A non-zero value is
	// unsupported and makes the framework answer BADVERS unless the default
	// response is overridden.
	Version uint8

	// DO is the DNSSEC OK bit. When set, the client is willing to receive
	// DNSSEC records; whether to include them is the handler's decision.
	DO bool

	// Options are the EDNS options present on the query (NSID, COOKIE, …),
	// for the handler to inspect.
	Options []dnsmsg.EDNSOption
}

// TSIGResult reports the outcome of verifying a TSIG signature on a query.
type TSIGResult struct {
	// KeyName is the TSIG key name from the request's TSIG record.
	KeyName string

	// Algorithm is the TSIG algorithm name from the request's TSIG record.
	Algorithm string

	// Verified is true when the signature verified against a known key.
	Verified bool

	// Error is the TSIG error to report when Verified is false (one of the
	// dnsmsg.TSIGError* codes, e.g. TSIGErrorBadKey, TSIGErrorBadSig,
	// TSIGErrorBadTime). It is TSIGErrorNoError when Verified is true.
	Error uint16

	// requestMAC is the MAC of the request, needed to sign the response.
	requestMAC []byte

	// key is the key the request verified against, used to sign the response.
	key *dnsmsg.TSIGKey
}
