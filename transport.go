package dfw

// Transport identifies the transport a query arrived on or a message is sent
// over. DFW supports UDP and TCP only (RFC 1035); DoT, DoH and DoQ are out of
// scope.
type Transport int

const (
	// UDP is the DNS-over-UDP transport.
	UDP Transport = iota
	// TCP is the DNS-over-TCP transport.
	TCP
)

// String returns "udp" or "tcp".
func (t Transport) String() string {
	switch t {
	case UDP:
		return "udp"
	case TCP:
		return "tcp"
	default:
		return "unknown"
	}
}
