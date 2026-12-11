package dfw

import (
	"net/netip"
	"strings"
)

// AXFRPolicy controls which clients may transfer zones via AXFR. The zero
// value denies every request (default-deny, as required).
//
// A request is permitted only when every configured check passes:
//   - if AllowFrom is non-empty, the client address must fall in one of the
//     prefixes;
//   - if RequireTSIG is set or AllowTSIGKeys is non-empty, the request must
//     carry a verified TSIG signature (and, when AllowTSIGKeys is non-empty,
//     one made with a listed key).
//
// When neither an IP nor a TSIG check is configured, all requests are denied.
type AXFRPolicy struct {
	// AllowFrom lists client address ranges permitted to transfer.
	AllowFrom []netip.Prefix
	// RequireTSIG requires a verified TSIG signature on the transfer request.
	RequireTSIG bool
	// AllowTSIGKeys lists the TSIG key names permitted to transfer. A
	// non-empty list implies RequireTSIG. An empty list with RequireTSIG set
	// accepts any verified key.
	AllowTSIGKeys []string
}

// allows reports whether a transfer from remote, with the given TSIG result
// (nil when the request was unsigned), is permitted.
func (p AXFRPolicy) allows(remote netip.Addr, tsig *TSIGResult) bool {
	configuredIP := len(p.AllowFrom) > 0
	configuredTSIG := p.RequireTSIG || len(p.AllowTSIGKeys) > 0
	if !configuredIP && !configuredTSIG {
		return false
	}
	if configuredIP && !prefixesContain(p.AllowFrom, remote) {
		return false
	}
	if configuredTSIG {
		if tsig == nil || !tsig.Verified {
			return false
		}
		if len(p.AllowTSIGKeys) > 0 && !nameInList(p.AllowTSIGKeys, tsig.KeyName) {
			return false
		}
	}
	return true
}

func prefixesContain(prefixes []netip.Prefix, addr netip.Addr) bool {
	a := addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) || p.Contains(addr) {
			return true
		}
	}
	return false
}

func nameInList(list []string, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, n := range list {
		if strings.ToLower(strings.TrimSuffix(n, ".")) == name {
			return true
		}
	}
	return false
}
