package dfw

import "github.com/sischkg/dnsmsg"

// DNS type numbers that dnsmsg does not define as named constants but that DFW
// needs when inspecting queries.
const (
	typeAXFR dnsmsg.ResourceType = 252 // AXFR (RFC 5936)
	typeANY  dnsmsg.ResourceType = 255 // * / ANY (RFC 1035)
)

// qtypeName returns the mnemonic for a QTYPE for use as a metrics label, or
// "UNKNOWN" for a type dnsmsg does not name. Bounding unknown types to a
// single label keeps metric cardinality finite (see docs/api-design.md §11).
func qtypeName(t dnsmsg.ResourceType) string {
	switch t {
	case typeAXFR:
		return "AXFR"
	case typeANY:
		return "ANY"
	}
	s := t.String()
	// dnsmsg's String renders unknown types as a numeric form; treat anything
	// that is not a bare mnemonic as unknown.
	if s == "" || looksNumeric(s) {
		return "UNKNOWN"
	}
	return s
}

// rcodeName returns the mnemonic for a 4-bit header RCODE for use as a metrics
// label, or "UNKNOWN" for an unassigned code.
func rcodeName(rcode uint8) string {
	switch rcode {
	case dnsmsg.RCodeNoError:
		return "NOERROR"
	case dnsmsg.RCodeFormatError:
		return "FORMERR"
	case dnsmsg.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmsg.RCodeNameError:
		return "NXDOMAIN"
	case dnsmsg.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmsg.RCodeRefused:
		return "REFUSED"
	case dnsmsg.RCodeYXDomain:
		return "YXDOMAIN"
	case dnsmsg.RCodeYXRRSet:
		return "YXRRSET"
	case dnsmsg.RCodeNXRRSet:
		return "NXRRSET"
	case dnsmsg.RCodeNotAuth:
		return "NOTAUTH"
	case dnsmsg.RCodeNotZone:
		return "NOTZONE"
	default:
		return "UNKNOWN"
	}
}

func looksNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			// Common numeric renderings are "TYPE1234"; treat those as unknown.
			if len(s) >= 4 && s[:4] == "TYPE" {
				return true
			}
			return false
		}
	}
	return true
}
