package authzone

import (
	"testing"

	"github.com/sischkg/dnsmsg"
)

// referenceKeyTag is the RFC 4034 Appendix B key tag over DNSKEY RDATA.
func referenceKeyTag(rdata []byte) uint16 {
	var ac uint32
	for i, b := range rdata {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += (ac >> 16) & 0xFFFF
	return uint16(ac & 0xFFFF)
}

func TestKeyTagMatchesReference(t *testing.T) {
	z, err := New("example.com.", 3600).
		SOA("ns1.example.com.", "hostmaster.example.com.", 1).
		A("www.example.com.", "192.0.2.80").
		SignNSEC()
	if err != nil {
		t.Fatal(err)
	}
	dnskey := z.dnskey.ToDNSKEY()
	w := new(dnsmsg.WireFormat)
	dnskey.AppendWireFormat(w, dnsmsg.NewNameCompressionDB())
	ref := referenceKeyTag(*w)

	libTag, err := z.dnskey.KeyTag()
	if err != nil {
		t.Fatal(err)
	}

	// The RRSIG the zone serves must advertise the same key tag.
	sigs := z.rrsigFor("example.com.", dnsmsg.TYPE_DNSKEY)
	if len(sigs) == 0 {
		t.Fatal("no DNSKEY RRSIG")
	}
	sigTag := sigs[0].RData.(dnsmsg.RecordRRSIG).KeyTag

	t.Logf("reference=%d library=%d rrsig=%d", ref, libTag, sigTag)
	if ref != libTag {
		t.Errorf("key tag mismatch: RFC4034 reference=%d, dnsmsg KeyTag=%d", ref, libTag)
	}
	if sigTag != libTag {
		t.Errorf("RRSIG key tag %d != DNSKEY key tag %d", sigTag, libTag)
	}
}
