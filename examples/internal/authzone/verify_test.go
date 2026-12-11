package authzone

import (
	"testing"
	"time"

	"github.com/sischkg/dnsmsg"
)

// TestSignedZoneVerifies builds a signed zone and checks that the RRSIGs it
// serves verify against the published DNSKEY using the library's own verifier.
func TestSignedZoneVerifies(t *testing.T) {
	for _, tc := range []struct {
		name string
		sign func(*Zone) (*Zone, error)
	}{
		{"NSEC", func(z *Zone) (*Zone, error) { return z.SignNSEC() }},
		{"NSEC3", func(z *Zone) (*Zone, error) { return z.SignNSEC3(0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z, err := tc.sign(New("example.com.", 3600).
				SOA("ns1.example.com.", "hostmaster.example.com.", 1).
				NS("example.com.", "ns1.example.com.").
				A("www.example.com.", "192.0.2.80"))
			if err != nil {
				t.Fatal(err)
			}
			dnskey := z.dnskey.ToDNSKEY()
			now := time.Now()

			// Verify the A RRset and the DNSKEY RRset self-signature.
			checks := []struct {
				owner string
				typ   dnsmsg.ResourceType
			}{
				{"www.example.com.", dnsmsg.TYPE_A},
				{"example.com.", dnsmsg.TYPE_DNSKEY},
				{"example.com.", dnsmsg.TYPE_SOA},
			}
			for _, c := range checks {
				recs := z.index[c.owner][c.typ]
				if len(recs) == 0 {
					t.Fatalf("%s %d: no records", c.owner, c.typ)
				}
				rs := dnsmsg.NewRRSet(recs[0].Name, recs[0].Class, recs[0].Type, recs[0].TTL)
				for _, rr := range recs {
					rs.RData = append(rs.RData, rr.RData)
				}
				sigs := z.rrsigFor(c.owner, c.typ)
				if len(sigs) == 0 {
					t.Fatalf("%s %d: no RRSIG", c.owner, c.typ)
				}
				sig := sigs[0].RData.(dnsmsg.RecordRRSIG)
				if err := dnsmsg.VerifyRRSetWithDNSKEY(&rs, &sig, &dnskey, now); err != nil {
					t.Errorf("%s %d: RRSIG does not verify: %v", c.owner, c.typ, err)
				}
			}
		})
	}
}
