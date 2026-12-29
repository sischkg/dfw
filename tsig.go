package dfw

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/sischkg/dnsmsg"
)

// TSIGKeyStore holds the set of TSIG keys a server knows, keyed by key name
// (case-insensitively). It is safe for concurrent use.
type TSIGKeyStore struct {
	mu   sync.RWMutex
	keys map[string]dnsmsg.TSIGKey
}

// NewTSIGKeyStore returns an empty key store.
func NewTSIGKeyStore() *TSIGKeyStore {
	return &TSIGKeyStore{keys: make(map[string]dnsmsg.TSIGKey)}
}

// Add stores key under its name.
func (s *TSIGKeyStore) Add(key dnsmsg.TSIGKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = make(map[string]dnsmsg.TSIGKey)
	}
	s.keys[nameKey(key.Name)] = key
}

// AddFromString parses and stores a key given its name, algorithm name and
// base64 secret (the dnsmsg.NewTSIGKeyFromString form).
func (s *TSIGKeyStore) AddFromString(name, algorithm, secret string) error {
	key, err := dnsmsg.NewTSIGKeyFromString(name, algorithm, secret)
	if err != nil {
		return fmt.Errorf("dfw: invalid TSIG key %q: %w", name, err)
	}
	s.Add(key)
	return nil
}

// lookup returns the key with the given name.
func (s *TSIGKeyStore) lookup(name dnsmsg.DomainName) (dnsmsg.TSIGKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[nameKey(name)]
	return k, ok
}

func nameKey(n dnsmsg.DomainName) string {
	return strings.ToLower(n.String())
}

// findTSIG returns the TSIG record of a message's additional section, or false
// when there is none.
func findTSIG(msg *dnsmsg.Message) (dnsmsg.ResourceRecord, dnsmsg.RecordTSIG, bool) {
	for _, rr := range msg.AdditionalSection {
		if rr.Type == dnsmsg.TYPE_TSIG {
			if rec, ok := rr.RData.(dnsmsg.RecordTSIG); ok {
				return rr, rec, true
			}
		}
	}
	return dnsmsg.ResourceRecord{}, dnsmsg.RecordTSIG{}, false
}

// verifyRequest verifies a TSIG signature on a received query. It returns nil
// when the query carried no TSIG. When it carried one, the returned result
// reports whether it verified and, if not, the TSIG error to answer with.
func (s *TSIGKeyStore) verifyRequest(msg *dnsmsg.Message, raw dnsmsg.WireFormat) *TSIGResult {
	rr, rec, ok := findTSIG(msg)
	if !ok {
		return nil
	}
	res := &TSIGResult{
		KeyName:   rr.Name.String(),
		Algorithm: rec.Algorithm.String(),
	}
	key, found := s.lookup(rr.Name)
	if !found {
		res.Error = dnsmsg.TSIGErrorBadKey
		return res
	}
	if err := dnsmsg.VerifyTSIG(raw, key, &dnsmsg.TSIGVerifyOptions{}); err != nil {
		var ve *dnsmsg.TSIGVerifyError
		if errors.As(err, &ve) && ve.TSIGError != dnsmsg.TSIGErrorNoError {
			res.Error = ve.TSIGError
		} else {
			res.Error = dnsmsg.TSIGErrorBadSig
		}
		return res
	}
	res.Verified = true
	res.Error = dnsmsg.TSIGErrorNoError
	res.requestMAC = rec.MAC
	k := key
	res.key = &k
	return res
}

// signResponse signs msg (which must already have correct section counts) with
// the key the request verified against, appends the TSIG record and bumps
// ARCOUNT. It is a no-op returning nil when the request was not TSIG-verified.
//
// prefixMAC is the MAC prepended to the digest: the request MAC for a
// standalone response or the first envelope of a multi-message (AXFR) answer,
// or the MAC of the preceding envelope for a later one. timersOnly selects the
// reduced TSIG-variable digest RFC 8945 Section 5.3.1 requires for the second
// and later envelopes of a multi-message answer.
func signResponse(msg *dnsmsg.Message, tr *TSIGResult, prefixMAC []byte, timersOnly bool) error {
	if tr == nil || !tr.Verified || tr.key == nil {
		return nil
	}
	rr, err := msg.SignTSIG(*tr.key, &dnsmsg.TSIGOptions{RequestMAC: prefixMAC, TimersOnly: timersOnly})
	if err != nil {
		return fmt.Errorf("dfw: TSIG signing failed: %w", err)
	}
	msg.AdditionalSection = append(msg.AdditionalSection, rr)
	msg.ARCOUNT++
	return nil
}

// unsignedTSIGError appends an unsigned TSIG record reporting tr.Error (used
// for BADKEY/BADSIG/BADTIME responses to a signed query that did not verify).
func unsignedTSIGError(msg *dnsmsg.Message, tr *TSIGResult, originalID uint16) error {
	alg, err := dnsmsg.NewTSIGAlgorithm(tr.Algorithm)
	if err != nil {
		return fmt.Errorf("dfw: unknown TSIG algorithm %q: %w", tr.Algorithm, err)
	}
	keyName, err := dnsmsg.NewDomainNameFromString(tr.KeyName)
	if err != nil {
		return fmt.Errorf("dfw: invalid TSIG key name %q: %w", tr.KeyName, err)
	}
	rr, err := dnsmsg.NewUnsignedTSIGResponse(keyName, alg, originalID, &dnsmsg.TSIGOptions{Error: tr.Error})
	if err != nil {
		return fmt.Errorf("dfw: cannot build TSIG error response: %w", err)
	}
	msg.AdditionalSection = append(msg.AdditionalSection, rr)
	msg.ARCOUNT++
	return nil
}
