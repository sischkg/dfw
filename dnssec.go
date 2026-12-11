package dfw

import (
	"crypto"
	"fmt"
	"sync"
	"time"

	"github.com/sischkg/dnsmsg"
)

// RRSIG validity defaults for online signing (docs/api-design.md §8).
const (
	// DefaultRRSIGInceptionSkew is how far before "now" a generated RRSIG's
	// inception is set, to tolerate clock skew.
	DefaultRRSIGInceptionSkew = time.Hour
	// DefaultRRSIGValidity is how far after "now" a generated RRSIG expires.
	DefaultRRSIGValidity = 30 * 24 * time.Hour
)

// NSEC3Params are the NSEC3 parameters for generating NSEC3 responses or
// signing a zone with NSEC3. The zero value is the RFC 9276 recommendation:
// SHA-1, zero iterations, empty salt, opt-out off.
type NSEC3Params struct {
	// Hash is the NSEC3 hash algorithm. Zero means 1 (SHA-1), the only
	// currently defined value.
	Hash uint8
	// Iterations is the additional hash iteration count. Default 0 (RFC 9276).
	Iterations uint16
	// Salt is the hash salt. Default empty (RFC 9276).
	Salt []byte
	// OptOut sets the NSEC3 opt-out flag. Default false.
	OptOut bool
}

func (p NSEC3Params) hash() uint8 {
	if p.Hash == 0 {
		return 1
	}
	return p.Hash
}

func (p NSEC3Params) flags() uint8 {
	if p.OptOut {
		return 1
	}
	return 0
}

// DNSSECKeyStore holds the DNSSEC keys available for the signing helpers. It
// is safe for concurrent use.
type DNSSECKeyStore struct {
	mu      sync.RWMutex
	keys    []*dnsmsg.DNSSECKey
	signers map[*dnsmsg.DNSSECKey]crypto.Signer
	onSign  func()
}

// NewDNSSECKeyStore returns an empty key store.
func NewDNSSECKeyStore() *DNSSECKeyStore {
	return &DNSSECKeyStore{signers: make(map[*dnsmsg.DNSSECKey]crypto.Signer)}
}

// AddKeyPair reads a dnssec-keygen key pair by base name (for example
// "Kexample.com.+013+12345", with .key and .private alongside) and stores it.
func (s *DNSSECKeyStore) AddKeyPair(baseName string) (*dnsmsg.DNSSECKey, error) {
	key, err := dnsmsg.ReadDNSSECKeyPair(baseName)
	if err != nil {
		return nil, fmt.Errorf("dfw: cannot read DNSSEC key pair %q: %w", baseName, err)
	}
	s.add(key)
	return key, nil
}

// AddKeyFiles reads a DNSSEC key from explicit .key and .private file paths and
// stores it.
func (s *DNSSECKeyStore) AddKeyFiles(keyFile, privateFile string) (*dnsmsg.DNSSECKey, error) {
	key, err := dnsmsg.ReadDNSSECKeyFiles(keyFile, privateFile)
	if err != nil {
		return nil, fmt.Errorf("dfw: cannot read DNSSEC key files %q/%q: %w", keyFile, privateFile, err)
	}
	s.add(key)
	return key, nil
}

// AddKey stores a DNSSEC key that was constructed in memory rather than read
// from files (for example a key generated at runtime). The key must carry the
// private material its algorithm needs for signing.
func (s *DNSSECKeyStore) AddKey(key *dnsmsg.DNSSECKey) { s.add(key) }

func (s *DNSSECKeyStore) add(key *dnsmsg.DNSSECKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signers == nil {
		s.signers = make(map[*dnsmsg.DNSSECKey]crypto.Signer)
	}
	s.keys = append(s.keys, key)
}

// Keys returns all loaded keys.
func (s *DNSSECKeyStore) Keys() []*dnsmsg.DNSSECKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]*dnsmsg.DNSSECKey(nil), s.keys...)
}

// KSKs returns the loaded keys with the Secure Entry Point bit set (flags 257),
// i.e. KSKs and CSKs.
func (s *DNSSECKeyStore) KSKs() []*dnsmsg.DNSSECKey { return s.filter(true) }

// ZSKs returns the loaded keys without the Secure Entry Point bit (flags 256).
func (s *DNSSECKeyStore) ZSKs() []*dnsmsg.DNSSECKey { return s.filter(false) }

func (s *DNSSECKeyStore) filter(sep bool) []*dnsmsg.DNSSECKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*dnsmsg.DNSSECKey
	for _, k := range s.keys {
		hasSEP := k.Flags&0x0001 != 0
		if hasSEP == sep {
			out = append(out, k)
		}
	}
	return out
}

func (s *DNSSECKeyStore) signerFor(key *dnsmsg.DNSSECKey) (crypto.Signer, uint16, error) {
	keyTag, err := key.KeyTag()
	if err != nil {
		return nil, 0, fmt.Errorf("dfw: cannot compute key tag: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signers == nil {
		s.signers = make(map[*dnsmsg.DNSSECKey]crypto.Signer)
	}
	if sg, ok := s.signers[key]; ok {
		return sg, keyTag, nil
	}
	sg, err := dnsmsg.NewDNSSECSigner(key)
	if err != nil {
		return nil, 0, fmt.Errorf("dfw: cannot build signer: %w", err)
	}
	s.signers[key] = sg
	return sg, keyTag, nil
}

func defaultValidity() (inception, expiration uint32) {
	now := time.Now()
	return uint32(now.Add(-DefaultRRSIGInceptionSkew).Unix()), uint32(now.Add(DefaultRRSIGValidity).Unix())
}

func (s *DNSSECKeyStore) signed() {
	if s.onSign != nil {
		s.onSign()
	}
}

// SignRRSet signs rs with key using the default RRSIG validity
// (now-1h .. now+30d) and returns the RRSIG. This performs online signing and
// can be called while generating a response.
func (s *DNSSECKeyStore) SignRRSet(rs *dnsmsg.RRSet, key *dnsmsg.DNSSECKey) (*dnsmsg.RecordRRSIG, error) {
	inception, expiration := defaultValidity()
	return s.SignRRSetValidity(rs, key, time.Unix(int64(inception), 0), time.Unix(int64(expiration), 0))
}

// SignRRSetValidity signs rs with key over the explicit inception/expiration
// window and returns the RRSIG.
func (s *DNSSECKeyStore) SignRRSetValidity(rs *dnsmsg.RRSet, key *dnsmsg.DNSSECKey, inception, expiration time.Time) (*dnsmsg.RecordRRSIG, error) {
	signer, keyTag, err := s.signerFor(key)
	if err != nil {
		return nil, err
	}
	rrsig, err := dnsmsg.SignRRSet(rs, signer, key.Algorithm, keyTag, key.Name, uint32(inception.Unix()), uint32(expiration.Unix()))
	if err != nil {
		return nil, fmt.Errorf("dfw: RRset signing failed: %w", err)
	}
	s.signed()
	return rrsig, nil
}

// SignZone signs every RRset of z (adding NSEC records) with key using the
// default validity and returns the records (RRSIGs and NSECs) to add.
func (s *DNSSECKeyStore) SignZone(z dnsmsg.Zone, key *dnsmsg.DNSSECKey) ([]dnsmsg.ResourceRecord, error) {
	signer, keyTag, err := s.signerFor(key)
	if err != nil {
		return nil, err
	}
	inception, expiration := defaultValidity()
	rrs, err := z.Sign(signer, key.Algorithm, keyTag, key.Name, inception, expiration)
	if err != nil {
		return nil, fmt.Errorf("dfw: zone signing failed: %w", err)
	}
	s.signed()
	return rrs, nil
}

// SignZoneNSEC3 signs every RRset of z (adding NSEC3 records) with key using
// the default validity and the given NSEC3 parameters.
func (s *DNSSECKeyStore) SignZoneNSEC3(z dnsmsg.Zone, key *dnsmsg.DNSSECKey, params NSEC3Params) ([]dnsmsg.ResourceRecord, error) {
	signer, keyTag, err := s.signerFor(key)
	if err != nil {
		return nil, err
	}
	inception, expiration := defaultValidity()
	rrs, err := z.SignNSEC3(signer, key.Algorithm, keyTag, key.Name, inception, expiration, params.hash(), params.flags(), params.Iterations, params.Salt)
	if err != nil {
		return nil, fmt.Errorf("dfw: zone NSEC3 signing failed: %w", err)
	}
	s.signed()
	return rrs, nil
}
