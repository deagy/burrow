package seedlayer

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrQKDFetchUnverified is the named refusal for a fetch attempted before the
// client's flight-3 signature has verified.
//
// Fetch-after-verification is the security property of the one-key model, not
// an optimization: a client that can forge a key ID but not a signature must
// not be able to make the server spend KME requests. The refusal names the
// cause and returns before the KME is contacted, so a corrupted signature costs
// zero fetches.
var ErrQKDFetchUnverified = errors.New("seedlayer: qkd fetch requires a verified client signature")

const (
	// DefaultQKD poll interval between polls of the key management entity. The
	// number is the owner's ruling of 2026-12-09 and is conf-bounded by
	// the caller; the seed layer states it as the documented default the KME
	// client and the conf surface adopt.
	DefaultQKDPollInterval = 250 * time.Millisecond
	// DefaultQKD fetch deadline for a single fetch from the key management
	// entity. The number is the owner's ruling of 2026-12-09 and is
	// conf-bounded by the caller; QKDConfig.Timeout bounds each fetch against
	// it.
	DefaultQKDFetchDeadline = 2 * time.Second
)

// sessionQKDInfo is the HKDF domain-separation label of the v4 session
// derivation with a QKD-sourced key. The contract's §5 append fixes it: the
// approved secret stays first, as SP 800-56C requires.
const sessionQKDInfo = "burrow:session:v4:qkd"

// QKDSeedVerified is the fetch-after-verification orchestration entry of the
// one-key model (contract §3.6): the client mints one key and presents its ID
// in flight 3 under its own signature, and the server fetches that ID only
// after the signature verifies.
//
// clientSigVerified is the verdict on the client's flight-3 signature. When it
// is false the fetch is refused with ErrQKDFetchUnverified and the KME is never
// contacted: zero fetches on a corrupted signature is the security property,
// not a performance choice. When it is true, the key ID is consumed in the
// daemon's store before the fetch (a replayed ID is refused with ErrConsumedID,
// also before the KME is contacted), and the fetch runs through Session.QKDSeed
// with its per-session single-use guard on top.
//
// The store is required: a nil store is a caller error, not a silent global,
// because without it the daemon-scoped consumed-ID guard — and with it the
// replay defence — is absent. The fetch fails closed: a store refusal, a KME
// error, or short key material all return an error and no seed, and there is no
// silent fallback to another source. A nil session is a caller error: create
// one with NewSession.
func (s *Session) QKDSeedVerified(ctx context.Context, cfg QKDConfig, kme KME, store *ConsumedIDStore, clientSigVerified bool) (*Seed, error) {
	if !clientSigVerified {
		// Zero fetches: the refusal names the cause before any network work.
		return nil, ErrQKDFetchUnverified
	}
	if err := checkEndpoint(cfg); err != nil {
		return nil, err
	}
	if cfg.KeyID == "" {
		return nil, fmt.Errorf("seedlayer: qkd key id must not be empty")
	}
	if store == nil {
		return nil, fmt.Errorf("seedlayer: qkd fetch requires a consumed-id store; create one with NewConsumedIDStore")
	}
	if isNilKME(kme) {
		return nil, fmt.Errorf("seedlayer: qkd key management entity client must not be nil")
	}
	if s == nil {
		return nil, fmt.Errorf("seedlayer: qkd fetch requires a session; create one with NewSession")
	}
	// Consume before the fetch, mirroring the fail-closed claim semantics of
	// Session.QKDSeed: a refused or failed fetch does not hand the same key ID
	// out twice.
	if err := store.Consume(cfg.KeyID); err != nil {
		return nil, err
	}
	return s.QKDSeed(ctx, cfg, kme)
}

// MixSessionSeed derives the v4 session seed of a QKD-sourced session through
// the contract §5 shape: the QKD key is mixed LAST, after the suite's own
// contributions (kemSS, and xSS for suite 0x02), through the single shared HKDF
// helper with the §5 label, SHA-384 fixed, and a nil salt.
//
//   - ikm = kemSS ‖ xSS ‖ qkdKey, label "burrow:session:v4:qkd".
//   - The 32-byte law is unchanged: key material shorter than SeedLen is
//     rejected with ErrShortMaterial; longer material is normalized down to
//     SeedLen with the shared helper before it is appended.
//   - xSS is empty for suite 0x01, which carries no X25519 contribution.
//
// The approved secret stays first, as SP 800-56C requires: removing the QKD
// input must change every derived key, and the QKD key never appears alone in a
// derived value. This is the session-path mixing; HybridSeed is not on this
// path (it puts the non-KEM secret first and labels with the seed-layer label).
func MixSessionSeed(kemSS, xSS, qkdKey []byte) ([]byte, error) {
	if len(qkdKey) < SeedLen {
		return nil, ErrShortMaterial
	}
	qkd := qkdKey
	if len(qkdKey) > SeedLen {
		var err error
		qkd, err = deriveSeedBytes(qkdKey, HashSHA384)
		if err != nil {
			return nil, err
		}
	}
	ikm := make([]byte, 0, len(kemSS)+len(xSS)+SeedLen)
	ikm = append(ikm, kemSS...)
	ikm = append(ikm, xSS...)
	ikm = append(ikm, qkd...)
	return deriveBytes(HashSHA384, ikm, sessionQKDInfo)
}
