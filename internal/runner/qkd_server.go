package runner

// qkd_server.go holds the daemon's QKD server posture: the options the
// composition layer hands to ServeDaemonAuth, the startup validation that
// turns a malformed posture into a named startup refusal, the daemon-scoped
// seed-layer units (the single-use session and the file-backed consumed-ID
// store), and the fetch hook auth.ServerEstablish runs after the client's
// flight-3 signature verifies.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/seedlayer"
)

// QKDServerOptions is the daemon's QKD server posture, set by the composition
// layer from the QKD conf/flags surface; nothing here parses configuration.
// Nil options are the off posture: no QKD demand is served and a demanding
// hello is refused by name at admission, exactly as before this surface.
type QKDServerOptions struct {
	// Endpoint names the key management entity the daemon fetches demanded
	// keys from. It is the validation endpoint of the seed layer's own gate:
	// a cleartext http:// endpoint is refused unless InsecureHTTP says the
	// deployment accepts it. The transport itself is supplied by KME.
	Endpoint string

	// InsecureHTTP allows a cleartext http:// endpoint named in Endpoint.
	// Without it, a cleartext endpoint is refused by the seed layer's gate:
	// the QKD key transport is meant to be mutual TLS, and the flag has to
	// say so on purpose.
	InsecureHTTP bool

	// FailMode is the operator's failure answer for the QKD source, carried
	// through from the conf surface. On the server side it is inert: a fetch
	// failure refuses the session under BOTH answers, because the client holds
	// the key material from its own source and a server that derives without
	// it would open a divergent session the tunnel handshake must kill. The
	// degrade answer only changes the CLIENT-side preflight (a missing or
	// unreadable key file drops the demand instead of refusing the dial).
	FailMode string

	// FetchDeadline bounds a single fetch from the key management entity.
	// Zero selects the seed layer's documented default (the owner's ruling of
	// 2026-12-09); the conf surface bounds it further at load time.
	FetchDeadline time.Duration

	// PollInterval is the interval between polls of the key management
	// entity. It is carried through from the conf surface, but the live path
	// fetches on demand: no poll loop ships here yet (a remaining seam).
	PollInterval time.Duration

	// ConsumedIDFile is the backing file of the daemon-scoped consumed-ID
	// store: key IDs the daemon has already consumed persist across a restart,
	// so a replayed ID is refused by name before the KME is contacted instead
	// of reopening a replay window. Required: a store without a backing file
	// is a malformed posture and a named startup refusal.
	ConsumedIDFile string

	// Capacity bounds the consumed-ID store (zero or below selects the seed
	// layer's default bound; past the bound the oldest entry is evicted — the
	// stated FIFO trade).
	Capacity int

	// KME is the adapter that fetches key material by ID from the key
	// management entity. Required: a posture without an adapter cannot serve a
	// demanded key and is a named startup refusal.
	KME seedlayer.KME

	// Source names the configured QKD source the composition layer resolved
	// (the off|file|api|channel vocabulary of the conf surface). It is what the
	// status document reports as the daemon's qkd_channel: the field is only
	// absent when the posture itself is off. Required: a posture without a
	// named source would render an absent channel on a live QKD daemon, which
	// is a malformed posture and a named startup refusal.
	Source string
}

// validate refuses a malformed posture by name before anything binds. It is
// called once, at daemon startup, so every session the daemon serves runs
// against a posture this build can honor.
func (o *QKDServerOptions) validate() error {
	if o == nil {
		return nil
	}
	if o.KME == nil {
		return errors.New("burrow: QKD server options require a KME adapter")
	}
	if o.ConsumedIDFile == "" {
		return errors.New("burrow: QKD server options require a consumed-id backing file")
	}
	if o.FailMode != "" && o.FailMode != conf.QKDFailClosed && o.FailMode != conf.QKDFailDegrade {
		return fmt.Errorf("burrow: QKD FailMode %q is not one of %s|%s", o.FailMode, conf.QKDFailClosed, conf.QKDFailDegrade)
	}
	if o.Source == "" {
		return errors.New("burrow: QKD server options require a named source")
	}
	return nil
}

// newQKDFetch builds the fetch hook the daemon hands to auth.ServerEstablish.
// The hook runs ONLY after the client's flight-3 signature verifies (pkg/auth
// calls it at that point and nowhere earlier), so a client that can forge a
// key ID but not a signature costs zero KME requests. Each fetch goes through
// the seed layer's verified orchestration: the consumed-ID store refuses an
// already-consumed ID BEFORE the KME is contacted, the daemon-scoped session
// claims the ID once, and the fetched material is derived to the session seed
// width. The hook returns exactly the 32-byte seed material pkg/auth mixes
// LAST into the session seed.
func newQKDFetch(opts *QKDServerOptions, session *seedlayer.Session, store *seedlayer.ConsumedIDStore) func(ctx context.Context, keyID string) ([]byte, error) {
	deadline := opts.FetchDeadline
	if deadline == 0 {
		deadline = seedlayer.DefaultQKDFetchDeadline
	}
	return func(ctx context.Context, keyID string) ([]byte, error) {
		cfg := seedlayer.QKDConfig{
			KMEURL:       opts.Endpoint,
			InsecureHTTP: opts.InsecureHTTP,
			KeyID:        keyID,
			Timeout:      deadline,
		}
		// clientSigVerified is true by construction: pkg/auth calls this hook
		// only after the client signature verifies, and never before.
		seed, err := session.QKDSeedVerified(ctx, cfg, opts.KME, store, true)
		if err != nil {
			return nil, err
		}
		return seed.Bytes, nil
	}
}
