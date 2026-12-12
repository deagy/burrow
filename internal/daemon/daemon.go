// Package daemon provides the session registry used by burrow's long-running
// serve mode.
//
// The registry tracks the sessions a daemon is serving: which client is
// connected, which policy it is on, and whether the session is still active or
// draining for shutdown. It does not carry identity, packet forwarding, or
// rekey: those are later milestones, and the registry stays a plain,
// concurrency-safe bookkeeping structure.
//
// Every method is safe for concurrent use.
package daemon

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// State is the lifecycle state of a session.
type State string

const (
	// StateActive marks a session that is serving traffic.
	StateActive State = "active"
	// StateDraining marks a session that is finishing up during shutdown.
	StateDraining State = "draining"
)

// ErrMaxClients is returned by Add when the registry already holds maxClients
// sessions. The registry fails closed: a rejected session is never admitted.
var ErrMaxClients = errors.New("daemon: client cap reached")

// Session describes one accepted client session.
//
// The registry stores a copy of the session and hands copies back, so the
// fields of a registered session cannot be mutated concurrently through the
// registry.
type Session struct {
	ID         string
	RemoteAddr string
	Policy     string
	// ClientID is the authenticated client identity. It is empty for legacy v1
	// sessions, which authenticate only by knowing the seed.
	ClientID string
	// AuthMethod names how the session was authenticated. It is empty for v1,
	// "mlkem-1024" for suite 0x01 sessions, and "mlkem-1024+x25519" for suite
	// 0x02 sessions, whose exchange joined both shared inputs in the seed.
	AuthMethod string
	StartedAt  time.Time
	State      State
	// KemFingerprint is the SHA-384 hex fingerprint of the server's ephemeral
	// KEM public key for this session (the startup line's fingerprint=). Empty
	// for legacy v1 sessions.
	KemFingerprint string
	// ServerIdentityFingerprint is the SHA-384 hex fingerprint of the server's
	// own identity bundle. Empty for legacy v1 sessions.
	ServerIdentityFingerprint string
	// ClientIdentityFingerprint is the SHA-384 hex fingerprint of the client's
	// identity bundle from the key ring. Empty for legacy v1 sessions and for
	// clients whose identity the server cannot read.
	ClientIdentityFingerprint string
	// Suite names the negotiated cipher suite as "0xNN". Empty for legacy v1
	// sessions.
	Suite string
	// SigAlg names the signature algorithm pair of the identity bundles
	// ("ml-dsa-87+ed25519"). Empty for legacy v1 sessions.
	SigAlg string
	// Pinned reports what the server observed about the client's pin: true
	// when the client's hello asked for the identity presentation to be
	// omitted (a full-bundle pin). The server cannot observe whether the
	// client verified anything, so an element-pin or fingerprint-pin client
	// reports false here even though it holds a pin; disclosure, not
	// enforcement. Empty (false) for legacy v1 sessions.
	Pinned bool
	// HandshakeBytes is the total number of bytes both ends moved during the
	// authentication exchange, observed on this end. Zero for legacy v1
	// sessions.
	HandshakeBytes int
	// X25519Ephemeral is the SHA-384 hex fingerprint of the daemon's own
	// ephemeral X25519 public value for this session — the local half of the
	// suite 0x02 hedge (contract §4). Empty for suite 0x01, whose exchange
	// carries no X25519 member, and for legacy v1 sessions.
	X25519Ephemeral string
}

// Registry tracks the live sessions of a daemon. The zero value is not
// usable; build one with NewRegistry.
type Registry struct {
	mu         sync.Mutex
	sessions   map[string]*Session
	maxClients int
}

// NewRegistry returns an empty registry that admits at most maxClients
// sessions. A maxClients of zero or less means the registry is unlimited.
func NewRegistry(maxClients int) *Registry {
	return &Registry{
		sessions:   make(map[string]*Session),
		maxClients: maxClients,
	}
}

// Add registers a session.
//
// It fails when the registry already holds maxClients sessions (ErrMaxClients),
// when the session is nil, when the session has no ID, or when a session with
// the same ID is already registered. A session with an empty State is stored
// as StateActive.
//
// The registry keeps a copy of the session, so later changes to the caller's
// struct do not affect the registry.
func (r *Registry) Add(s *Session) error {
	if s == nil {
		return errors.New("daemon: session must not be nil")
	}
	if s.ID == "" {
		return errors.New("daemon: session ID must not be empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Fail closed: the cap is checked before the session is admitted, so a
	// rejected session never occupies a slot.
	if r.maxClients > 0 && len(r.sessions) >= r.maxClients {
		return fmt.Errorf("%w (%d)", ErrMaxClients, r.maxClients)
	}
	if _, exists := r.sessions[s.ID]; exists {
		return fmt.Errorf("daemon: session %q is already registered", s.ID)
	}

	stored := *s
	if stored.State == "" {
		stored.State = StateActive
	}
	r.sessions[s.ID] = &stored
	return nil
}

// Remove drops the session with the given ID. It is idempotent: removing an
// unknown or already removed session does nothing.
func (r *Registry) Remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sessions, id)
}

// Get returns a copy of the session with the given ID. The second result
// reports whether the session is registered.
func (r *Registry) Get(id string) (*Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return nil, false
	}
	copied := *s
	return &copied, true
}

// Count returns the number of registered sessions, in any state. Draining
// sessions still hold their slot until they are removed.
func (r *Registry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// SetDraining marks every active session StateDraining, for a graceful
// shutdown. Sessions already draining are left alone, and sessions registered
// after the call keep the state they were added with.
func (r *Registry) SetDraining() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.State == StateActive {
			s.State = StateDraining
		}
	}
}
