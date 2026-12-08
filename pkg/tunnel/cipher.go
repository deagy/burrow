// Package tunnel is a small point-to-point stream tunnel with a pluggable
// encryption policy. A policy is any Cipher: a self-delimiting transform that
// encrypts and decrypts payload frames. The ciphertext Encrypt returns already
// carries everything Decrypt needs (for "aesgcm", its per-frame nonce and tag),
// so framing sizes reads on len(ct), not len(pt). The standard policies are
// "plain" (identity), "otp" (a continuous one-time-pad keystream derived from
// expand.Keystream), and "aesgcm" (AES-256-GCM with a random per-frame nonce
// and per-direction keys).
//
// The DATA/EOF opcode lives in the clear (one byte after the length prefix), so
// an on-path attacker can flip it: a DATA→EOF flip ends the stream early, and a
// full header rewrite with the body dropped converts a detected truncation into
// a clean io.EOF that io.Copy reports as success. Under aesgcm the 9-byte header
// is authenticated as GCM additional data, and the EOF frame carries an
// authenticated empty plaintext, so a forged EOF is rejected. The aesgcm data
// keys are per-direction, so a frame reflected back at the side that sent it —
// byte-identical to traffic the peer really authenticated — is rejected there
// too.
package tunnel

import (
	"fmt"
	"sort"
	"sync"
)

// Cipher is a pluggable encryption policy. Encrypt and Decrypt are the
// operations framing needs; a cipher may be stateful (otp advances a keystream)
// or stateless (plain, aesgcm), but it must return ciphertext of length
// len(pt)+Overhead() so framing can size the header on the actual ciphertext.
// The optional aad lets a policy authenticate header bytes that framing keeps
// in the clear (aesgcm authenticates the 9-byte frame header; plain/otp ignore
// it).
type Cipher interface {
	// Name reports the policy name (e.g. "plain", "otp", "aesgcm").
	Name() string
	// Encrypt turns plaintext into ciphertext. For expanding ciphers the
	// returned slice already contains the nonce and tag that
	// Decrypt needs to recover the plaintext.
	Encrypt(pt, aad []byte) ([]byte, error)
	// Decrypt turns ciphertext back into plaintext.
	Decrypt(ct, aad []byte) ([]byte, error)
	// Overhead reports how many bytes Encrypt adds beyond the plaintext: 0 for
	// plain/otp, nonce+tag for aesgcm. Framing rejects a cipher whose actual
	// ciphertext length disagrees with len(pt)+Overhead().
	Overhead() int
}

// Overheader is kept as a deprecated alias for callers that used the old
// optional interface; Cipher now requires Overhead.
type Overheader interface{ Overhead() int }

// ctor builds a session cipher from a shared seed.
type ctor func(seed []byte) (Cipher, error)

// roleCtor builds a session cipher from a seed with an explicit client/server
// role, for policies whose pads or keys are direction-specific.
type roleCtor func(seed []byte, isClient bool) (Cipher, error)

// Policy registers ciphers by name and builds a session cipher from a seed.
// The zero value is unusable; call NewPolicy.
type Policy struct {
	mu        sync.RWMutex
	ctors     map[string]ctor
	roleCtors map[string]roleCtor
}

// NewPolicy returns a policy with the built-in "plain", "otp", and "aesgcm"
// ciphers registered.
func NewPolicy() *Policy {
	p := &Policy{ctors: map[string]ctor{}, roleCtors: map[string]roleCtor{}}
	// Register only fails on a duplicate or empty name; these are package
	// constants registered once into a fresh map, so no error is possible.
	_ = p.Register("plain", NewPlain)
	_ = p.Register("otp", NewOTP)
	_ = p.Register("aesgcm", NewAESGCM)
	// "otp" and "aesgcm" also have role-aware constructors so MakeFor can
	// select the client/server pad or key direction; Make still uses the
	// one-argument fallback (client role) for both.
	_ = p.RegisterRole("otp", NewOTPWithRole)
	_ = p.RegisterRole("aesgcm", NewAESGCMWithRole)
	return p
}

// Register adds or replaces a cipher constructor under name. name must be
// non-empty and fit the handshake's 8-byte length field.
func (p *Policy) Register(name string, c ctor) error {
	if name == "" {
		return fmt.Errorf("tunnel: name must not be empty")
	}
	if len(name) > nameField {
		return fmt.Errorf("tunnel: name %q exceeds %d bytes", name, nameField)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctors == nil {
		p.ctors = map[string]ctor{}
	}
	p.ctors[name] = c
	return nil
}

// RegisterRole adds or replaces a role-aware cipher constructor under name.
// MakeFor prefers roleCtors; Make still uses ctors. name must be non-empty and
// fit the handshake's 8-byte length field.
func (p *Policy) RegisterRole(name string, c roleCtor) error {
	if name == "" {
		return fmt.Errorf("tunnel: name must not be empty")
	}
	if len(name) > nameField {
		return fmt.Errorf("tunnel: name %q exceeds %d bytes", name, nameField)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.roleCtors == nil {
		p.roleCtors = map[string]roleCtor{}
	}
	p.roleCtors[name] = c
	return nil
}

// Make builds the session cipher for name from seed. An empty seed is an error
// for ciphers that need one (e.g. "otp"); "plain" ignores it. It is the
// client/default convenience path.
func (p *Policy) Make(name string, seed []byte) (Cipher, error) {
	p.mu.RLock()
	ctor := p.ctors[name]
	p.mu.RUnlock()
	if ctor == nil {
		return nil, fmt.Errorf("tunnel: unknown policy %q", name)
	}
	return ctor(seed)
}

// MakeFor builds the session cipher for name from seed with an explicit role.
// For "otp" the pad directions and for "aesgcm" the key directions depend on
// the role, so it calls NewOTPWithRole/NewAESGCMWithRole(seed, isClient);
// every other policy delegates to Make.
func (p *Policy) MakeFor(name string, seed []byte, isClient bool) (Cipher, error) {
	p.mu.RLock()
	role := p.roleCtors[name]
	ctor := p.ctors[name]
	p.mu.RUnlock()
	if role != nil {
		return role(seed, isClient)
	}
	if ctor == nil {
		return nil, fmt.Errorf("tunnel: unknown policy %q", name)
	}
	return ctor(seed)
}

// lookupFor resolves the constructor MakeFor would use for name and role,
// WITHOUT building a cipher. A Conn captures the result at construction and
// rebuilds every later key epoch through that snapshot, so replacing the
// constructor under the name afterwards (Register allows it) cannot change
// what a live session rotates to.
func (p *Policy) lookupFor(name string, isClient bool) (roleCtor, error) {
	p.mu.RLock()
	role := p.roleCtors[name]
	ctor := p.ctors[name]
	p.mu.RUnlock()
	if role != nil {
		return role, nil
	}
	if ctor == nil {
		return nil, fmt.Errorf("tunnel: unknown policy %q", name)
	}
	return func(seed []byte, _ bool) (Cipher, error) { return ctor(seed) }, nil
}

// builtInPolicyCipher reports whether cipher is one of the policies this
// package's own constructors build ("plain", "otp", "aesgcm"). The low-level
// NewConn wraps whatever cipher its caller supplied, so a caller can hand a
// Conn a cipher that ADVERTISES a built-in name while being its own type.
// The type identity is what separates a genuine built-in — safe to rebuild
// through the registry, same implementation, new derivation — from a
// caller-supplied cipher whose name merely collides: rebuilding that one
// through its name would silently substitute the built-in for the caller's
// implementation, so the rebuild paths refuse it instead.
func builtInPolicyCipher(cipher Cipher) bool {
	switch cipher.(type) {
	case *aesGCMCipher, *otpCipher, *plainCipher:
		return true
	}
	return false
}

// Names reports the registered policy names, sorted.
func (p *Policy) Names() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	names := make([]string, 0, len(p.ctors)+len(p.roleCtors))
	seen := make(map[string]bool)
	for name := range p.ctors {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for name := range p.roleCtors {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	// deterministic order for callers/tests
	sort.Strings(names)
	return names
}
