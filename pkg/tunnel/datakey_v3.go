package tunnel

// V3 data-key binding (owner ruling 2026-12-06, closing paladin M-1 from the
// 2026-12-05 deep review).
//
// The seed-only data keys of sessions built directly on a seed are a pure
// function of the session seed, so on a static seed (the CLI's --seed file
// path, which has no single-use rule) every such session derives the SAME key
// pair: frames recorded from one session splice
// into a later session on the same seed wherever their sequence positions
// coincide, and the otp policy degenerates into a two-time-pad across sessions.
// The v3 tunnel handshake already exchanges fresh 32-byte nonces from both
// sides; binding the data keys to them makes every session's key pair unique
// even when the seed never changes, so a frame authenticates only in the
// session that produced it and static-otp's pads no longer repeat across
// sessions.
//
// The exact derivation (pinned by TestV3DataKeyDerivationGoldens):
//
//	root  = HKDF-Extract(salt = clientNonce || serverNonce, IKM = seed)
//	        — HMAC-SHA256 with the concatenated nonces as the HMAC KEY and the
//	          session seed as the message (crypto/hkdf.Extract). The salt order
//	          is protocol: client nonce first.
//	K_c2s = expand.ExpandWithInfo(root, "tunnel:aesgcm:c2s", 32)
//	K_s2c = expand.ExpandWithInfo(root, "tunnel:aesgcm:s2c", 32)
//	P_c2s = expand keystream rooted at root, info "tunnel:otp:c2s"
//	P_s2c = expand keystream rooted at root, info "tunnel:otp:s2c"
//
// The per-direction infos are the existing v2 labels (minimal info churn, per
// the ruling), so direction separation and the separation from the handshake
// MAC key are inherited from the v2 construction; the v3 change is that the
// ROOT is no longer the raw seed but the nonce-salted extract of it. That
// also separates the data keys from every other derivation of the same seed —
// the v3 handshake MAC key (ExpandWithInfo(seed, "burrow:handshake:v3")) and,
// across the stack, auth's session-seed derivation (auth.go sessionInfoV3,
// rooted at the ML-KEM shared secret, a different input entirely).
//
// The binding applies when the tunnel handshake completes (v3 or v4 hello —
// they share this derivation). Sessions that never complete a handshake keep
// the byte-identical seed-only derivation, so the pre-handshake
// wire/golden freeze is untouched. The binding is untagged (no released
// version pins the old v3 data keys), so the change carries no compatibility
// cost.

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

// dataKeySaltV3 builds the HKDF-Extract salt in the protocol order: the
// client's handshake nonce first, then the server's. Swapping the order yields
// a different root, so the order is pinned by the derivation goldens.
func dataKeySaltV3(clientNonce, serverNonce []byte) []byte {
	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)
	return salt
}

// dataKeySeedV3 returns the 32-byte nonce-bound root the v3 data keys and pads
// expand from: HKDF-Extract with the handshake nonces (client first) as the
// HMAC key over the session seed. The salt buffer is erased before returning;
// the caller owns the returned root and must erase it after expansion.
func dataKeySeedV3(seed, clientNonce, serverNonce []byte) ([]byte, error) {
	salt := dataKeySaltV3(clientNonce, serverNonce)
	defer zeroize(salt)
	return hkdf.Extract(sha256.New, seed, salt)
}

// checkV3Nonces enforces the protocol nonce width for the exported v3
// constructors; the handshake always supplies exactly nonceSize bytes.
func checkV3Nonces(clientNonce, serverNonce []byte) error {
	if len(clientNonce) != nonceSize || len(serverNonce) != nonceSize {
		return fmt.Errorf("tunnel: v3 data-key binding needs %d-byte nonces, got client=%d server=%d",
			nonceSize, len(clientNonce), len(serverNonce))
	}
	return nil
}

// bindDataKeysV3 swaps the session's data cipher to the handshake-bound keys
// the moment a v3 key-confirmation exchange has SUCCEEDED (see the call sites
// in handshake.go): the epoch-0 cipher built at construction expands the
// nonce-salted root instead of the raw seed, under the session's own policy
// name, captured constructor, and role. It runs while the handshake still
// holds both direction locks (readMu and the send slot), so it observes the
// same ownership every cipher mutation requires, and no frame has been sealed
// or opened yet — the implicit sequence counters and the otp pads stay at zero
// on both ends across the swap, which is why no wire or rekey behavior
// changes.
//
// Two session shapes skip the binding, each for a stated reason:
//
//   - "plain" derives no keys from the seed (its handshake MAC is the fixed
//     all-zero key), so there is nothing to bind.
//   - A Conn built by the low-level NewConn around a caller-supplied cipher
//     that its policy registry does not know cannot be rebuilt from any
//     derivation, so it keeps the epoch-0 cipher its caller supplied.
//
// Both are symmetric per configuration (they follow from how the Conn was
// built, not from anything observed on the wire), which is why the handshake
// needs no wire signal for binding: two ends built the same way always agree.
// A custom third-party policy registered in the session's Policy IS bound: the
// constructor captured at construction receives the bound root exactly like the
// built-ins do (verified by TestRekeyUsesPinnedRegistryKey, which counts the
// extra construction). A caller-supplied cipher that ADVERTISES a name the
// registry knows has no rebuild path: rebuilding through the name would
// silently substitute the built-in implementation for the caller's cipher, so
// the binding refuses that shape with a clear error instead. A rebuildable
// key-bearing policy whose Conn was never given a seed fails the handshake
// instead of skipping: silently keeping the seed-only keys would drop the
// binding without telling either side.
func (c *Conn) bindDataKeysV3(clientNonce, serverNonce []byte) error {
	if c.cipherName == "plain" {
		return nil
	}
	if !c.rebuildable() {
		// A caller-supplied cipher has no rebuild path. If the registry knows
		// its name, rebuilding through it would silently substitute the
		// built-in for the caller's implementation: refuse the binding
		// clearly instead. If the registry does not know the name, there is
		// nothing to substitute: the session keeps the epoch-0 cipher its
		// caller supplied (the documented skip above).
		p := c.policy
		if p == nil {
			p = NewPolicy()
		}
		if _, err := p.lookupFor(c.policyName, c.isClient); err == nil {
			return fmt.Errorf("tunnel: v3 data-key binding refuses to substitute caller-supplied cipher %q with the registry built-in", c.policyName)
		}
		return nil
	}
	if err := checkV3Nonces(clientNonce, serverNonce); err != nil {
		return err
	}
	seed := c.seedValue()
	defer zeroize(seed)
	if len(seed) == 0 {
		return fmt.Errorf("tunnel: v3 data-key binding needs a seed for policy %q", c.policyName)
	}
	root, err := dataKeySeedV3(seed, clientNonce, serverNonce)
	if err != nil {
		return fmt.Errorf("tunnel: v3 data-key extract: %w", err)
	}
	defer zeroize(root)
	bound, err := c.makeSessionCipher(root)
	if err != nil {
		return err
	}
	// frameOverhead is immutable for the session's life; a policy whose bound
	// instance frames differently would desynchronize the reader, so refuse it
	// here rather than discover it mid-stream.
	if bound.Overhead() != c.frameOverhead {
		return fmt.Errorf("tunnel: v3 bound cipher overhead %d, want %d", bound.Overhead(), c.frameOverhead)
	}
	c.sendCipher = bound
	c.recvCipher = bound
	c.v3Nonces.client = append([]byte(nil), clientNonce...)
	c.v3Nonces.server = append([]byte(nil), serverNonce...)
	return nil
}

// rebuildable reports whether the session's epoch-0 cipher can be rebuilt from
// a freshly derived root: either the constructor captured at construction
// (NewConnWithPolicy pins the resolved registry entry, covering custom
// registered policies) or the epoch-0 cipher was one of this package's own
// built-in policies (captured at construction as epochBuiltIn), whose registry
// constructor rebuilds the same implementation under a new derivation. A
// caller-supplied cipher — any other Cipher the low-level NewConn wrapped —
// has no rebuild path: resolving its NAME through the registry would silently
// substitute the built-in for the caller's implementation, so rebuildable
// reports false and bindDataKeysV3 refuses or skips instead.
func (c *Conn) rebuildable() bool {
	if c.roleCtor != nil {
		return true
	}
	return c.epochBuiltIn
}
