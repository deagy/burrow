// Package hybrid carries the two mechanisms that the hybrid suite and the
// ML-KEM-only suite must derive identically: burrow's one HKDF-SHA-384 key
// derivation, shared by the session seed and by every rekey epoch, and the
// X25519 half that the hybrid suite mixes into that derivation.
//
// Why these live here rather than once in each calling package: the byte
// contract, PRDs/pq-wire-contract-2026-12-09.md §5, requires ONE derivation
// serving both purposes, parameterized so that the session call and the rekey
// call cannot drift into two derivations that merely happen to agree today.
// The X25519 peer-key refusal has the same requirement from the other
// direction: one hostile-encoding table, one error vocabulary, one place where
// the low-order reasoning lives. A copy in each package is how a fix to one
// becomes a bug in the other.
//
// The package is stdlib-only, holds no state, and erases nothing that belongs
// to a caller.
package hybrid

import (
	"crypto/hkdf"
	"crypto/sha512"
)

// SeedSize is the width of every secret this derivation produces: the session
// seed and each rekey epoch's seed are both 32 bytes, and both callers assert
// that width on the value they receive rather than trusting it.
const SeedSize = 32

// Derive is burrow's one key derivation. It is HKDF-SHA-384 over ikm with the
// supplied salt, under the info string formed by concatenating label and
// suffix, and it returns SeedSize bytes.
//
// The label names the derivation — the session seed and the rekey seed carry
// different labels, which is what keeps the same shared secret from deriving
// the same secret twice. The suffix carries per-derivation material that must
// change the output without changing what the derivation is: the rekey path
// passes the new epoch and its binder. The session path passes an EMPTY suffix
// and a nil salt, and it must stay that way — padding the session suffix with
// zeros is a different info string and would move the session seed that the
// byte contract pins by known-answer test.
//
// Derive is pure: it neither writes to ikm nor salt nor erases them. Erasure is
// the caller's contract to keep, because only the caller knows the window in
// which its input is still needed — the session path erases the shared secret
// it passes in, while the rekey path keeps its contribution alive until the new
// ciphers exist. A caller that wants its input consumed erases it itself, after
// this returns.
//
// The returned error is the standard library's own, unwrapped, so that each
// caller reports the failure in its own vocabulary.
func Derive(ikm, salt []byte, label string, suffix []byte) ([]byte, error) {
	return hkdf.Key(sha512.New384, ikm, salt, label+string(suffix), SeedSize)
}
