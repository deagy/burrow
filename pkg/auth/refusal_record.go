// Refusal records: the two shapes a v4 daemon writes when it turns a peer away
// on the auth plane, and the client-side recognizer for the one a v4 peer can
// act on (contract §8).
//
// Two audiences exist, so two records exist:
//
//   - A PRE-V4 peer reads a version byte it does not know, so it gets up to 32
//     bytes of cleartext ASCII reason and then a raw close, written before any
//     v4 parse. No frame, no length prefix, nothing that requires it to
//     understand v4. A v3 peer reads its own expected fields back with a
//     separate read per field, so the short write reaches it as a truncation:
//     an already-deployed peer cannot classify what it was told.
//   - A V4 peer is refused with an unambiguous record: the single byte 0x00 —
//     no valid suite-flags echo begins with it, because suite id 0x00 is
//     unassigned — one length byte, then at most 32 bytes of ASCII reason.
//
// The close that follows either record is the raw kind: the transport death
// itself is what the peer observes after the bytes, so the record is written
// FIRST and the caller closes (the same ordering law the assignment-change
// eviction follows in the daemon).
//
// This is the program-frozen reason format: the frame shape is fixed for the
// program, so a reason rides the record rather than the flight. It ships as a
// MECHANISM — the version and suite refusals are its consumers today, and a
// later revocation or expiry close rides the same record and the same
// classification path rather than inventing one.
package auth

import (
	"errors"
	"fmt"
	"io"
)

const (
	// refusalRecordMarker is the record's first byte. Suite id 0x00 is
	// unassigned, so no valid suite-flags echo can begin with it and the byte
	// is unambiguous in the flight-2 slot.
	refusalRecordMarker = 0x00

	// refusalReasonMax caps the reason the record carries: the whole record is
	// three bytes of framing plus a reason a peer can print without parsing
	// anything (contract §8).
	refusalReasonMax = 32
)

// The reason texts a refusal may carry are frozen with the record, so their
// length is a compile-time fact: a longer text makes this file fail to build
// rather than emit a record its reader will reject.
var (
	_ = [refusalReasonMax - len(protocolVersionRefusalText)]struct{}{}
	_ = [refusalReasonMax - len(suiteFIPSRefusalText)]struct{}{}
	_ = [refusalReasonMax - len(suiteNotAllowedRefusalText)]struct{}{}
	_ = [refusalReasonMax - len(suiteBelowMinimumRefusalText)]struct{}{}
	_ = [refusalReasonMax - len(qkdNotServedRefusalText)]struct{}{}
)

// refusalReasonIsPrintable reports whether b is within the cap and made only of
// printable ASCII (0x20..0x7E) — the shape a peer can print without parsing.
func refusalReasonIsPrintable(b []byte) bool {
	if len(b) == 0 || len(b) > refusalReasonMax {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// encodeRefusalRecord frames a reason into the v4-audience record: the marker
// byte, the reason length, the reason. ok=false means the reason is not a valid
// record payload (empty, over the cap, or not printable ASCII); nothing is
// written for such a reason, because a half-written record is worse than a
// silent close.
func encodeRefusalRecord(reason string) ([]byte, bool) {
	if !refusalReasonIsPrintable([]byte(reason)) {
		return nil, false
	}
	rec := make([]byte, 0, 2+len(reason))
	rec = append(rec, refusalRecordMarker, byte(len(reason)))
	return append(rec, reason...), true
}

// writeRefusalRecord writes the record for a refusal whose audience is a v4
// peer, in one write, ahead of the caller's raw close. A reason that cannot be
// framed, or a stream that will not take it, is not an error the refusing
// handler can act on — the refusal has already happened — so the result is
// reported, not propagated.
func writeRefusalRecord(w io.Writer, reason string) bool {
	rec, ok := encodeRefusalRecord(reason)
	if !ok {
		return false
	}
	_, err := w.Write(rec)
	return err == nil
}

// readRefusalRecord reads the length byte and the reason of a record whose
// marker byte the caller has already consumed. ok=false means the bytes are not
// an understood record — a length out of range, a non-printable payload, or a
// stream that ends before the reason does — and the caller must fall back to
// whatever the stream itself reports, which is a refusal no better classified
// than a network fault.
func readRefusalRecord(r io.Reader) (string, bool) {
	var length [1]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return "", false
	}
	if length[0] == 0 || length[0] > refusalReasonMax {
		return "", false
	}
	reason := make([]byte, length[0])
	if _, err := io.ReadFull(r, reason); err != nil {
		return "", false
	}
	if !refusalReasonIsPrintable(reason) {
		return "", false
	}
	return string(reason), true
}

// The named classes of an understood refusal. They follow the package's
// sentinel convention: the client's reconnect classifier branches on errors.Is
// against these, never on prose, so a wording change cannot reclassify an end.
//
// The classes are terminal, and they charge nothing: the peer was told why it
// was turned away, and retrying cannot change the answer. An end the client
// could NOT understand — a bare close, an EOF mid-exchange — keeps the existing
// rejected classification and stays charged, because those are the same bytes an
// actual network fault produces.
var (
	// ErrPeerRefusal is the family sentinel for a refusal record the client
	// read and understood.
	ErrPeerRefusal = errors.New("auth: server refused the session")
	// ErrRefusalVersion is the class for a refusal whose reason says the
	// server needs a protocol version this client does not speak.
	ErrRefusalVersion = errors.New("auth: server needs a newer protocol version")
	// ErrRefusalSuite is the class for a refusal whose reason says the server
	// will not run the suite this client asked for.
	ErrRefusalSuite = errors.New("auth: server refused the suite")
)

// PeerRefusal is one understood refusal record: the reason text exactly as the
// server wrote it, and the class its text names.
type PeerRefusal struct {
	// Reason is the ≤32 printable-ASCII bytes the server wrote, verbatim.
	Reason string
	// Class is ErrRefusalVersion or ErrRefusalSuite for a reason this build
	// names, and ErrPeerRefusal for a well-formed record carrying a reason from
	// a newer build — understood as a refusal, but not as one of the two named
	// classes, so the client keeps the terminal reading without inventing a
	// state it cannot describe.
	Class error
}

func (e *PeerRefusal) Error() string {
	return fmt.Sprintf("%s: %s", ErrPeerRefusal.Error(), e.Reason)
}

// Unwrap exposes the family and the named class to errors.Is, so both the
// family-level check and the per-class check work without the caller knowing
// which one it needs.
func (e *PeerRefusal) Unwrap() []error { return []error{ErrPeerRefusal, e.Class} }

// classifyRefusalReason maps a reason the client understood to its class. The
// mapping is by the frozen text, not by a substring search: an unrecognized
// reason is still a refusal the client can act on, but it is not one of the two
// classes this build can name.
func classifyRefusalReason(reason string) error {
	switch reason {
	case protocolVersionRefusalText:
		return ErrRefusalVersion
	case suiteFIPSRefusalText, suiteNotAllowedRefusalText, suiteBelowMinimumRefusalText:
		// Every suite refusal this build ships — fips-mode capability,
		// allowlist, minimum-security floor — lands in the same class: the
		// server will not run the requested suite, terminally, with zero
		// reconnect charge (contract §8).
		return ErrRefusalSuite
	case qkdNotServedRefusalText:
		// The QKD refusal names the DEMAND, not the suite: the suite itself
		// is fine, so it keeps the family sentinel — an understood, terminal
		// refusal that charges nothing (contract §8).
		return ErrPeerRefusal
	default:
		return ErrPeerRefusal
	}
}
