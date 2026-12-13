// The refusal record's own shape tests: what a refusing daemon puts on the
// stream for a v4 peer, what the client-side recognizer accepts, and the two
// ways a refusal can arrive that the recognizer must NOT read as a record.
// Everything here runs against the real emitters and the real client exchange,
// so the record cannot drift from the reader without one of these going red.
package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
)

// refusalTestClientSeed is a well-formed client seed for the client-side arms.
func refusalTestClientSeed() []byte { return bytes.Repeat([]byte{0x2a}, ed25519.SeedSize) }

// frozenRefusalTexts are the reasons this build ships (contract §8): the version
// refusal, the three suite refusals (fips140 capability, operator allowlist,
// minimum-security floor), and the QKD demand refusal. All are golden-pinned
// elsewhere; here they are the record's payload fixtures, so the cap and the
// classification are tested on the real strings rather than stand-ins.
func frozenRefusalTexts() []string {
	return []string{
		protocolVersionRefusalText,
		suiteFIPSRefusalText,
		suiteNotAllowedRefusalText,
		suiteBelowMinimumRefusalText,
		qkdNotServedRefusalText,
	}
}

// TestRefusalRecordIsMarkerLengthReason pins the record's byte shape for a v4
// peer: one marker byte, one length byte, the reason, and nothing else — the
// framing a peer can read without understanding anything about the flight it
// interrupted (contract §8).
func TestRefusalRecordIsMarkerLengthReason(t *testing.T) {
	for _, reason := range frozenRefusalTexts() {
		rec, ok := encodeRefusalRecord(reason)
		if !ok {
			t.Fatalf("encodeRefusalRecord(%q) = not a record, want one", reason)
		}
		want := append([]byte{refusalRecordMarker, byte(len(reason))}, reason...)
		if !bytes.Equal(rec, want) {
			t.Errorf("record for %q = %q, want %q", reason, rec, want)
		}
		if len(rec) != 2+len(reason) {
			t.Errorf("record for %q = %d bytes, want 2 + %d", reason, len(rec), len(reason))
		}
		if len(rec) > 2+refusalReasonMax {
			t.Errorf("record for %q = %d bytes, want at most %d", reason, len(rec), 2+refusalReasonMax)
		}
		got, ok := readRefusalRecord(bytes.NewReader(rec[1:]))
		if !ok || got != reason {
			t.Errorf("read back = (%q, %v), want (%q, true)", got, ok, reason)
		}
	}
}

// TestShippedRefusalReasonsFitTheCap asserts the contract §8 cap on the shipped
// texts themselves — at most 32 bytes, printable ASCII — as a test-time check
// alongside the compile-time array assertion in the record file. A text that
// outgrows the cap fails here with its length named and fails the build there.
func TestShippedRefusalReasonsFitTheCap(t *testing.T) {
	for _, reason := range frozenRefusalTexts() {
		if len(reason) > refusalReasonMax {
			t.Errorf("reason %q is %d bytes, want at most %d", reason, len(reason), refusalReasonMax)
		}
		if !refusalReasonIsPrintable([]byte(reason)) {
			t.Errorf("reason %q is not a printable reason of 1..%d bytes", reason, refusalReasonMax)
		}
		if _, ok := encodeRefusalRecord(reason); !ok {
			t.Errorf("reason %q cannot be framed", reason)
		}
	}
}

// TestRefusalRecordRejectsUnframableReason pins the refusal to write a record
// the reader would reject: an empty reason, one over the cap, or one carrying a
// non-printable byte is not framed at all, and nothing reaches the stream.
func TestRefusalRecordRejectsUnframableReason(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"over the cap":  string(bytes.Repeat([]byte{'x'}, refusalReasonMax+1)),
		"one over cap":  string(bytes.Repeat([]byte{'x'}, refusalReasonMax)) + "y",
		"non-printable": "burrow: refused\x00key",
		"newline":       "burrow: refused\nkey",
	}
	for name, reason := range cases {
		if rec, ok := encodeRefusalRecord(reason); ok {
			t.Errorf("%s: encoded %q, want no record", name, reason)
		} else if rec != nil {
			t.Errorf("%s: bytes returned with ok=false: %q", name, rec)
		}
		var w bytes.Buffer
		if writeRefusalRecord(&w, reason) {
			t.Errorf("%s: writeRefusalRecord succeeded, want it refused", name)
		}
		if w.Len() != 0 {
			t.Errorf("%s: %q written to the stream with no valid record: %q", name, reason, w.Bytes())
		}
	}
}

// TestRefusalRecordReaderRejectsMalformedFrames pins the recognizer's bound: a
// length of zero, a length over the cap, a reason the stream never finishes, or
// a non-printable payload is not an understood record. The client that reads
// one of these keeps the classification of the stream end it happened to see —
// it does not get zero-charge for bytes it could not read (contract §8).
func TestRefusalRecordReaderRejectsMalformedFrames(t *testing.T) {
	cases := map[string][]byte{
		"zero length":      {0x00},
		"length over cap":  {refusalReasonMax + 1, 'x'},
		"reason truncated": {refusalReasonMax, 'b', 'u', 'r'},
		"no reason at all": {refusalReasonMax},
		"non-printable":    {0x04, 'a', 0x1b, 'c', 'd'},
	}
	for name, body := range cases {
		reason, ok := readRefusalRecord(bytes.NewReader(body))
		if ok {
			t.Errorf("%s: read %q as an understood record, want none", name, reason)
		}
		if reason != "" {
			t.Errorf("%s: reason returned with ok=false: %q", name, reason)
		}
	}
}

// TestClientReadsTheRecordTheRefusingServerWrites links the two halves on the
// real emitters: the fips140-only server refuses suite 0x02 and the bytes it
// wrote are then fed to the real client exchange, which must return the refusal
// as an understood, classable error rather than as a stream end.
func TestClientReadsTheRecordTheRefusingServerWrites(t *testing.T) {
	saved := fipsOnlyMode
	t.Cleanup(func() { fipsOnlyMode = saved })
	fipsOnlyMode = func() bool { return true }

	golden := readV4Golden(t, "suite-0x02-not-in-fips-refusal.txt")
	hello := []byte{versionV4, 0x02, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	serverSide := &scriptedWire{r: bytes.NewReader(hello)}
	if _, err := ServerEstablish(context.Background(), serverSide,
		ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}); err == nil {
		t.Fatal("fips140-only server accepted suite 0x02, want refusal")
	}
	written := serverSide.w.Bytes()
	if len(written) < 2 || written[0] != refusalRecordMarker {
		t.Fatalf("server wrote %q, want a refusal record beginning with 0x%02x", written, refusalRecordMarker)
	}

	clientSide := &scriptedWire{r: bytes.NewReader(written)}
	_, err := ClientEstablish(context.Background(), clientSide, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: refusalTestClientSeed(),
	})
	var refusal *PeerRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("client error = %v (%T), want the refusal record it was given", err, err)
	}
	if refusal.Reason != golden {
		t.Errorf("refusal reason = %q, want the golden reason %q", refusal.Reason, golden)
	}
	if !errors.Is(err, ErrRefusalSuite) {
		t.Errorf("refusal = %v, want the refused-suite class", err)
	}
	if !errors.Is(err, ErrPeerRefusal) {
		t.Errorf("refusal = %v, must belong to the refusal family", err)
	}
	if errors.Is(err, ErrServerIdentity) {
		t.Errorf("refusal = %v, must not read as a rejected identity (that end is charged)", err)
	}
}

// TestVersionRefusalRecordIsTheVersionClass is the mechanism arm: a record
// carrying the version reason is understood as the version class, so a close a
// later release rides on this record lands in a named state instead of a
// generic one.
func TestVersionRefusalRecordIsTheVersionClass(t *testing.T) {
	golden := readV4Golden(t, "protocol-v4-refusal.txt")
	rec, ok := encodeRefusalRecord(golden)
	if !ok {
		t.Fatalf("golden reason %q cannot be framed", golden)
	}
	_, err := ClientEstablish(context.Background(), &scriptedWire{r: bytes.NewReader(rec)}, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: refusalTestClientSeed(),
	})
	var refusal *PeerRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("client error = %v (%T), want a peer refusal", err, err)
	}
	if !errors.Is(err, ErrRefusalVersion) {
		t.Errorf("refusal = %v, want the unsupported-version class", err)
	}
	if errors.Is(err, ErrRefusalSuite) {
		t.Errorf("refusal = %v, must not be the suite class", err)
	}
	if !bytes.Contains([]byte(err.Error()), []byte(golden)) {
		t.Errorf("error %q does not carry the server's reason %q", err.Error(), golden)
	}
}

// TestPreV4CleartextIsNotAnUnderstoodRecord pins the other audience: the bytes
// a pre-v4 peer is given — bare cleartext, no framing — are what a v4 client
// reads as a broken flight, NOT as a record. This is the half of the accounting
// table that keeps an unclassifiable end charged: the client that cannot name
// the refusal does not get the zero-charge reading of it.
func TestPreV4CleartextIsNotAnUnderstoodRecord(t *testing.T) {
	golden := readV4Golden(t, "protocol-v4-refusal.txt")
	_, err := ClientEstablish(context.Background(), &scriptedWire{r: bytes.NewReader([]byte(golden))}, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: refusalTestClientSeed(),
	})
	if err == nil {
		t.Fatal("client accepted a cleartext refusal as a flight 2, want a failed exchange")
	}
	var refusal *PeerRefusal
	if errors.As(err, &refusal) {
		t.Errorf("client read cleartext %q as an understood record: %v", golden, err)
	}
	// The cleartext's first byte decodes as an echo for a suite the client
	// never declared, so the no-negotiation check kills the flight before the
	// truncated read does. Either death is unclassifiable: no refusal class,
	// so the attempt stays charged.
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("client error = %v, want a protocol death on the garbage echo", err)
	}
	if errors.Is(err, ErrRefusalSuite) || errors.Is(err, ErrRefusalVersion) {
		t.Errorf("client error = %v, carries a refusal class it cannot have earned", err)
	}
}

// TestUnknownRefusalReasonIsAFamilyRefusalNotAClass pins the recognizer's limit
// inside a well-formed record: a reason this build does not ship is understood
// as a refusal — the frame and payload are valid — but it names no class, so it
// inherits no terminal state from a build that cannot describe it.
func TestUnknownRefusalReasonIsAFamilyRefusalNotAClass(t *testing.T) {
	other := "burrow: key expired"
	rec, ok := encodeRefusalRecord(other)
	if !ok {
		t.Fatalf("reason %q cannot be framed", other)
	}
	_, err := ClientEstablish(context.Background(), &scriptedWire{r: bytes.NewReader(rec)}, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: refusalTestClientSeed(),
	})
	var refusal *PeerRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("client error = %v (%T), want a peer refusal", err, err)
	}
	if !errors.Is(err, ErrPeerRefusal) {
		t.Errorf("refusal = %v, want the refusal family", err)
	}
	if errors.Is(err, ErrRefusalVersion) || errors.Is(err, ErrRefusalSuite) {
		t.Errorf("refusal = %v, want no named class for a reason this build does not ship", err)
	}
}

// TestSuiteRefusalRecordsAreTheSuiteClass is the mechanism arm for every suite
// refusal this build ships: a record carrying the fips140, allowlist, or
// minimum-security reason lands in the named refused-suite class, so each
// understood suite refusal terminates the reconnect loop and charges zero
// attempts (contract §8) instead of burning the budget at a rolled-back peer.
func TestSuiteRefusalRecordsAreTheSuiteClass(t *testing.T) {
	for _, golden := range []string{
		readV4Golden(t, "suite-0x02-not-in-fips-refusal.txt"),
		readV4Golden(t, "suite-not-on-allowlist-refusal.txt"),
		readV4Golden(t, "below-minimum-security-refusal.txt"),
	} {
		rec, ok := encodeRefusalRecord(golden)
		if !ok {
			t.Fatalf("golden reason %q cannot be framed", golden)
		}
		_, err := ClientEstablish(context.Background(), &scriptedWire{r: bytes.NewReader(rec)}, ClientConfig{
			ClientID:       v4FixtureClientIDStr,
			PrivateKeySeed: refusalTestClientSeed(),
		})
		var refusal *PeerRefusal
		if !errors.As(err, &refusal) {
			t.Fatalf("client error = %v (%T) for reason %q, want a peer refusal", err, err, golden)
		}
		if !errors.Is(err, ErrRefusalSuite) {
			t.Errorf("refusal for %q = %v, want the refused-suite class", golden, err)
		}
		if errors.Is(err, ErrRefusalVersion) {
			t.Errorf("refusal for %q = %v, must not be the version class", golden, err)
		}
		if !bytes.Contains([]byte(err.Error()), []byte(golden)) {
			t.Errorf("error %q does not carry the server's reason %q", err.Error(), golden)
		}
	}
}

// TestQKDRefusalRecordIsAFamilyRefusal pins the QKD demand refusal's class:
// the suite itself is fine — the DEMAND is what this server refuses — so the
// record is an understood refusal in the family sentinel, not the suite class
// and not the version class. Understood means terminal and zero reconnect
// charge (contract §8); the name rides in the reason text.
func TestQKDRefusalRecordIsAFamilyRefusal(t *testing.T) {
	rec, ok := encodeRefusalRecord(qkdNotServedRefusalText)
	if !ok {
		t.Fatalf("reason %q cannot be framed", qkdNotServedRefusalText)
	}
	_, err := ClientEstablish(context.Background(), &scriptedWire{r: bytes.NewReader(rec)}, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: refusalTestClientSeed(),
	})
	var refusal *PeerRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("client error = %v (%T), want a peer refusal", err, err)
	}
	if refusal.Reason != qkdNotServedRefusalText {
		t.Errorf("refusal reason = %q, want %q", refusal.Reason, qkdNotServedRefusalText)
	}
	if !errors.Is(err, ErrPeerRefusal) {
		t.Errorf("refusal = %v, want the refusal family", err)
	}
	if errors.Is(err, ErrRefusalSuite) || errors.Is(err, ErrRefusalVersion) {
		t.Errorf("refusal = %v, want no suite or version class for a refused demand", err)
	}
}
