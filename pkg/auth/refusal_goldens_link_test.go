// Refusal-text goldens bound to their real emitters: each golden file in
// testdata/goldens/ is compared byte-for-byte against the text the shipped
// code actually writes on the wire or returns, following the emitter-link
// precedent (internal/conf/refusal_emitter_link_test.go). Changing one word of
// an emitted refusal without touching its golden makes this test red.
package auth

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"testing"
)

// assertShortASCIIReason pins the contract §8 rule shared by both wire-visible
// refusal reasons: at most 32 bytes of printable ASCII.
func assertShortASCIIReason(t *testing.T, what string, text string) {
	t.Helper()
	if len(text) > 32 {
		t.Errorf("%s: reason is %d bytes, want ≤32", what, len(text))
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7E {
			t.Errorf("%s: byte %d is %q, want printable ASCII (0x20..0x7E)", what, i, text[i])
		}
	}
}

// scriptedWire feeds a canned hello to the server while capturing everything
// the server writes back, so the refusal bytes can be inspected byte for byte.
type scriptedWire struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (s *scriptedWire) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *scriptedWire) Write(p []byte) (int, error) { return s.w.Write(p) }

// TestProtocolVersionRefusalGoldenBoundToEmitter drives the real
// ServerEstablish with a scripted pre-v4 (version 0x03) hello and binds both
// halves of the contract §8 refusal: the typed error text equals the golden
// byte for byte, and the ≤32-byte cleartext reason is written to the wire
// before any key work.
func TestProtocolVersionRefusalGoldenBoundToEmitter(t *testing.T) {
	golden := readV4Golden(t, "protocol-v4-refusal.txt")

	hello := []byte{versionV3, suiteIDMLKEM1024, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	wire := &scriptedWire{r: bytes.NewReader(hello)}
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}
	_, err := ServerEstablish(context.Background(), wire, cfg)

	if err == nil {
		t.Fatal("ServerEstablish accepted a version 0x03 hello, want refusal")
	}
	var versionErr *ErrProtocolVersion
	if !errors.As(err, &versionErr) {
		t.Fatalf("error = %v (%T), want *ErrProtocolVersion", err, err)
	}
	if versionErr.Version != versionV3 {
		t.Errorf("version = 0x%02x, want 0x%02x as observed", versionErr.Version, versionV3)
	}
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error = %v, must wrap ErrProtocol", err)
	}
	if got := err.Error(); got != golden {
		t.Errorf("error text =\n%q\nwant golden\n%q", got, golden)
	}
	assertShortASCIIReason(t, "error text", err.Error())

	written := wire.w.String()
	if written != golden {
		t.Errorf("wire bytes =\n%q\nwant golden cleartext\n%q", written, golden)
	}
	assertShortASCIIReason(t, "wire reason", written)
}

// TestSuiteFIPSRefusalGoldenBoundToEmitter binds the fips140-only refusal of
// suite 0x02 to its golden: under enforced FIPS mode the real server refuses
// by name AND names the mode, writes the ≤32-byte contract §8 reason on the
// wire, and never falls back. The fipsOnlyMode var is overridden and restored
// (the pkg/expand precedent); under a non-enforced runtime the same request
// stays the operator-allowlist refusal (TestV4Suite02RefusalGolden), because
// an unconfigured server admits only the mandatory suite.
func TestSuiteFIPSRefusalGoldenBoundToEmitter(t *testing.T) {
	saved := fipsOnlyMode
	t.Cleanup(func() { fipsOnlyMode = saved })
	fipsOnlyMode = func() bool { return true }

	golden := readV4Golden(t, "suite-0x02-not-in-fips-refusal.txt")

	hello := []byte{versionV4, 0x02, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	wire := &scriptedWire{r: bytes.NewReader(hello)}
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}
	_, err := ServerEstablish(context.Background(), wire, cfg)

	if err == nil {
		t.Fatal("fips140-only server accepted suite 0x02, want refusal")
	}
	var suiteErr *ErrSuiteFIPS
	if !errors.As(err, &suiteErr) {
		t.Fatalf("error = %v (%T), want *ErrSuiteFIPS", err, err)
	}
	if suiteErr.Suite != 0x02 {
		t.Errorf("suite = 0x%02x, want 0x02 as observed", suiteErr.Suite)
	}
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error = %v, must wrap ErrProtocol", err)
	}
	msg := err.Error()
	if !bytes.Contains([]byte(msg), []byte("fips140-only mode")) {
		t.Errorf("error = %q, want it to name the fips140-only mode", msg)
	}
	if !bytes.Contains([]byte(msg), []byte("suite 0x02")) {
		t.Errorf("error = %q, want it to name suite 0x02", msg)
	}
	if got := suiteErr.WireReason(); got != golden {
		t.Errorf("wire reason =\n%q\nwant golden\n%q", got, golden)
	}
	assertShortASCIIReason(t, "wire reason", suiteErr.WireReason())

	// The audience here is a v4 peer, so the wire shape is the refusal RECORD
	// (marker byte, one length byte, reason), not the bare cleartext a pre-v4
	// peer gets. The golden pins the reason TEXT — unchanged by the framing — so
	// the assertion reads the frame apart and compares the reason inside it.
	written := wire.w.String()
	want := []byte{refusalRecordMarker, byte(len(golden))}
	want = append(want, golden...)
	if !bytes.Equal([]byte(written), want) {
		t.Errorf("wire bytes =\n%q\nwant refusal record carrying golden reason\n%q", written, want)
	}
	if len(written) != 2+len(golden) {
		t.Errorf("wire bytes = %d, want 2 framing bytes + %d reason bytes", len(written), len(golden))
	}
	if written[0] != refusalRecordMarker {
		t.Errorf("wire byte 0 = 0x%02x, want the record marker 0x%02x", written[0], refusalRecordMarker)
	}
	if int(written[1]) != len(golden) {
		t.Errorf("wire length byte = %d, want %d (the reason's own length)", written[1], len(golden))
	}
	assertShortASCIIReason(t, "wire reason bytes", written[2:])

	// Real-mode arm: under the unforced runtime the suite is still refused,
	// by the operator policy rather than the mode claim.
	if !fips140.Enforced() {
		fipsOnlyMode = saved
		_, err2 := ServerEstablish(context.Background(), bytes.NewBuffer(hello), cfg)
		if err2 == nil {
			t.Fatal("non-enforced server accepted suite 0x02, want refusal")
		}
		if got, want := err2.Error(), readV4Golden(t, "v4-suite-refusal.txt"); got != want {
			t.Errorf("non-enforced refusal =\n%q\nwant golden\n%q", got, want)
		}
	}
}

// TestSuiteAllowlistRefusalGoldenBoundToEmitter binds the operator-allowlist
// refusal of suite 0x02 to its golden: outside fips140-only mode the build
// supports the hybrid suite, so an unconfigured server — whose admitted set
// is the mandatory suite alone — refuses at the policy layer, names the suite
// in the typed error, and writes the ≤32-byte contract §8 reason as a refusal
// record so the client sees it (never a silent downgrade).
func TestSuiteAllowlistRefusalGoldenBoundToEmitter(t *testing.T) {
	saved := fipsOnlyMode
	t.Cleanup(func() { fipsOnlyMode = saved })
	fipsOnlyMode = func() bool { return false }

	golden := readV4Golden(t, "suite-not-on-allowlist-refusal.txt")

	hello := []byte{versionV4, 0x02, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	wire := &scriptedWire{r: bytes.NewReader(hello)}
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}
	_, err := ServerEstablish(context.Background(), wire, cfg)

	if err == nil {
		t.Fatal("unconfigured server accepted suite 0x02, want allowlist refusal")
	}
	var notAllowed *ErrSuiteNotAllowed
	if !errors.As(err, &notAllowed) {
		t.Fatalf("error = %v (%T), want *ErrSuiteNotAllowed", err, err)
	}
	if notAllowed.Policy != suitePolicyAllowlist {
		t.Errorf("policy = %q, want %q", notAllowed.Policy, suitePolicyAllowlist)
	}
	if notAllowed.Suite != 0x02 {
		t.Errorf("suite = 0x%02x, want 0x02 as observed", notAllowed.Suite)
	}
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error = %v, must wrap ErrProtocol", err)
	}
	if got := notAllowed.WireReason(); got != golden {
		t.Errorf("wire reason =\n%q\nwant golden\n%q", got, golden)
	}
	assertShortASCIIReason(t, "wire reason", notAllowed.WireReason())

	written := wire.w.String()
	want := []byte{refusalRecordMarker, byte(len(golden))}
	want = append(want, golden...)
	if !bytes.Equal([]byte(written), want) {
		t.Errorf("wire bytes =\n%q\nwant refusal record carrying golden reason\n%q", written, want)
	}
	assertShortASCIIReason(t, "wire reason bytes", written[2:])
}

// TestBelowMinimumSecurityRefusalGoldenBoundToEmitter binds the
// minimum-security refusal to its golden: a server configured to require the
// hybrid level refuses even the mandatory suite 0x01 — the floor is policy,
// not capability — naming the suite in the typed error and writing the
// ≤32-byte contract §8 reason as a refusal record.
func TestBelowMinimumSecurityRefusalGoldenBoundToEmitter(t *testing.T) {
	saved := fipsOnlyMode
	t.Cleanup(func() { fipsOnlyMode = saved })
	fipsOnlyMode = func() bool { return false }

	golden := readV4Golden(t, "below-minimum-security-refusal.txt")

	hello := []byte{versionV4, 0x01, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	wire := &scriptedWire{r: bytes.NewReader(hello)}
	cfg := ServerConfig{
		KeyRing:              emptyRingV1(t),
		ServerPrivateKeySeed: newServerKeySeed(t),
		MinimumSecurity:      securityLevelHybrid,
	}
	_, err := ServerEstablish(context.Background(), wire, cfg)

	if err == nil {
		t.Fatal("minimum-security server accepted suite 0x01, want refusal")
	}
	var notAllowed *ErrSuiteNotAllowed
	if !errors.As(err, &notAllowed) {
		t.Fatalf("error = %v (%T), want *ErrSuiteNotAllowed", err, err)
	}
	if notAllowed.Policy != suitePolicyMinimumSecurity {
		t.Errorf("policy = %q, want %q", notAllowed.Policy, suitePolicyMinimumSecurity)
	}
	if notAllowed.Suite != 0x01 {
		t.Errorf("suite = 0x%02x, want 0x01 as observed", notAllowed.Suite)
	}
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error = %v, must wrap ErrProtocol", err)
	}
	if got := notAllowed.WireReason(); got != golden {
		t.Errorf("wire reason =\n%q\nwant golden\n%q", got, golden)
	}
	assertShortASCIIReason(t, "wire reason", notAllowed.WireReason())

	written := wire.w.String()
	want := []byte{refusalRecordMarker, byte(len(golden))}
	want = append(want, golden...)
	if !bytes.Equal([]byte(written), want) {
		t.Errorf("wire bytes =\n%q\nwant refusal record carrying golden reason\n%q", written, want)
	}
	assertShortASCIIReason(t, "wire reason bytes", written[2:])
}
