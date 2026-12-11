package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/deagy/burrow/internal/plat"
	"github.com/deagy/burrow/pkg/tunnel"
)

// Build identity stamped at link time by cmd/burrow (main.version/main.commit)
// and pushed to this package at startup via SetBuildIdentity, so the daemon
// startup line can carry the same stamp the --version flag reports.
var (
	buildVersion = "dev"
	buildCommit  = ""
)

// SetBuildIdentity records the link-time build identity for BuildStampSuffix.
func SetBuildIdentity(version, commit string) {
	buildVersion = version
	buildCommit = commit
}

// BuildStampSuffix renders the same identity for the END of the daemon
// startup lines. The line-end position is the contract: every prefix of the
// pinned startup line stays byte-identical, so anything that matches the
// documented prefix keeps matching, and the stamp is pure append.
func BuildStampSuffix() string {
	if buildCommit == "" {
		return " version=" + buildVersion
	}
	return " version=" + buildVersion + " commit=" + buildCommit
}

// Completion waits for the stdin -> burrow forwarder to flush, then classifies
// how the session ended. A cancellation no longer erases an end that already happened:
// the shared classifier (ClientSessionEnd) decides all three classes, so
// truncation and lifecycle reasons surface on every plane, while a plain
// signal-stop with healthy planes still returns nil and keeps its pinned exit-0
// behavior.
//
// reasonFn is the caller's lifecycle end reason, and it is read HERE, at the
// terminal decision. Passing it as a thunk is what makes the read late:
// evaluated as a call argument it captured only what the lifecycle had
// recorded before the wait began, so a session whose peer half-closed first and
// then died of a liveness or rekey failure — stdin still open, no signal —
// logged state=liveness-timeout and exited 0. Every lifecycle records its
// reason before it cancels, so a reason read after the wait wakes is always the
// reason the wake was about. A caller with no lifecycle passes nil.
//
// The forwarder publishes its error just before closing forwardDone, so
// *forwardErr is only readable once that channel is closed. A finished
// forwarder is therefore preferred over the cancel signal at every decision
// point: at entry, so the choice is deterministic instead of letting
// select pick at random; while we wait; and when both are ready on the same
// wake, because a forwarder that published a failure did end the session for a
// reason and the copy side alone cannot tell that story truthfully. When
// cancellation is all there is to observe, the goroutine still owns its error
// and only the copy side can be reported: a truncation there (the peer's
// transport died with no authenticated EOF frame) or a recorded lifecycle
// reason still exits non-zero, and the local teardown a signal itself causes
// stays class 3 (nil).
func Completion(ctx context.Context, forwardDone <-chan struct{}, forwardErr *error, copyErr error,
	clientID string, reasonFn func() string, stderr io.Writer) error {
	classify := func(withForwarder bool) error {
		reason := ""
		if reasonFn != nil {
			reason = reasonFn()
		}
		// The full end observation: the forwarder's published outcome beside
		// the copy side's. errors.Join is how a session states that its parts
		// are independent things that happened, and the classifier judges each
		// part on its own, so a failure either direction published on its own
		// decides the exit even when a signal cancelled the session too.
		ferr := copyErr
		if withForwarder {
			ferr = errors.Join(*forwardErr, copyErr)
		}
		return ClientSessionEnd(clientID, reason, ctx.Err(), ferr, stderr)
	}
	select {
	case <-forwardDone:
		return classify(true)
	default:
	}
	select {
	case <-forwardDone:
		return classify(true)
	case <-ctx.Done():
		// A forwarder that finished alongside the cancellation is still the
		// truer witness: its error is the end it published, the copy
		// side only shows what the cancel interrupted.
		select {
		case <-forwardDone:
			return classify(true)
		default:
			return classify(false)
		}
	}
}

// truncatedField returns the line-end `state=truncated` field (the append idiom:
// fields append at end of line) for a session whose end error is a tunnel
// truncation (transport ended without an authenticated EOF frame), and "" for
// every other end so existing close lines stay byte-identical.
func truncatedField(err error) string {
	if errors.Is(err, tunnel.ErrTruncated) {
		return " state=truncated"
	}
	return ""
}

// closeErrField returns the line-end ` err=%v` field (the append idiom) for a
// non-nil Conn.Close error, so close-path failures stop vanishing; a clean
// close keeps every close line byte-identical. The locally produced
// transport-closed sentinel is filtered like the other transport-level ends:
// when the daemon itself killed the transport (a raw eviction close, a drain)
// a later Close reporting the local sentinel names nothing the line does not
// already state, and the pinned close-line shapes stay byte-identical.
func closeErrField(err error) string {
	if err == nil || errors.Is(err, tunnel.ErrTransportClosed) {
		return ""
	}
	return fmt.Sprintf(" err=%v", err)
}

// streamErrField returns the line-end ` stream_err=%v` field (the append idiom)
// naming why a packet session's stream died, for the ends no other field
// already carries. A clean EOF and the transport-level ends (closed transport,
// truncation, reported by state=truncated) keep every close line
// byte-identical; a protocol error or any other stream failure names itself so
// a session that died of a bad stream retires with its real reason.
func streamErrField(err error) string {
	if err == nil || errors.Is(err, io.EOF) ||
		errors.Is(err, tunnel.ErrTransportClosed) || errors.Is(err, tunnel.ErrTruncated) {
		return ""
	}
	return fmt.Sprintf(" stream_err=%v", err)
}

// spoofedField returns the line-end ` spoofed=%d` field (the append idiom) for
// a packet session that dropped at least one source-address-violating uplink;
// a session with no spoofed packets keeps every close line
// byte-identical.
func spoofedField(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" spoofed=%d", n)
}

// evictField returns the line-end ` reason=%s` field (the append idiom) naming
// why the daemon evicted a session — a client-id removed from the key ring at
// SIGHUP reload. An evicted session's close line also
// carries state=evicted in the existing state field; every close line of a
// session that was not evicted stays byte-identical.
func evictField(reason string) string {
	if reason == "" {
		return ""
	}
	return " reason=" + reason
}

// ComplianceObservation carries what one run actually observed at record
// time: the operation it performed, the suite it negotiated, the cipher policy
// it ran under, what became of the peer's identity, the seed inputs it
// consumed, and the module mode the process runs in. ComplianceProfile is
// built from the observation, never from the cipher policy alone.
type ComplianceObservation struct {
	// Operation names what ran: "tunnel-session" for an admitted daemon
	// session, "seed-source" for a standalone seed-source run.
	Operation string
	// Policy is the cipher policy in force: "aesgcm", "otp", or "plain".
	Policy string
	// Suite is the negotiated suite ID as the exchange carried it ("0x01"),
	// empty when the run negotiated none — a standalone seed-source run
	// performs no handshake.
	Suite string
	// SigAlg is the signature pair the negotiated suite fixes
	// ("ml-dsa-87+ed25519"), empty when no suite ran.
	SigAlg string
	// PeerIdentityPresented reports whether the run saw the peer's identity
	// material at all (server side: the client's identity bundle was read
	// from its ring and its signatures travelled).
	PeerIdentityPresented bool
	// PeerIdentityVerified reports whether the peer's identity was verified
	// against configured trust: an admitted daemon session verified the
	// client's signature pair against its configured key ring.
	PeerIdentityVerified bool
	// PeerPinAsserted reports the client asserted the presentation-omission
	// bit — possession of a full-bundle pin (contract §1: disclosure the
	// server observes, not enforcement).
	PeerPinAsserted bool
	// SeedInput describes the actual seed inputs the run consumed.
	SeedInput string
	// ModuleValidated reports whether the process runs with the FIPS 140-3
	// module enforced — the crypto/fips140.Enforced boolean at record time,
	// never a Go version string.
	ModuleValidated bool
}

// ComplianceProfile names the compliance profile of one run from what the run
// actually did, never from the cipher policy alone.
//
// Only the aesgcm policy is the CNSA profile; otp is explicitly non-CNSA, and
// plain carries no protection at all. The ruled qualification is the PRD's
// own — CNSA 2.0 key-establishment/symmetric, partial — and the partial list
// names what actually ran: the HMAC-SHA256 tunnel-key expansion, and, when a
// suite ran, the signature pair the negotiated suite fixes. The observed
// clause then reports the operation, the negotiated suite, the cipher policy,
// what became of the peer's identity, the seed inputs consumed, and the
// module mode. Negative observations (plain, an identity presented but not
// verified against a configured pin, a standalone seed-source run, a build
// without an enforced FIPS module) change the profile text rather than being
// papered over.
func ComplianceProfile(obs ComplianceObservation) string {
	var observed []string
	observed = append(observed, "operation "+obs.Operation)
	if obs.Suite != "" {
		kem := obs.Suite
		if obs.Suite == "0x01" {
			kem = obs.Suite + " (ML-KEM-1024)"
		}
		observed = append(observed, "negotiated suite "+kem)
	} else {
		observed = append(observed, "negotiated suite none")
	}
	observed = append(observed, "cipher policy "+obs.Policy)
	observed = append(observed, peerIdentityClause(obs)...)
	if obs.SeedInput != "" {
		observed = append(observed, "seed input "+obs.SeedInput)
	} else {
		observed = append(observed, "seed input none")
	}
	if obs.ModuleValidated {
		observed = append(observed, "FIPS 140-3 module enforced")
	} else {
		observed = append(observed, "FIPS 140-3 module not enforced")
	}
	tail := strings.Join(observed, ", ")
	switch obs.Policy {
	case "aesgcm":
		partial := "HMAC-SHA256 tunnel-key expansion"
		if sig := complianceSigClaim(obs.SigAlg); sig != "" {
			partial += " and " + sig
		}
		return "CNSA 2.0 key-establishment/symmetric (partial: " + partial +
			" outside the CNSA 2.0 claim; observed: " + tail + ")"
	case "otp":
		return "non-CNSA (observed: " + tail + ")"
	default:
		return "none (observed: " + tail + ")"
	}
}

// peerIdentityClause states what became of the peer's identity: verified
// against configured trust (with the client's pin assertion reported as the
// disclosure it is), presented but unverified, or absent.
func peerIdentityClause(obs ComplianceObservation) []string {
	switch {
	case obs.PeerIdentityVerified && obs.PeerPinAsserted:
		return []string{
			"peer identity verified against configured ring",
			"client asserted a full-bundle pin",
		}
	case obs.PeerIdentityVerified:
		return []string{
			"peer identity verified against configured ring",
			"client presented without a full-bundle pin assertion",
		}
	case obs.PeerIdentityPresented:
		return []string{"peer identity presented, not verified against a configured pin"}
	default:
		return []string{"no peer identity"}
	}
}

// complianceSigClaim names the observed signature pair as the compliance
// claim it belongs outside of, empty when no suite ran.
func complianceSigClaim(sigAlg string) string {
	switch sigAlg {
	case "":
		return ""
	case "ml-dsa-87+ed25519":
		return "ML-DSA-87/Ed25519 hybrid signatures"
	default:
		return sigAlg + " signatures"
	}
}

// NewSessionID returns an identifier for one seed-source invocation.
//
// The identifier is random and carries no key material: it ties an evidence
// record to one run without saying anything about the seed.
func NewSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A session identifier that cannot be randomized is still better
		// than none at all.
		return fmt.Sprintf("s%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// OpenEvidenceFile refuses an aliased, unreadable, or special-file evidence
// target before any byte is written.
//
// The fstat refuses FIFOs, devices, and directories that open otherwise
// succeeds on. O_NONBLOCK is set so a planted FIFO at the path cannot wedge
// the open: without it, opening a FIFO with no reader blocks before the
// regular-file check runs, and the block lands under the admission mutex on
// the session path. A second hard link at the path gets the same treatment as the
// symlink: the file is aliased to another name this process never chose, and
// writing it writes that name's content too, so the open refuses nlink > 1.
// Truncation deliberately does NOT ride the open (no O_TRUNC): the open
// happens, the fstat checks run, and only a file that passes every check is
// truncated through the SAME descriptor, so an aliased or swapped target is
// never already destroyed by the time the refusal is reached. The refusals
// carry the "burrow:" prefix already so callers
// propagate them unchanged; ordinary open failures keep the established
// wrap text.
func OpenEvidenceFile(path string, appendMode bool) (*os.File, error) {
	mode := os.O_WRONLY | os.O_CREATE | syscall.O_NONBLOCK
	if appendMode {
		mode |= os.O_APPEND
	}
	f, err := os.OpenFile(path, mode|plat.NoFollow, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("burrow: evidence file %s is a symlink; refusing to follow it", path)
		}
		if appendMode {
			return nil, fmt.Errorf("burrow: open evidence file: %w", err)
		}
		return nil, fmt.Errorf("burrow: write evidence file: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		if appendMode {
			return nil, fmt.Errorf("burrow: open evidence file: %w", err)
		}
		return nil, fmt.Errorf("burrow: write evidence file: %w", err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("burrow: evidence file %s is not a regular file; refusing to write through a special file", path)
	}
	if nlink := plat.FileNlink(st); nlink > 1 {
		_ = f.Close()
		return nil, fmt.Errorf("burrow: evidence file %s has %d hard links; refusing to write through an aliased file", path, nlink)
	}
	if !appendMode {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("burrow: write evidence file: %w", err)
		}
	}
	return f, nil
}
