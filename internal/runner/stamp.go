package runner

import (
	"context"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/deagy/burrow/internal/plat"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/seedlayer"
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
	// X25519Ephemeral is the SHA-384 hex fingerprint of THIS peer's local
	// X25519 public value for an observed suite 0x02 session (the value it
	// contributed to the signed transcript). Empty for suite 0x01, whose
	// exchange carries no X25519 member; the profile names the evidence only
	// when it is present.
	X25519Ephemeral string
	// FIPSModeEnforced reports whether the process runs with FIPS 140-3 MODE
	// enforced — the crypto/fips140.Enforced boolean at record time
	// (GODEBUG=fips140=only), never a Go version string. It says nothing
	// about the module build or a validated snapshot: a build without a
	// pinned module still reports enforced here when FIPS mode is on.
	FIPSModeEnforced bool
	// KernelSAAlgo is the AEAD algorithm name the kernel reported for the
	// session's security association on read-back ("rfc4106(gcm(aes))" on a
	// kernel-ESP session). It is recorded verbatim-whatever-it-is, never
	// asserted equal to any expected value, and empty for a userspace session
	// or a seed-source run (no kernel security association to read back).
	KernelSAAlgo string
	// KernelSAKeyBytes is the length in octets of the kernel's key blob for
	// the session's security association. The RFC 4106 blob is exactly 36
	// octets — a 32-octet AES-256 key followed by a 4-octet GCM salt — so a
	// 36-octet blob decodes to a 256-bit key; the profile text carries that
	// decoded width. Recorded verbatim-whatever-it-is, never asserted equal
	// host-wide, and zero for a userspace session or seed-source run.
	KernelSAKeyBytes int
	// KernelSAICVBits is the integrity-check-value truncation length in bits
	// the kernel reported for the session's security association (128 on a
	// kernel-ESP session). Recorded verbatim-whatever-it-is, never asserted
	// equal, and zero for a userspace session or seed-source run.
	KernelSAICVBits int
	// KernelSAReplayWindow is the configured replay window the kernel reported
	// for the session's security association on read-back. This is the
	// CONFIGURED window field, not the kernel's statistics copy (which always
	// reads zero). Recorded verbatim-whatever-it-is, never asserted equal, and
	// zero for a userspace session or seed-source run.
	KernelSAReplayWindow int
	// KernelRelease is the kernel release string ("uname -r") observed at
	// record time on a kernel-ESP session. Recorded verbatim, never asserted
	// equal host-wide, and empty for a userspace session or seed-source run.
	KernelRelease string
	// KernelCryptoFIPS is the contents of /proc/sys/crypto/fips_enabled on a
	// kernel-ESP session, or the literal "absent" when that file does not
	// exist. Recorded verbatim, and empty for a userspace session or
	// seed-source run. This is the KERNEL's FIPS observation, separate from
	// FIPSModeEnforced above (the Go module's); the two never imply each other.
	KernelCryptoFIPS string
	// KernelLockdown is the contents of /sys/kernel/security/lockdown on a
	// kernel-ESP session, or the literal "absent" when that file does not
	// exist. Recorded verbatim, and empty for a userspace session or
	// seed-source run.
	KernelLockdown string
}

// ComplianceProfile names the compliance profile of one run from what the run
// actually did, never from the cipher policy alone.
//
// A run that performs no cipher and no key establishment — a standalone
// seed-source run — gets the head "no cipher operation performed", and its
// configured cipher policy appears only as the configuration fact it is,
// never as the head. Only an aesgcm tunnel session carries the CNSA profile;
// otp is explicitly non-CNSA, and plain carries no protection at all. The
// ruled qualification is the PRD's own — CNSA 2.0 key-establishment/
// symmetric, partial — and the partial list names what actually ran: the
// record-layer derivation the policy in force performs (aesgcm expands the
// tunnel keys, otp derives its direction pads), and, when a suite ran, the
// signature pair the negotiated suite fixes. The observed clause then reports
// the operation, the negotiated suite, the cipher policy, what became of the
// peer's identity, the seed inputs consumed with the record-layer derivation
// rewritten to follow the policy in force, and the module mode. For a run
// observed under suite 0x02 the clauses additionally restrict the hybrid claim
// to that observed session, name X25519 as a guard against a classical break
// of ML-KEM, cite the local x25519_ephemeral fingerprint when one was
// observed, and report the Go toolchain and crypto/fips140 module iteration at
// record time — never a hard-coded version. Negative
// observations (plain, a standalone seed-source run, a build without an
// enforced FIPS mode) change the profile text rather than being papered
// over.
func ComplianceProfile(obs ComplianceObservation) string {
	var observed []string
	observed = append(observed, "operation "+obs.Operation)
	if obs.Suite != "" {
		kem := obs.Suite
		switch obs.Suite {
		case "0x01":
			kem = obs.Suite + " (ML-KEM-1024)"
		case "0x02":
			kem = obs.Suite + " (ML-KEM-1024 + X25519)"
		}
		observed = append(observed, "negotiated suite "+kem)
	} else {
		observed = append(observed, "negotiated suite none")
	}
	if obs.Operation == "seed-source" {
		// A standalone seed-source run performs no cipher: its configured
		// policy is a configuration fact, not an operation it ran under.
		observed = append(observed, "configured cipher policy "+obs.Policy)
	} else {
		observed = append(observed, "cipher policy "+obs.Policy)
	}
	observed = append(observed, peerIdentityClause(obs)...)
	if rendered := renderSeedInput(obs); rendered != "" {
		observed = append(observed, "seed input "+rendered)
	} else {
		observed = append(observed, "seed input none")
	}
	if obs.Suite == "0x02" {
		// The hybrid claim covers this observed session only — it is never
		// generalized from the negotiated suite byte alone (PRD success
		// metric: hybrid claims are restricted to observed 0x02 sessions) —
		// and X25519 is named for what it is: a hedge against a classical
		// break of ML-KEM, never a quantum backstop.
		observed = append(observed,
			"X25519 guards against a classical break of ML-KEM; the hybrid claim covers this observed session only")
		if obs.X25519Ephemeral != "" {
			observed = append(observed, "local x25519_ephemeral "+obs.X25519Ephemeral)
		}
		// The toolchain facts are reported at record time — the Go toolchain
		// version and the crypto/fips140 module iteration — never a hard-coded
		// version, so the profile stays true on any build.
		observed = append(observed,
			"Go toolchain "+runtime.Version()+" with crypto/fips140 module iteration "+fips140.Version())
	}
	if obs.FIPSModeEnforced {
		observed = append(observed, "FIPS 140-3 mode enforced")
	} else {
		observed = append(observed, "FIPS 140-3 mode not enforced")
	}
	// The kernel data path is a SEPARATE observation from the module FIPS mode
	// above: it reports what the kernel's own security association and kernel
	// knobs actually were at record time, never letting either FIPS observation
	// imply the other. It is emitted only for a kernel-ESP session (one that
	// carries a kernel release observed from the kernel itself); a userspace
	// session or a seed-source run emits no kernel clause at all.
	if obs.KernelRelease != "" {
		observed = append(observed, kernelDataPathClause(obs))
	}
	tail := strings.Join(observed, ", ")
	if obs.Operation == "seed-source" {
		// The run performed no cipher and no key establishment: the head
		// says so instead of borrowing a claim from the configured policy.
		return "no cipher operation performed (observed: " + tail + ")"
	}
	switch obs.Policy {
	case "aesgcm":
		claims := []string{recordLayerClaim(obs.Policy)}
		if ka := complianceKAClaim(obs.Suite); ka != "" {
			claims = append(claims, ka)
		}
		if sig := complianceSigClaim(obs.SigAlg); sig != "" {
			claims = append(claims, sig)
		}
		return "CNSA 2.0 key-establishment/symmetric (partial: " + joinComplianceClaims(claims) +
			" outside the CNSA 2.0 claim; observed: " + tail + ")"
	case "otp":
		return "non-CNSA (observed: " + tail + ")"
	default:
		return "none (observed: " + tail + ")"
	}
}

// recordLayerPhrases lists the record-layer derivation claims a caller's seed
// input string may carry. The renderer rewrites them to follow the policy in
// force, so no caller can reintroduce a claim the policy does not perform.
var recordLayerPhrases = []string{
	"HMAC-SHA256 tunnel-key expansion",
	"HMAC-SHA256 direction OTP pad derivation",
}

// recordLayerClaim names what the record layer actually derives from the
// session seed under the policy in force: aesgcm expands the tunnel keys,
// otp derives its per-direction pads through the same HMAC-SHA256
// construction, and plain derives no keys from the seed at all (its
// handshake MAC uses the fixed all-zero key).
func recordLayerClaim(policy string) string {
	switch policy {
	case "aesgcm":
		return "HMAC-SHA256 tunnel-key expansion"
	case "otp":
		return "HMAC-SHA256 direction OTP pad derivation"
	default:
		return "record layer derives no keys from the seed"
	}
}

// renderSeedInput renders the seed-input clause from what the run consumed
// plus what the record layer actually derives under the policy in force. The
// caller's string may carry a derivation claim; the renderer strips it and
// appends the claim the policy performs, so a plain session never claims a
// tunnel-key expansion it does not perform. A standalone seed-source run
// performs no cipher and no record layer at all, so it carries no derivation
// claim.
func renderSeedInput(obs ComplianceObservation) string {
	input := obs.SeedInput
	for _, phrase := range recordLayerPhrases {
		input = strings.ReplaceAll(input, ", "+phrase, "")
	}
	if obs.Operation == "seed-source" {
		return input
	}
	claim := recordLayerClaim(obs.Policy)
	if input != "" {
		return input + ", " + claim
	}
	return claim
}

// peerIdentityClause states what became of the peer's identity: verified
// against configured trust (with the client's pin assertion reported as the
// disclosure it is), or absent.
//
// A presented-but-unverified shape once existed here, and no shipped
// configuration can reach it: an admitted daemon session always verifies the
// presented pair against its configured ring before recording (daemon_run.go
// sets both presented and verified), and a standalone seed-source run has no
// peer identity at all. Presentation without a pin assertion is a disclosure
// (contract §1), not verification — which is why the verified-only shape
// carries it instead of any unverified shape papering over it. The field
// PeerIdentityPresented stays so callers keep reporting what they observed;
// the renderer simply never claims verification for a presentation it could
// not verify.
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
	default:
		return []string{"no peer identity"}
	}
}

// kernelSASaltOctets is the size of the GCM salt that trails the AES key in an
// RFC 4106 AEAD key blob. The kernel's rfc4106 setkey parses a 36-octet blob as
// the 32-octet AES-256 key first and the 4-octet salt last, so the key width is
// the blob length minus these four octets, times eight.
const kernelSASaltOctets = 4

// kernelSAKeyBits decodes the kernel's observed key-blob length into the key's
// width in bits. A 36-octet RFC 4106 blob carries a 32-octet AES-256 key (256
// bits) plus a 4-octet GCM salt, so the key width is (blob - salt) * 8. The
// decode is defensive: a blob too small to carry the salt yields zero rather
// than a negative width.
func kernelSAKeyBits(keyBytes int) int {
	if keyBytes <= kernelSASaltOctets {
		return 0
	}
	return (keyBytes - kernelSASaltOctets) * 8
}

// kernelDataPathClause renders the observed kernel data path of a kernel-ESP
// session. Every value is the kernel's own read-back at record time, recorded
// verbatim-whatever-it-is and never asserted equal to any expected value; the
// replay window is the kernel's CONFIGURED window field, not its statistics
// copy (which always reads zero). "esn off" is a literal because the production
// shape never installs an extended sequence number. The kernel-fips and lockdown
// values are the kernel's own knobs and stay separate from the Go module's FIPS
// mode, so neither observation implies the other.
func kernelDataPathClause(obs ComplianceObservation) string {
	return fmt.Sprintf(
		"kernel data path observed: %s key %d-bit icv %d-bit replay window %d esn off on kernel %s, kernel-fips %s, lockdown %s",
		obs.KernelSAAlgo,
		kernelSAKeyBits(obs.KernelSAKeyBytes),
		obs.KernelSAICVBits,
		obs.KernelSAReplayWindow,
		obs.KernelRelease,
		obs.KernelCryptoFIPS,
		obs.KernelLockdown,
	)
}

// complianceKAClaim names the observed suite's key-agreement contribution as
// the compliance claim it belongs outside of, empty for the suites whose
// agreement the claim already covers. The wording is parallel to
// complianceSigClaim's: the algorithm pair and what it does, nothing more.
func complianceKAClaim(suite string) string {
	switch suite {
	case "0x02":
		return "ML-KEM-1024/X25519 hybrid key agreement"
	default:
		return ""
	}
}

// joinComplianceClaims joins the outside-the-claim list in the shape the
// stamp has always used: a lone claim bare, two joined by "and", three or
// more comma-separated with the final "and".
func joinComplianceClaims(claims []string) string {
	if len(claims) == 1 {
		return claims[0]
	}
	return strings.Join(claims[:len(claims)-1], ", ") + " and " + claims[len(claims)-1]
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

// SuiteString names the full suite a record covers in one line: the module
// path and the link-time stamped module version (the same identity --version
// reports), the identity algorithm the ring admits, the negotiated
// key-establishment suite worded exactly as ComplianceProfile words it, and
// the Go toolchain and crypto/fips140 module iteration observed at record
// time — never a hard-coded version. ComplianceProfile reports one operation
// as observed; SuiteString names the suite. The evidence record carries this
// line uninterpreted.
func SuiteString(obs ComplianceObservation) string {
	kem := "none"
	switch obs.Suite {
	case "":
	case "0x01":
		kem = obs.Suite + " (ML-KEM-1024)"
	case "0x02":
		kem = obs.Suite + " (ML-KEM-1024 + X25519)"
	default:
		kem = obs.Suite
	}
	return "github.com/deagy/burrow " + buildVersion +
		" identity " + auth.RingV2Algorithm +
		" suite " + kem +
		" Go " + runtime.Version() +
		" crypto/fips140 module iteration " + fips140.Version()
}

// identityLifecycle renders the accepted session's identity truth for the
// evidence record: the ring's own verdict row for the accepted key at the
// deciding clock (the daemon's one verdict reporter, RingKeyVerdicts), the
// enforcement mode in force, and the deciding clock itself. It returns nil —
// the block stays absent — when no ring verdict identifies the session's key,
// because a field no test can prove is populated is worse than no field.
func (r *DaemonRunner) identityLifecycle(sess *auth.Session) *seedlayer.IdentityLifecycle {
	if r.KeyRing == nil || sess == nil {
		return nil
	}
	ring, _, _ := r.KeyRing.Snapshot()
	if ring == nil {
		return nil
	}
	now := r.identityNow()
	var match *StatusRingKey
	rows := RingKeyVerdicts(ring, now, 0)
	for i := range rows {
		if rows[i].ID != sess.ClientID {
			continue
		}
		if sess.ClientIdentityFingerprint != "" &&
			rows[i].Fingerprint == "sha384:"+sess.ClientIdentityFingerprint {
			match = &rows[i]
			break
		}
		if match == nil {
			match = &rows[i]
		}
	}
	if match == nil {
		return nil
	}
	return &seedlayer.IdentityLifecycle{
		ClientID:    sess.ClientID,
		Selector:    match.Selector,
		Fingerprint: match.Fingerprint,
		NotBefore:   match.NotBefore,
		NotAfter:    match.NotAfter,
		Revoked:     match.Revoked,
		State:       match.State,
		EnforceMode: r.revocationPolicy(),
		DaemonClock: now.UTC().Format(time.RFC3339),
		PinAsserted: sess.Pinned,
	}
}
