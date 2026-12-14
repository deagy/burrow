package runner

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// espsession.go is the session-level ESP keying exchange: the announce/confirm
// handshake over the sealed control stream, the two direction keys derived
// from the announced SPIs, and the kernel install through the installer seam.
// It is decoupled from the daemon — RunESPSession takes a spec and a sealed
// io.ReadWriter and returns the installed identity, so unit tests inject a
// fake installer and a net.Pipe pair without a daemon, a tun, or a socket.
//
// The exchange is strict fail-closed (owner's ruling of 2026-12-13):
// announce-then-confirm, any failure refuses the ESP session by a named
// error, and no silent userspace fallback exists — a refused exchange leaves
// nothing installed behind (best-effort rollback deletes by selector).
//
// Both sides send first on every record pair, so neither read blocks on a
// peer that is still writing: announce-send before announce-read, and
// confirm-send before confirm-read.

// ESPRole is which end of the ESP session this instance runs as. The role
// decides which announced SPI is the C2S one: the client's outbound SA is the
// c2s one, the server's outbound SA is the s2c one — the SPI-to-direction
// pairing is the splice-defense backbone (owner's ruling of 2026-12-13).
type ESPRole uint8

const (
	// ESPRoleClient is the initiator end of the session.
	ESPRoleClient ESPRole = 1
	// ESPRoleServer is the responder end of the session.
	ESPRoleServer ESPRole = 2
)

// ESPInstaller is the install seam the keying exchange consumes: the methods
// RunESPSession and the rekey reprogramming watcher need from the kernel XFRM
// plane. *xfrm.Installer satisfies it directly — same method names and
// signatures — so no adapter is needed; unit tests inject a fake that records
// what was installed. UpdateOutPolicy and DeleteSAOne serve the lossless rekey
// lane: the OUT policy template reqid switches in place, and a single SA is
// deleted by exact identity during the grace window (owner's ruling of
// 2026-12-13). StateGetOne and StateGetOwned are the stats-loss mitigation:
// the session reads each deleted SA's cumulative kernel counters before the
// delete, so deleting an SA never loses its accumulated counts.
type ESPInstaller interface {
	InstallSA(mat xfrm.SAMaterial) error
	InstallPolicy(spec xfrm.PolicySpec) error
	DeleteSA(sel xfrm.Selector) error
	DeletePolicy(sel xfrm.Selector) error
	UpdateOutPolicy(spec xfrm.PolicySpec) error
	DeleteSAOne(sel xfrm.Selector, reqid int, spi uint32) error
	StateGetOne(sel xfrm.Selector, reqid int, spi uint32) (xfrm.SAStats, error)
	StateGetOwned(sel xfrm.Selector) ([]xfrm.SAStats, error)
}

// ESPSessionError names the step of the exchange that failed, mirroring
// probe.ProbeError: the caller can tell which half of the handshake died
// without parsing the message.
type ESPSessionError struct {
	Step string
	Err  error
}

// Error renders the failed step and the underlying cause.
func (e *ESPSessionError) Error() string {
	return fmt.Sprintf("esp session: %s: %v", e.Step, e.Err)
}

// Unwrap exposes the underlying cause for errors.Is/As.
func (e *ESPSessionError) Unwrap() error { return e.Err }

// errESPKeyClosed maps a clean EOF before a full keying record to the
// "stream closed" message; tests match it with errors.Is.
var errESPKeyClosed = errors.New("esp session: stream closed before keying record")

// ESPSessionSpec is everything one exchange needs: the role, the fresh
// per-session epoch seed and epoch that carry the key derivation, the outer
// peer addresses the SAs ride between, the inner endpoints for the policy
// selectors, the ownership range, the encap ports, the lifetimes, the sealed
// control stream, and the installer seam.
//
// The inner endpoints mirror netinfo.go's assigned-address fields:
// ClientInnerV4/ClientInnerV6 are the client's assigned inner addresses;
// ServerInnerV4/ServerInnerV6 are the server's inner endpoint. A zero v6
// means that stack is off for this session; a half-set v6 pair is refused.
type ESPSessionSpec struct {
	// Role decides which announced SPI is the C2S one.
	Role ESPRole
	// EpochSeed is the fresh per-session seed the direction keys derive
	// from. It is caller-owned and never erased here: the seed outlives the
	// exchange (pkg/auth documents that it stays the caller's).
	EpochSeed []byte
	// Epoch is the epoch number the derivation folds into its label.
	Epoch uint32
	// OuterLocal and OuterRemote are the outer peer addresses: the outbound
	// SA carries them as-is, the inbound SA swapped.
	OuterLocal  netip.Addr
	OuterRemote netip.Addr
	// ClientInnerV4/ClientInnerV6 are the client's assigned inner addresses;
	// ServerInnerV4/ServerInnerV6 are the server's inner endpoint. Each is
	// bound as a /32|/128 host route in the policy selectors: the
	// spoof/isolation ruling binds the inner source to the peer's assigned
	// address only (owner's ruling of 2026-12-13).
	ClientInnerV4 netip.Addr
	ClientInnerV6 netip.Addr
	ServerInnerV4 netip.Addr
	ServerInnerV6 netip.Addr
	// Attach is the xfrm-interface binding both policy pairs carry.
	Attach xfrm.AttachSpec
	// Selector is the ownership range every token this exchange assigns falls
	// inside; deletion works through it alone, never a flush.
	Selector xfrm.Selector
	// EncapSport and EncapDstPort are the UDP ports the espinudp encap rides:
	// both SAs carry them as sport and destination port, and the encap socket
	// binds the same pair. Zero leaves both unset, which installs bare ESP
	// with no encap template (the unit-test shape); production sets the
	// 4500/4500 convention the NAT-T drain witnesses.
	EncapSport   uint16
	EncapDstPort uint16
	// SoftLifetimeSeconds and HardLifetimeSeconds are the SA lifetimes.
	SoftLifetimeSeconds uint32
	HardLifetimeSeconds uint32
	// Conn is the sealed control stream the keying records ride.
	Conn io.ReadWriter
	// Installer is the install seam the exchange installs through.
	Installer ESPInstaller
}

// ESPSession is the installed identity of one completed exchange: the two
// SPIs, the outbound SA's reqid, and the selector everything was installed
// under. Teardown deletes by selector; nothing else is needed to erase the
// session. The key material is erased after install (see RunESPSession), so
// the session holds no clear keys.
//
// The session also keeps cumulative per-session SA counters: every delete site
// reads the deleted SA's kernel counters before the delete and accumulates
// them here, so deleting an SA does not lose its accumulated counts (owner's
// ruling of 2026-12-13). The counters are read-only observations for
// diagnostics; full /status observability naming is a later step.
type ESPSession struct {
	Role     ESPRole
	OwnSPI   uint32
	PeerSPI  uint32
	ReqID    int
	Selector xfrm.Selector

	installer ESPInstaller

	// statsMu guards the cumulative counters against concurrent readers and
	// delete sites recording.
	statsMu sync.Mutex
	// cumBytes, cumPackets, cumReplayWindow, cumReplay, cumFailed are the
	// cumulative kernel counters across every SA this session deleted.
	cumBytes        uint64
	cumPackets      uint64
	cumReplayWindow uint32
	cumReplay       uint32
	cumFailed       uint32
}

// SAStatsCumulative is the session's accumulated kernel counters across every
// SA it deleted. The field names keep the kernel's own counter names (see
// xfrm.SAStats): Bytes and Packets are cumulative processed totals,
// ReplayWindow counts frames seen inside the replay window, Replay counts
// replay events, Failed counts integrity-check failures.
type SAStatsCumulative struct {
	Bytes        uint64
	Packets      uint64
	ReplayWindow uint32
	Replay       uint32
	Failed       uint32
}

// CumulativeSAStats returns the accumulated kernel counters across every SA
// this session deleted.
func (s *ESPSession) CumulativeSAStats() SAStatsCumulative {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	return SAStatsCumulative{
		Bytes:        s.cumBytes,
		Packets:      s.cumPackets,
		ReplayWindow: s.cumReplayWindow,
		Replay:       s.cumReplay,
		Failed:       s.cumFailed,
	}
}

// RecordSAStats accumulates one SA's kernel counters into the session's
// cumulative totals. Delete sites call it BEFORE deleting the SA so the counts
// survive the delete.
func (s *ESPSession) RecordSAStats(st xfrm.SAStats) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	s.cumBytes += st.Bytes
	s.cumPackets += st.Packets
	s.cumReplayWindow += st.ReplayWindow
	s.cumReplay += st.Replay
	s.cumFailed += st.Failed
}

// recordOwnedStats reads every SA the selector carries and accumulates their
// counters. It is best-effort: a read fault or an empty range leaves the
// cumulative totals untouched, never failing the teardown itself.
func (s *ESPSession) recordOwnedStats() {
	stats, err := s.installer.StateGetOwned(s.Selector)
	if err != nil {
		return
	}
	for _, st := range stats {
		s.RecordSAStats(st)
	}
}

// Teardown deletes every SA and policy the session installed, by selector
// only — never a flush (owner's ruling of 2026-12-13): foreign state outside
// the range survives untouched. Idempotent: deleting an empty range is a
// no-op, so calling it twice is safe. The session reads the SAs' cumulative
// kernel counters BEFORE the delete, so deleting never loses the counts.
func (s *ESPSession) Teardown() error {
	s.recordOwnedStats()
	if err := s.installer.DeleteSA(s.Selector); err != nil {
		return fmt.Errorf("esp session: teardown delete SAs: %w", err)
	}
	if err := s.installer.DeletePolicy(s.Selector); err != nil {
		return fmt.Errorf("esp session: teardown delete policies: %w", err)
	}
	return nil
}

// WriteESPKeyRecord writes one keying record on the sealed control stream as
// a single write: the record codec validates version and kind before any I/O,
// so a bad record never reaches the wire.
func WriteESPKeyRecord(w io.Writer, rec tunnel.ESPKeyRecord) error {
	b, err := tunnel.EncodeESPKeyRecord(rec)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadESPKeyRecord reads exactly one keying record from the sealed stream: a
// clean EOF before any byte maps to errESPKeyClosed, a partial record is a
// truncated-frame error naming how many bytes arrived, and any other read
// error is surfaced as-is. The record is decoded from the bytes read — never
// re-encoded — so what the peer sent is what the exchange judges.
func ReadESPKeyRecord(r io.Reader) (tunnel.ESPKeyRecord, error) {
	var buf [tunnel.ESPKeyLen]byte
	n, err := io.ReadFull(r, buf[:])
	if err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return tunnel.ESPKeyRecord{}, fmt.Errorf("%w", errESPKeyClosed)
		case errors.Is(err, io.ErrUnexpectedEOF):
			return tunnel.ESPKeyRecord{}, fmt.Errorf("esp session: truncated keying record (got %d of %d bytes)", n, tunnel.ESPKeyLen)
		default:
			return tunnel.ESPKeyRecord{}, fmt.Errorf("esp session: read keying record: %w", err)
		}
	}
	rec, err := tunnel.DecodeESPKeyRecord(buf[:])
	if err != nil {
		return tunnel.ESPKeyRecord{}, err
	}
	return rec, nil
}

// RunESPSession runs one ESP keying exchange: generate the own outbound SPI,
// announce it and read the peer's, derive both direction keys from the
// announced SPIs, install the outbound SA, the inbound SA, and the policy
// pairs through the seam, then confirm and read the peer's confirm. Any
// failure refuses the session by a named step and rolls back whatever was
// installed (best-effort delete-by-selector).
//
// The sealed stream is an io.ReadWriter, so a read cannot be interrupted by
// ctx mid-exchange; cancellation surfaces as stream death when the caller
// closes Conn. ctx is checked at entry so a dead context refuses before any
// I/O happens.
func RunESPSession(ctx context.Context, spec ESPSessionSpec) (*ESPSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, &ESPSessionError{Step: "context", Err: err}
	}
	if err := validateESPSessionSpec(spec); err != nil {
		return nil, &ESPSessionError{Step: "spec", Err: err}
	}

	ownSPI, err := generateESPSPI()
	if err != nil {
		return nil, &ESPSessionError{Step: "spi", Err: err}
	}

	peerSPI, err := exchangeAnnounce(spec.Conn, ownSPI)
	if err != nil {
		return nil, err
	}

	ownDir, peerDir := espDirectionPairing(spec.Role)
	ownMat, err := auth.DeriveESPSAKey(spec.EpochSeed, spec.Epoch, ownSPI, ownDir)
	if err != nil {
		return nil, &ESPSessionError{Step: "derive", Err: err}
	}
	peerMat, err := auth.DeriveESPSAKey(spec.EpochSeed, spec.Epoch, peerSPI, peerDir)
	if err != nil {
		return nil, &ESPSessionError{Step: "derive", Err: err}
	}

	if err := installESPState(spec, ownMat, peerMat); err != nil {
		rollbackESPInstall(spec.Installer, spec.Selector)
		return nil, &ESPSessionError{Step: "install", Err: err}
	}

	// Confirm exchange: both sides send first, so neither read blocks on a
	// peer that is still writing.
	if err := WriteESPKeyRecord(spec.Conn, tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: ownSPI}); err != nil {
		rollbackESPInstall(spec.Installer, spec.Selector)
		return nil, &ESPSessionError{Step: "confirm-send", Err: err}
	}
	peerConfirm, err := ReadESPKeyRecord(spec.Conn)
	if err != nil {
		rollbackESPInstall(spec.Installer, spec.Selector)
		return nil, &ESPSessionError{Step: "confirm-read", Err: err}
	}
	if peerConfirm.Kind != tunnel.ESPKeyKindConfirm {
		rollbackESPInstall(spec.Installer, spec.Selector)
		return nil, &ESPSessionError{Step: "confirm-read", Err: fmt.Errorf("peer confirm carries kind %s, want confirm", espKeyName(peerConfirm.Kind))}
	}

	// Erase the key material after install: the material is caller-owned
	// (sa.go), the installer keeps no copy, and the exchange is the last
	// consumer — so the clear keys end here, exactly as the tunnel package
	// erases the roots it expands. The epoch seed stays the caller's and is
	// not erased.
	zeroESPKeyMaterial(ownMat.KeyMaterial)
	zeroESPKeyMaterial(peerMat.KeyMaterial)

	return &ESPSession{
		Role:      spec.Role,
		OwnSPI:    ownSPI,
		PeerSPI:   peerSPI,
		ReqID:     spec.Selector.Lo,
		Selector:  spec.Selector,
		installer: spec.Installer,
	}, nil
}

// exchangeAnnounce writes this side's announce and reads the peer's. Both
// sides send first so neither read blocks on a peer that is still writing.
// The peer's record must be an announce: a confirm or an unknown kind refuses
// the exchange by naming the kind.
func exchangeAnnounce(conn io.ReadWriter, ownSPI uint32) (uint32, error) {
	if err := WriteESPKeyRecord(conn, tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: ownSPI}); err != nil {
		return 0, &ESPSessionError{Step: "announce-send", Err: err}
	}
	rec, err := ReadESPKeyRecord(conn)
	if err != nil {
		return 0, &ESPSessionError{Step: "announce-read", Err: err}
	}
	if rec.Kind != tunnel.ESPKeyKindAnnounce {
		return 0, &ESPSessionError{Step: "announce-read", Err: fmt.Errorf("peer record carries kind %s, want announce", espKeyName(rec.Kind))}
	}
	return rec.SPI, nil
}

// espDirectionPairing returns the (own, peer) direction pair for a role. The
// client's outbound SA carries c2s traffic and the server's outbound carries
// s2c, so the c2s key derives from the client's announced SPI and the s2c key
// from the server's — the SPI-to-direction pairing the splice defense rests
// on (owner's ruling of 2026-12-13: fresh per-session seed plus a per-SPI
// domain).
func espDirectionPairing(role ESPRole) (xfrm.Direction, xfrm.Direction) {
	switch role {
	case ESPRoleClient:
		return xfrm.DirectionC2S, xfrm.DirectionS2C
	case ESPRoleServer:
		return xfrm.DirectionS2C, xfrm.DirectionC2S
	default:
		// Unreachable: spec validation refuses any other role before this
		// runs. The zero directions are refused by the derivation rather than
		// silently derived under one of them.
		return 0, 0
	}
}

// generateESPSPI draws the own outbound SPI from crypto/rand: random per SA,
// never sequential or predictable, so rekey timing stays invisible to an
// on-path observer. Zero is refused — SPI 0 is reserved-invalid, so a zero
// SPI would collide with the reserved space.
func generateESPSPI() (uint32, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("esp session: draw spi: %w", err)
	}
	spi := binary.BigEndian.Uint32(buf[:])
	if spi == 0 {
		return 0, errors.New("esp session: spi 0 is reserved-invalid")
	}
	return spi, nil
}

// validateESPSessionSpec refuses a spec before any I/O or install happens.
// The epoch seed width is deliberately not checked here: the derivation
// refuses it and names the seed (pkg/auth), so a bad seed surfaces at the
// derive step rather than being silently pre-guarded.
func validateESPSessionSpec(spec ESPSessionSpec) error {
	switch spec.Role {
	case ESPRoleClient, ESPRoleServer:
	default:
		return fmt.Errorf("role %d outside the session roles", spec.Role)
	}
	if spec.Conn == nil {
		return errors.New("sealed control stream is required")
	}
	if spec.Installer == nil {
		return errors.New("installer seam is required")
	}
	if !spec.OuterLocal.IsValid() || !spec.OuterRemote.IsValid() {
		return fmt.Errorf("outer addresses must be valid: local %v remote %v", spec.OuterLocal, spec.OuterRemote)
	}
	// One tunnel rides one address family: a mixed pair cannot form an SA.
	if spec.OuterLocal.Is4() != spec.OuterRemote.Is4() {
		return fmt.Errorf("outer address families differ: local %v remote %v", spec.OuterLocal, spec.OuterRemote)
	}
	if !innerEndpointOK(spec.ClientInnerV4) || !innerEndpointOK(spec.ServerInnerV4) {
		return fmt.Errorf("inner v4 endpoints must be valid non-loopback addresses: client %v server %v", spec.ClientInnerV4, spec.ServerInnerV4)
	}
	// The v6 stack participates only when both ends carry it; a half-set v6
	// pair refuses rather than silently dropping one end (the strictness the
	// netinfo record applies to prefix6 without an assignment).
	clientV6 := spec.ClientInnerV6.IsValid()
	serverV6 := spec.ServerInnerV6.IsValid()
	if clientV6 != serverV6 {
		return fmt.Errorf("v6 inner endpoints must both be set or both unset: client %v server %v", spec.ClientInnerV6, spec.ServerInnerV6)
	}
	if clientV6 && (!innerEndpointOK(spec.ClientInnerV6) || !innerEndpointOK(spec.ServerInnerV6)) {
		return fmt.Errorf("inner v6 endpoints must be valid non-loopback addresses: client %v server %v", spec.ClientInnerV6, spec.ServerInnerV6)
	}
	if spec.Selector.Lo > spec.Selector.Hi {
		return fmt.Errorf("selector range [%d, %d] is empty", spec.Selector.Lo, spec.Selector.Hi)
	}
	// The two SA reqids (outbound and inbound) must both fall inside the
	// ownership range, so deletion by selector reaches every token.
	if spec.Selector.Lo+1 > spec.Selector.Hi {
		return fmt.Errorf("selector range [%d, %d] cannot carry the two SA reqids", spec.Selector.Lo, spec.Selector.Hi)
	}
	// Encap ports ride together or not at all: half-set ports would install
	// bare ESP while the encap socket waits for a wrapped shape.
	if (spec.EncapSport == 0) != (spec.EncapDstPort == 0) {
		return fmt.Errorf("encap ports must both be set or both unset: sport %d dport %d", spec.EncapSport, spec.EncapDstPort)
	}
	if spec.SoftLifetimeSeconds == 0 || spec.HardLifetimeSeconds == 0 {
		return fmt.Errorf("lifetimes must be non-zero: soft %d hard %d", spec.SoftLifetimeSeconds, spec.HardLifetimeSeconds)
	}
	return nil
}

// installESPState installs the outbound SA, the inbound SA, and the policy
// pairs through the seam. The outbound SA carries the own SPI with the
// own-direction key and the outer pair as-is; the inbound SA carries the peer
// SPI with the peer-direction key and the outer pair swapped. The policy pairs
// bind the inner endpoints per role: OUT from the own inner endpoint to the
// peer's, IN from the peer's assigned inner address only (the
// spoof/isolation ruling).
func installESPState(spec ESPSessionSpec, ownMat, peerMat xfrm.SAMaterial) error {
	out := ownMat
	out.Src = spec.OuterLocal
	out.Dst = spec.OuterRemote
	out.ReqID = spec.Selector.Lo
	// Mark stays zero-filled by the derivation contract and is never
	// serialized: kernel law forces mark-free SAs under the xfrm-interface
	// topology (owner's ruling of 2026-12-13).
	out.Ifid = uint32(spec.Attach.IFID)
	out.EncapSport = spec.EncapSport
	out.EncapDstPort = spec.EncapDstPort
	out.SoftLifetimeSeconds = spec.SoftLifetimeSeconds
	out.HardLifetimeSeconds = spec.HardLifetimeSeconds

	in := peerMat
	in.Src = spec.OuterRemote
	in.Dst = spec.OuterLocal
	in.ReqID = spec.Selector.Lo + 1
	in.Ifid = uint32(spec.Attach.IFID)
	in.EncapSport = spec.EncapSport
	in.EncapDstPort = spec.EncapDstPort
	in.SoftLifetimeSeconds = spec.SoftLifetimeSeconds
	in.HardLifetimeSeconds = spec.HardLifetimeSeconds

	if err := spec.Installer.InstallSA(out); err != nil {
		return err
	}
	if err := spec.Installer.InstallSA(in); err != nil {
		return err
	}

	ownV4, peerV4 := espInnerPair(spec, false)
	v4Pair := xfrm.PolicySpec{
		Src: innerIPNet(ownV4),
		Dst: innerIPNet(peerV4),
		// The IN side binds the peer's assigned inner address only: the
		// isolation ruling drops a client claiming another's inner source
		// (owner's ruling of 2026-12-13).
		InSrc: innerIPNet(peerV4),
		InDst: innerIPNet(ownV4),
		ReqID: spec.Selector.Lo,
		// The IN template points at the inbound SA's reqid: tunnel-mode
		// decapsulation requires a matching policy (owner's ruling of
		// 2026-12-13, kernel-law verified).
		InReqID:     spec.Selector.Lo + 1,
		OuterLocal:  spec.OuterLocal,
		OuterRemote: spec.OuterRemote,
		Attach:      spec.Attach,
	}
	if err := spec.Installer.InstallPolicy(v4Pair); err != nil {
		return err
	}

	// The v6 pair rides only when both ends carry the v6 stack; it carries
	// the same reqids and endpoints, distinguished by its inner selectors.
	if spec.ClientInnerV6.IsValid() && spec.ServerInnerV6.IsValid() {
		ownV6, peerV6 := espInnerPair(spec, true)
		v6Pair := xfrm.PolicySpec{
			Src:         innerIPNet(ownV6),
			Dst:         innerIPNet(peerV6),
			InSrc:       innerIPNet(peerV6),
			InDst:       innerIPNet(ownV6),
			ReqID:       spec.Selector.Lo,
			InReqID:     spec.Selector.Lo + 1,
			OuterLocal:  spec.OuterLocal,
			OuterRemote: spec.OuterRemote,
			Attach:      spec.Attach,
		}
		if err := spec.Installer.InstallPolicy(v6Pair); err != nil {
			return err
		}
	}
	return nil
}

// espInnerPair returns the (own, peer) inner endpoints for a role and stack:
// the client's own endpoint is the client's assigned address, the server's own
// endpoint is the server's inner address.
func espInnerPair(spec ESPSessionSpec, v6 bool) (netip.Addr, netip.Addr) {
	if v6 {
		switch spec.Role {
		case ESPRoleClient:
			return spec.ClientInnerV6, spec.ServerInnerV6
		case ESPRoleServer:
			return spec.ServerInnerV6, spec.ClientInnerV6
		}
		return netip.Addr{}, netip.Addr{}
	}
	switch spec.Role {
	case ESPRoleClient:
		return spec.ClientInnerV4, spec.ServerInnerV4
	case ESPRoleServer:
		return spec.ServerInnerV4, spec.ClientInnerV4
	}
	return netip.Addr{}, netip.Addr{}
}

// innerIPNet binds one inner endpoint as the /32|/128 host route the policy
// selectors carry: the spoof/isolation ruling binds the inner source to the
// assigned address only, so a host route — not a prefix — is the shape.
func innerIPNet(addr netip.Addr) *net.IPNet {
	var ip net.IP
	bits := 32
	if addr.Is4() {
		v4 := addr.As4()
		ip = net.IP(v4[:])
	} else {
		v6 := addr.As16()
		ip = net.IP(v6[:])
		bits = 128
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
}

// rollbackESPInstall deletes everything the selector owns after a failed
// install or confirm step, best-effort: the exchange refuses the session and
// leaves no half-installed state behind. DeleteSA/DeletePolicy are
// selector-scoped, so foreign state survives (owner's ruling of 2026-12-13).
func rollbackESPInstall(installer ESPInstaller, sel xfrm.Selector) {
	_ = installer.DeleteSA(sel)
	_ = installer.DeletePolicy(sel)
}

// espKeyName names a keying record kind for refusal messages: a confirm or an
// unknown kind is named rather than shown as a bare number.
func espKeyName(kind byte) string {
	switch kind {
	case tunnel.ESPKeyKindAnnounce:
		return "announce"
	case tunnel.ESPKeyKindConfirm:
		return "confirm"
	case tunnel.ESPKeyKindSwitched:
		return "switched"
	default:
		return fmt.Sprintf("unknown (%d)", kind)
	}
}

// zeroESPKeyMaterial erases the key material in place: the material is
// caller-owned (sa.go), the installer keeps no copy, and the exchange is the
// last consumer — so the clear keys end here, exactly as the tunnel package
// erases the roots it expands.
func zeroESPKeyMaterial(key []byte) {
	for i := range key {
		key[i] = 0
	}
}

// innerEndpointOK reports whether an inner endpoint is a usable address:
// valid, not unspecified, not loopback.
func innerEndpointOK(addr netip.Addr) bool {
	return addr.IsValid() && !addr.IsUnspecified() && !addr.IsLoopback()
}
