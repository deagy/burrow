//go:build !linux

package xfrm

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"

	"github.com/vishvananda/netlink"
)

// This file is the non-linux stub surface for the kernel XFRM control plane.
// The linux-only files (installer.go, monitor.go, probe.go, stats.go,
// enumerate.go) carry //go:build linux because they import netlink/nl/netns/
// unix/syscall symbols that only exist on linux; this file keeps the package's
// exported surface type-checking on every other platform so the cross-compile
// build and vet gates pass without a kernel XFRM plane to talk to.
//
// Every control-surface method returns the single named errUnsupported, wrapped
// with the running platform name: the kernel XFRM plane is linux-only, so there
// is no real install, delete, enumerate, probe, subscribe, or stats read here.
// The types mirror the linux definitions field-for-field so caller code that
// builds a Selector, AttachSpec, PolicySpec, Event, or SAStats compiles
// unchanged (owner's ruling of 2026-12-13/2026-12-14).
//
// The netlink import is required for signature identity: ListSAs and
// ListPolicies return []netlink.XfrmState / []netlink.XfrmPolicy, and Probe
// takes *netlink.Handle. netlink ships non-linux stub types for those (its own
// xfrm_unspecified.go and handle_unspecified.go) and compiles on windows, so
// the signatures match the linux files without pulling in any linux-only
// dependency.

// errUnsupported is the single named error every xfrm control-surface stub
// returns on non-linux platforms. The wrapper names the running platform, so a
// caller sees "xfrm: <GOOS>: xfrm control surface is linux-only".
var errUnsupported = errors.New("xfrm control surface is linux-only")

// unsupportedError wraps errUnsupported with the running platform name,
// mirroring the pkg/tun house pattern (fmt.Errorf("<pkg>: %s: %w",
// runtime.GOOS, ErrUnsupported)).
func unsupportedError() error {
	return fmt.Errorf("xfrm: %s: %w", runtime.GOOS, errUnsupported)
}

// ErrStateNotFound mirrors the linux stats.go sentinel so callers that match a
// missing-SA read with errors.Is compile on non-linux platforms. The stub never
// returns it: there is no kernel SAD to read here, so the control surface
// surfaces errUnsupported instead.
var ErrStateNotFound = errors.New("xfrm: state not found in selector")

// Selector mirrors the linux installer.go ownership range: Lo and Hi bound the
// reqid range the owned objects carry, and IfID is the xfrm-interface ID (zero
// leaves the if_id check open).
type Selector struct {
	Lo   int
	Hi   int
	IfID int
}

// AttachSpec mirrors the linux installer.go xfrm-interface binding a policy
// pair attaches to.
type AttachSpec struct {
	IFIndex int
	IFID    int
}

// PolicySpec mirrors the linux installer.go one-peer policy pair: the selectors
// the pair covers, the reqids the templates point at, the outer endpoints the
// OUT template rides, and the xfrm-interface attach binding.
type PolicySpec struct {
	Src         *net.IPNet
	Dst         *net.IPNet
	ReqID       int
	InReqID     int
	OuterLocal  netip.Addr
	OuterRemote netip.Addr
	Attach      AttachSpec
	InSrc       *net.IPNet
	InDst       *net.IPNet
}

// Installer mirrors the linux installer.go install seam. The linux version
// holds an unexported netlink handle; the stub holds nothing because there is
// no kernel plane to bind to. *Installer still satisfies the runner
// ESPInstaller interface, so the seam type-checks on every platform.
type Installer struct{}

// NewInstaller mirrors the linux constructor. On non-linux platforms it returns
// the errUnsupported wrapped with the platform name; there is no netlink handle
// to open.
func NewInstaller() (*Installer, error) {
	return &Installer{}, unsupportedError()
}

// Close is a no-op stub: there is no netlink handle to release.
func (inst *Installer) Close() {}

// InstallSA is a stub: the kernel XFRM plane is linux-only.
func (inst *Installer) InstallSA(mat SAMaterial) error {
	return unsupportedError()
}

// InstallPolicy is a stub: the kernel XFRM plane is linux-only.
func (inst *Installer) InstallPolicy(spec PolicySpec) error {
	return unsupportedError()
}

// DeleteSA is a stub: the kernel XFRM plane is linux-only.
func (inst *Installer) DeleteSA(sel Selector) error {
	return unsupportedError()
}

// DeletePolicy is a stub: the kernel XFRM plane is linux-only.
func (inst *Installer) DeletePolicy(sel Selector) error {
	return unsupportedError()
}

// UpdateOutPolicy is a stub: the kernel XFRM plane is linux-only.
func (inst *Installer) UpdateOutPolicy(spec PolicySpec) error {
	return unsupportedError()
}

// DeleteSAOne is a stub: the kernel XFRM plane is linux-only.
func (inst *Installer) DeleteSAOne(sel Selector, reqid int, spi uint32) error {
	return unsupportedError()
}

// ListSAs is a stub: there is no kernel SAD to enumerate. The netlink.XfrmState
// return type keeps the signature identical to the linux enumerate.go.
func (inst *Installer) ListSAs(sel Selector) ([]netlink.XfrmState, error) {
	return nil, unsupportedError()
}

// ListPolicies is a stub: there is no kernel policy database to enumerate. The
// netlink.XfrmPolicy return type keeps the signature identical to the linux
// enumerate.go.
func (inst *Installer) ListPolicies(sel Selector) ([]netlink.XfrmPolicy, error) {
	return nil, unsupportedError()
}

// StateGetOne is a stub: there are no kernel SA counters to read. It returns
// the zero SAStats paired with errUnsupported.
func (inst *Installer) StateGetOne(sel Selector, reqid int, spi uint32) (SAStats, error) {
	return SAStats{}, unsupportedError()
}

// StateGetOwned is a stub: there are no kernel SA counters to read.
func (inst *Installer) StateGetOwned(sel Selector) ([]SAStats, error) {
	return nil, unsupportedError()
}

// EventKind mirrors the linux monitor.go XFRM multicast notification kind.
type EventKind uint8

const (
	// EventExpire is a lifetime expiry notification: the kernel reports an SA
	// reaching its soft or hard lifetime.
	EventExpire EventKind = iota
	// EventAcquire is a kernel SA-acquire request: traffic matched a policy
	// whose SA is missing, so the kernel asks for one to be installed.
	EventAcquire
)

// String mirrors the linux monitor.go renderer.
func (k EventKind) String() string {
	switch k {
	case EventExpire:
		return "expire"
	case EventAcquire:
		return "acquire"
	default:
		return fmt.Sprintf("event %d", k)
	}
}

// Event mirrors the linux monitor.go parsed XFRM multicast notification.
type Event struct {
	Kind  EventKind
	SPI   uint32
	ReqID int
	Hard  bool
}

// Subscription mirrors the linux monitor.go multicast subscription. The linux
// version holds unexported channels and a netlink socket; the stub holds
// nothing because there is no multicast group to join.
type Subscription struct{}

// Subscribe mirrors the linux constructor. On non-linux platforms it returns
// the errUnsupported wrapped with the platform name. Callers that ignore the
// error still get a usable Subscription whose Events channel is closed, so a
// range over it exits immediately instead of blocking on a nil channel.
func Subscribe() (*Subscription, error) {
	return &Subscription{}, unsupportedError()
}

// Events returns a closed channel so a range over the stub subscription exits
// immediately rather than blocking forever on a nil channel.
func (s *Subscription) Events() <-chan Event {
	ch := make(chan Event)
	close(ch)
	return ch
}

// Close is a no-op stub: there is no subscription goroutine or socket to tear
// down.
func (s *Subscription) Close() {}

// ProbeError mirrors the linux probe.go typed error naming the failed step.
type ProbeError struct {
	Step string
	Err  error
}

// Error mirrors the linux probe.go renderer.
func (e *ProbeError) Error() string {
	return fmt.Sprintf("xfrm probe: %s: %v", e.Step, e.Err)
}

// Unwrap mirrors the linux probe.go unwrapper for errors.Is/As callers.
func (e *ProbeError) Unwrap() error { return e.Err }

// Probe is a stub: there is no kernel XFRM plane to run the capability
// round-trip against. The *netlink.Handle parameter keeps the signature
// identical to the linux probe.go so the esp_daemon caller type-checks.
func Probe(h *netlink.Handle) error {
	return unsupportedError()
}

// SAStats mirrors the linux stats.go cumulative kernel counters, read back from
// the kernel before a delete so the delete does not lose the counts.
type SAStats struct {
	ReqID        int
	SPI          uint32
	Bytes        uint64
	Packets      uint64
	ReplayWindow uint32
	Replay       uint32
	Failed       uint32
}

// OuterRouteMTU is a stub: there is no kernel routing table to query here. It
// returns the zero MTU paired with errUnsupported, mirroring the linux
// outermmtu_linux.go signature so caller code type-checks on non-linux platforms.
func OuterRouteMTU(dst net.IP) (int, error) {
	return 0, unsupportedError()
}

// ErrXfrmStatCounterMissing mirrors the linux xfrmstat_linux.go sentinel so
// errors.Is compiles on non-linux platforms.
var ErrXfrmStatCounterMissing = errors.New("xfrm stat oversize counter missing")

// XfrmOversizeStats mirrors the linux xfrmstat_linux.go struct so caller code
// type-checks on non-linux platforms.
type XfrmOversizeStats struct {
	ModeError uint64
}

// Total mirrors the linux XfrmOversizeStats.Total method.
func (s XfrmOversizeStats) Total() uint64 { return s.ModeError }

// ReadXfrmStatOversize is a stub: there is no kernel xfrm_stat file here. It
// returns the zero stats paired with errUnsupported, mirroring the linux
// xfrmstat_linux.go signature so caller code type-checks on non-linux platforms.
func ReadXfrmStatOversize(path string) (XfrmOversizeStats, error) {
	return XfrmOversizeStats{}, unsupportedError()
}
