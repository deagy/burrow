//go:build linux

package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/packet"
)

// TestESPPathDeadOuterDropRootWitness witnesses the ESP data-path liveness on
// the real kernel: an established ESP session between two namespaces, then the
// outer UDP/4500 egress dropped inside the client namespace, and the session
// ending under the named esp-path-dead class within the dead timeout while the
// TCP control channel survives the same drop. The status document reports the
// live per-SA counters under the new esp_* names while the session is live, at
// StatusVersion 2 (owner's ruling of 2026-12-14).
//
// Drop mechanism (dev-host-observed): this host's kernel carries no tc qdisc
// kinds at all (u32, netem, tbf, hfsc, codel, fq_codel and blackhole all
// report "Specified qdisc kind is unknown"), so the spec's tc qdisc drop
// cannot be expressed here. A netfilter postrouting rule dropping UDP/4500
// gives the identical observable effect: the outer ESP-in-UDP egress is
// dropped after xfrm encapsulation, TCP untouched.
func TestESPPathDeadOuterDropRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "root witness requires root")
	}
	nftPath := espPathDeadNftPath(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading the original namespace: %v", err))
	}
	clientName, nsClient := espWitnessNetns(t, origNS, "burrow-esp-dead-client")
	daemonName, nsDaemon := espWitnessNetns(t, origNS, "burrow-esp-dead-daemon")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The daemon listens on 24500 and carries its xfrm interface under the
	// same ID. The client's control connection binds source port 24510, so
	// the handoff's TCP law derives ifID 24510 and interface burrow-c24510.
	const (
		daemonPort        = 24500
		clientControlPort = 24510
	)

	// A veth pair joins the two namespaces: created in the original namespace,
	// then each end moved into its own.
	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the netlink handle: %v", err))
	}
	defer hOrig.Close()
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, "naming the veth ends")
	}
	vaName := "eva" + hex.EncodeToString(rnd[:4])
	vbName := "evb" + hex.EncodeToString(rnd[4:])
	if err := hOrig.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: vaName},
		PeerName:  vbName,
	}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the veth pair: %v", err))
	}
	va, err := hOrig.LinkByName(vaName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the first veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(va, int(nsClient)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the first veth end: %v", err))
	}
	vb, err := hOrig.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the second veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(vb, int(nsDaemon)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the second veth end: %v", err))
	}

	t.Cleanup(func() {
		// Registered first, runs last: the namespaces go away only after the
		// planes and the drop table are erased.
		_ = netns.DeleteNamed(clientName)
		_ = netns.DeleteNamed(daemonName)
		_ = netns.Set(origNS)
	})

	// The seed both ends derive from: the client handoff pins Epoch 0, so the
	// daemon end installs under the same epoch with the same seed and the two
	// SPIs pair through the announce exchange.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	var probeLog safeBuffer
	daemonDone := make(chan espPathDeadWitnessResult, 1)
	clientDone := make(chan espPathDeadWitnessResult, 1)

	go func() {
		defer runtime.UnlockOSThread()
		runtime.LockOSThread()
		if err := netns.Set(nsDaemon); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon namespace: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()

		h, err := netlink.NewHandleAt(nsDaemon)
		if err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon netlink handle: %w", err)}
			return
		}
		defer h.Close()

		lo, err := h.LinkByName("lo")
		if err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon loopback: %w", err)}
			return
		}
		if err := h.LinkSetUp(lo); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon loopback up: %w", err)}
			return
		}
		espSetRpFilterQuiet()
		vb, err := h.LinkByName(vbName)
		if err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon veth end: %w", err)}
			return
		}
		// The outer address rides a /24 so the client outer is directly
		// reachable; netlink's AddrAdd panics on the /24–/30 masks, so the
		// outer uses CIDRMask(24, 32) explicitly.
		if err := h.AddrAdd(vb, &netlink.Addr{IPNet: &net.IPNet{
			IP:   netip.MustParseAddr("10.98.0.2").AsSlice(),
			Mask: net.CIDRMask(24, 32),
		}}); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon outer address: %w", err)}
			return
		}
		if err := h.AddrAdd(vb, &netlink.Addr{IPNet: espHostNet("10.98.1.2")}); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon inner address: %w", err)}
			return
		}
		if err := h.LinkSetUp(vb); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon veth up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(vbName)
		installer, err := xfrm.NewInstaller()
		if err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon installer: %w", err)}
			return
		}
		defer installer.Close()
		// The daemon xfrm interface carries the session's attach binding: it
		// must exist before the install.
		daemonIfaceName := fmt.Sprintf("burrow-d%d", daemonPort)
		if err := h.LinkAdd(&netlink.Xfrmi{
			LinkAttrs: netlink.LinkAttrs{Name: daemonIfaceName, ParentIndex: vb.Attrs().Index},
			Ifid:      daemonPort,
		}); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon xfrm interface: %w", err)}
			return
		}
		daemonIface, err := h.LinkByName(daemonIfaceName)
		if err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon xfrm interface readback: %w", err)}
			return
		}
		if err := h.LinkSetUp(daemonIface); err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon xfrm interface up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(daemonIfaceName)
		// The encap socket is mandatory: without it the inbound ESP-in-UDP
		// replies arrive undecapsulated and never reach the stack.
		encapFd, err := espOpenEncapSocket()
		if err != nil {
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon encap socket: %w", err)}
			return
		}
		// The daemon inner route: the client's inner /32 through the daemon
		// xfrm interface.
		if err := h.RouteAdd(&netlink.Route{
			Dst: &net.IPNet{
				IP:   netip.MustParseAddr("10.98.1.1").AsSlice(),
				Mask: net.IPv4Mask(255, 255, 255, 255),
			},
			Src:       netip.MustParseAddr("10.98.1.2").AsSlice(),
			LinkIndex: daemonIface.Attrs().Index,
		}); err != nil {
			_ = unix.Close(encapFd)
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon inner route: %w", err)}
			return
		}
		listener, err := net.Listen("tcp", fmt.Sprintf("10.98.0.2:%d", daemonPort))
		if err != nil {
			_ = unix.Close(encapFd)
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon listener: %w", err)}
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			_ = listener.Close()
			_ = unix.Close(encapFd)
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon accept: %w", err)}
			return
		}
		sess, err := RunESPSession(ctx, ESPSessionSpec{
			Role:                ESPRoleServer,
			EpochSeed:           seed,
			Epoch:               0,
			OuterLocal:          netip.MustParseAddr("10.98.0.2"),
			OuterRemote:         netip.MustParseAddr("10.98.0.1"),
			ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
			ServerInnerV4:       netip.MustParseAddr("10.98.1.2"),
			Attach:              xfrm.AttachSpec{IFID: daemonPort},
			Selector:            xfrm.Selector{Lo: 32700, Hi: 32703, IfID: daemonPort},
			EncapSport:          espEncapPort,
			EncapDstPort:        espEncapPort,
			SoftLifetimeSeconds: 3600,
			HardLifetimeSeconds: 7200,
			Conn:                conn,
			Installer:           installer,
		})
		if err != nil {
			_ = conn.Close()
			_ = listener.Close()
			_ = unix.Close(encapFd)
			daemonDone <- espPathDeadWitnessResult{err: fmt.Errorf("daemon session: %w", err)}
			return
		}
		// The accepted connection is free after the exchange: the control-split
		// witness reads one byte from it later.
		arrived := make(chan struct{})
		go func() {
			buf := make([]byte, 1)
			if err := conn.SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
				return
			}
			if _, err := io.ReadFull(conn, buf); err == nil {
				close(arrived)
			}
		}()
		daemonDone <- espPathDeadWitnessResult{
			daemonSess:     sess,
			accepted:       conn,
			listener:       listener,
			encapFd:        encapFd,
			controlArrived: arrived,
		}
	}()

	go func() {
		defer runtime.UnlockOSThread()
		runtime.LockOSThread()
		if err := netns.Set(nsClient); err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client namespace: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()

		h, err := netlink.NewHandleAt(nsClient)
		if err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client netlink handle: %w", err)}
			return
		}
		defer h.Close()

		lo, err := h.LinkByName("lo")
		if err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client loopback: %w", err)}
			return
		}
		if err := h.LinkSetUp(lo); err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client loopback up: %w", err)}
			return
		}
		espSetRpFilterQuiet()
		va, err := h.LinkByName(vaName)
		if err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client veth end: %w", err)}
			return
		}
		if err := h.AddrAdd(va, &netlink.Addr{IPNet: &net.IPNet{
			IP:   netip.MustParseAddr("10.98.0.1").AsSlice(),
			Mask: net.CIDRMask(24, 32),
		}}); err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client outer address: %w", err)}
			return
		}
		if err := h.AddrAdd(va, &netlink.Addr{IPNet: espHostNet("10.98.1.1")}); err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client inner address: %w", err)}
			return
		}
		if err := h.LinkSetUp(va); err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client veth up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(vaName)

		// Dial the daemon's control port from a fixed source address so the
		// handoff's TCP law derives ifID 24510 deterministically.
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{
			IP:   netip.MustParseAddr("10.98.0.1").AsSlice(),
			Port: clientControlPort,
		}}
		deadline := time.Now().Add(30 * time.Second)
		var conn net.Conn
		for time.Now().Before(deadline) {
			conn, err = dialer.Dial("tcp", fmt.Sprintf("10.98.0.2:%d", daemonPort))
			if err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("dialing the control port within 30s: %w", err)}
			return
		}

		// The handoff installs the whole client plane: the xfrm interface, the
		// encap socket, the Epoch-0 session, the inner routes, and the echo
		// probe (both inner v4 endpoints are valid, so the probe starts). The
		// plain TCP connection carries no key-state snapshot, so the plane runs
		// without a rekey lane — acceptable for this witness.
		plane, err := ESPClientHandoff(ctx, ESPClientHandoffSpec{
			Ctx:           ctx,
			Conn:          conn,
			ClientInnerV4: netip.MustParseAddr("10.98.1.1"),
			ServerInnerV4: netip.MustParseAddr("10.98.1.2"),
			EpochSeed:     seed,
			Logf: func(format string, args ...any) {
				_, _ = fmt.Fprintf(&probeLog, format, args...)
			},
		})
		if err != nil {
			_ = conn.Close()
			clientDone <- espPathDeadWitnessResult{err: fmt.Errorf("client handoff: %w", err)}
			return
		}
		clientDone <- espPathDeadWitnessResult{plane: plane, controlConn: conn}
	}()

	var daemonRes espPathDeadWitnessResult
	waitFor(t, 60*time.Second, "the daemon end to complete", func() bool {
		select {
		case daemonRes = <-daemonDone:
			return true
		default:
			return false
		}
	})
	if daemonRes.err != nil {
		t.Fatalf("daemon end: %v", daemonRes.err)
	}

	var clientRes espPathDeadWitnessResult
	waitFor(t, 60*time.Second, "the client plane to complete", func() bool {
		select {
		case clientRes = <-clientDone:
			return true
		default:
			return false
		}
	})
	if clientRes.err != nil {
		t.Fatalf("client plane: %v", clientRes.err)
	}

	// SPI pairing: the exchange paired the two announced SPIs.
	if clientRes.plane.Session.PeerSPI != daemonRes.daemonSess.OwnSPI {
		t.Fatalf("SPI pairing: client peer SPI %x does not match daemon own SPI %x",
			clientRes.plane.Session.PeerSPI, daemonRes.daemonSess.OwnSPI)
	}
	if daemonRes.daemonSess.PeerSPI != clientRes.plane.Session.OwnSPI {
		t.Fatalf("SPI pairing: daemon peer SPI %x does not match client own SPI %x",
			daemonRes.daemonSess.PeerSPI, clientRes.plane.Session.OwnSPI)
	}

	t.Cleanup(func() {
		// Registered second, runs before the namespace cleanup: erase the
		// client plane (probe first, per the Stop ordering) and close every
		// descriptor the witness opened. The test goroutine is unpinned at
		// cleanup time, so pin this thread, and restore its own namespace
		// before unlocking: a thread pooled inside a namespace this test
		// deletes poisons every later test scheduled onto it.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if ownNS, err := netns.Get(); err == nil {
			defer func() { _ = netns.Set(ownNS) }()
			if err := netns.Set(nsClient); err == nil {
				_ = clientRes.plane.Cleanup()
			}
		}
		_ = unix.Close(daemonRes.encapFd)
		_ = daemonRes.listener.Close()
		_ = clientRes.controlConn.Close()
		_ = daemonRes.accepted.Close()
	})

	// Live phase: the echo probe fires immediately at handoff and every two
	// seconds, and its requests ride the SA path, so the live per-SA counters
	// must move within seconds of the session being up. Data flows via the SA:
	// the first half of the control-split witness.
	sel := xfrm.Selector{Lo: ESPClientBandLo, Hi: ESPClientBandHi, IfID: clientControlPort}
	readStats := func() ESPSessionStats {
		var v ESPSessionStats
		espPathDeadInClientNS(t, nsClient, func() {
			v = espStatsView(clientRes.plane.installer, sel, clientRes.plane.Session)
		})
		return v
	}
	waitFor(t, 15*time.Second, "the ESP SA counters to move", func() bool {
		v := readStats()
		return v.LiveBytes > 0 && v.LivePackets > 0
	})

	// The status document reports the live per-SA counters under the new
	// esp_* names while the session is live, at StatusVersion 2: the same
	// emission path the daemon serves.
	now := time.Now()
	r := &DaemonRunner{
		Registry:  daemon.NewRegistry(0),
		Policy:    "plain",
		StartedAt: now,
		ESPMode:   true,
	}
	if err := r.Registry.Add(&daemon.Session{
		ID:         "espw1",
		RemoteAddr: fmt.Sprintf("10.98.0.2:%d", daemonPort),
		Policy:     "plain",
		ClientID:   "witness",
		AuthMethod: "mlkem-1024",
		StartedAt:  now.Add(-5 * time.Second),
		State:      daemon.StateActive,
	}); err != nil {
		t.Fatalf("registering the witness session: %v", err)
	}
	r.TrackSession("espw1", "packets", func() packet.Stats { return packet.Stats{} }, nil)
	r.TrackESPStats("espw1", func() ESPSessionStats { return readStats() })
	var snap StatusSnapshot
	espPathDeadInClientNS(t, nsClient, func() {
		snap = r.BuildStatusSnapshot(StatusMeta{Listening: fmt.Sprintf("10.98.0.2:%d", daemonPort)})
	})
	if snap.Version != StatusVersion {
		t.Fatalf("status version %d, want %d", snap.Version, StatusVersion)
	}
	var row *StatusSession
	for i := range snap.Sessions {
		if snap.Sessions[i].ID == "espw1" {
			row = &snap.Sessions[i]
		}
	}
	if row == nil {
		t.Fatal("no status row for the witness session")
	}
	if row.ESPBytes == nil || *row.ESPBytes == 0 {
		t.Fatalf("esp_bytes: got %v, want a live nonzero counter", row.ESPBytes)
	}
	if row.ESPPackets == nil || *row.ESPPackets == 0 {
		t.Fatalf("esp_packets: got %v, want a live nonzero counter", row.ESPPackets)
	}
	uint32Fields := []struct {
		name string
		ptr  *uint32
	}{
		{"esp_replay_window", row.ESPReplayWindow},
		{"esp_replay", row.ESPReplay},
		{"esp_failed", row.ESPFailed},
		{"esp_cum_replay_window", row.ESPCumReplayWin},
		{"esp_cum_replay", row.ESPCumReplay},
		{"esp_cum_failed", row.ESPCumFailed},
	}
	for _, f := range uint32Fields {
		if f.ptr == nil {
			t.Fatalf("%s: absent from the live ESP row", f.name)
		}
	}
	uint64Fields := []struct {
		name string
		ptr  *uint64
	}{
		{"esp_cum_bytes", row.ESPCumBytes},
		{"esp_cum_packets", row.ESPCumPackets},
	}
	for _, f := range uint64Fields {
		if f.ptr == nil {
			t.Fatalf("%s: absent from the live ESP row", f.name)
		}
	}

	// Drop phase: every egress UDP/4500 packet in the client namespace is
	// dropped at the postrouting hook, after xfrm encapsulation. The rule
	// touches UDP/4500 only: the TCP control channel (ports 24500 and 24510)
	// is untouched.
	espPathDeadInClientNS(t, nsClient, func() {
		for _, args := range [][]string{
			{"add", "table", "ip", "wt"},
			{"add", "chain", "ip", "wt", "postrouting", "{ type filter hook postrouting priority 0; policy accept; }"},
			{"add", "rule", "ip", "wt", "postrouting", "udp", "dport", "4500", "counter", "drop"},
		} {
			cmd := exec.Command(nftPath, args...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("applying the outer UDP/4500 drop (%v): %s", err, out)
			}
		}
	})
	t.Cleanup(func() {
		// Registered third, runs first: the drop table goes before the planes.
		// Pinned switch with own-namespace restore before unlock — see the
		// plane-cleanup note on pooled threads inside deleted namespaces.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if ownNS, err := netns.Get(); err == nil {
			defer func() { _ = netns.Set(ownNS) }()
			if err := netns.Set(nsClient); err == nil {
				_ = exec.Command(nftPath, "delete", "table", "ip", "wt").Run()
			}
		}
	})

	// Dead phase: after the drop the probe's requests never reach the peer and
	// no reply ever comes back, so every tick is a miss. Three consecutive
	// misses name the esp-path-dead end within the dead timeout (worst case:
	// three 2s ticks plus the 1.5s reply waits, about 8s) — the named end,
	// not a silent up-state.
	waitFor(t, 25*time.Second, "esp-path-dead to be named", func() bool {
		select {
		case <-clientRes.plane.EspPathDead():
			return true
		default:
			return false
		}
	})
	if !strings.Contains(probeLog.String(), "ESP data path dead") {
		t.Fatalf("probe log without the dead naming: %q", probeLog.String())
	}

	// Control split, second half: the data plane is dead by name, yet the TCP
	// control channel survives the UDP/4500-only drop. One byte written on the
	// client's control connection must reach the daemon end's reader.
	if _, err := clientRes.controlConn.Write([]byte{0x42}); err != nil {
		t.Fatalf("writing the control byte after the drop: %v", err)
	}
	waitFor(t, 15*time.Second, "the control byte to arrive at the daemon end", func() bool {
		select {
		case <-daemonRes.controlArrived:
			return true
		default:
			return false
		}
	})
}

// espPathDeadWitnessResult carries one end's outcome: the error that stopped
// it, or the installed objects the witness asserts against.
type espPathDeadWitnessResult struct {
	err            error
	plane          *ESPClientPlane
	controlConn    net.Conn
	daemonSess     *ESPSession
	accepted       net.Conn
	listener       net.Listener
	encapFd        int
	controlArrived chan struct{}
}

// espPathDeadInClientNS runs fn inside the client namespace, then restores the
// caller's own namespace. Every kernel read, rule and erase in this witness is
// namespace-bound: the installer, the counter reads, the drop rules and the
// plane teardown must all run inside the client namespace. The helper pins its
// own thread and restores before unlocking — safe under an already-locked
// caller (thread locks count), and clean under an unpinned one, because no
// thread is ever returned to the pool inside a namespace this test deletes.
func espPathDeadInClientNS(t *testing.T, nsClient netns.NsHandle, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ownNS, err := netns.Get()
	if err != nil {
		t.Fatalf("saving the current namespace: %v", err)
	}
	defer func() { _ = netns.Set(ownNS) }()
	if err := netns.Set(nsClient); err != nil {
		t.Fatalf("entering the client namespace: %v", err)
	}
	fn()
}

// espPathDeadNftPath resolves the nft binary. The witness runs under a PATH
// without /usr/sbin, so the lookup falls back to the absolute path; a host
// without nft fails the root axis rather than silently weakening the witness.
func espPathDeadNftPath(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("nft"); err == nil {
		return p
	}
	const fallback = "/usr/sbin/nft"
	if _, err := os.Stat(fallback); err != nil {
		espSkipOrFatalOnRootAxis(t, "the nft binary is not available")
	}
	return fallback
}
