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

// TestESPAsymmetricRebootRootWitness witnesses the asymmetric reboot the
// dead-path chain closes: peer A's kernel SA and policy state is erased
// one-sided while A's xfrm interface and encap socket stay alive, peer B still
// holds its stale state, B's inner liveness probe fails, and B's end is named
// esp-path-dead within the dead timeout (worst case: three 2s ticks plus the
// 1.5s reply waits, about 8s — the same bound the outer-drop baseline states).
// The reconnect then rebuilds both sides through shipped mechanisms alone: the
// client plane's Stop ordering erases its stale state, the control connection
// closes, a fresh handoff on a fresh source port re-keys a fresh Epoch-0
// session, and the daemon end accepts the new connection and rebuilds its own
// objects under the same selector and interface ID — with SPIs disjoint from
// the first generation's set. No new mechanism is added.
func TestESPAsymmetricRebootRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "root witness requires root")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading the original namespace: %v", err))
	}
	clientName, nsClient := espWitnessNetns(t, origNS, "burrow-esp-asym-client")
	daemonName, nsDaemon := espWitnessNetns(t, origNS, "burrow-esp-asym-daemon")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The daemon listens on 24530 and carries its xfrm interface under the same
	// ID across both generations. The first client generation binds source port
	// 24540 (interface burrow-c24540); the reconnect generation binds 24541
	// (interface burrow-c24541), so the handoff's TCP law derives each ifID.
	const (
		daemonPort        = 24530
		clientControlPort = 24540
		reconnectPort     = 24541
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
	vaName := "esa" + hex.EncodeToString(rnd[:4])
	vbName := "esb" + hex.EncodeToString(rnd[4:])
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
		// planes are erased and every descriptor is closed.
		_ = netns.DeleteNamed(clientName)
		_ = netns.DeleteNamed(daemonName)
		_ = netns.Set(origNS)
	})

	// The seed both ends derive from: the client handoff pins Epoch 0, so the
	// daemon end installs under the same epoch with the same seed and the two
	// SPIs pair through the announce exchange — in both generations.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	var probeLog safeBuffer
	daemonDone := make(chan espAsymRebootResult, 2)
	clientDone := make(chan espAsymRebootResult, 2)

	// Daemon end: one listener and one encap socket serve BOTH generations. The
	// interface and the socket are never touched by the witness's one-sided
	// deletion — only the SA/policy state is erased.
	go func() {
		defer runtime.UnlockOSThread()
		runtime.LockOSThread()
		if err := netns.Set(nsDaemon); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon namespace: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()

		h, err := netlink.NewHandleAt(nsDaemon)
		if err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon netlink handle: %w", err)}
			return
		}
		defer h.Close()

		lo, err := h.LinkByName("lo")
		if err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon loopback: %w", err)}
			return
		}
		if err := h.LinkSetUp(lo); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon loopback up: %w", err)}
			return
		}
		espSetRpFilterQuiet()
		vb, err := h.LinkByName(vbName)
		if err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon veth end: %w", err)}
			return
		}
		// The outer address rides a /24 so the client outer is directly
		// reachable; netlink's AddrAdd panics on the /24–/30 masks, so the
		// outer uses CIDRMask(24, 32) explicitly.
		if err := h.AddrAdd(vb, &netlink.Addr{IPNet: &net.IPNet{
			IP:   netip.MustParseAddr("10.98.0.2").AsSlice(),
			Mask: net.CIDRMask(24, 32),
		}}); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon outer address: %w", err)}
			return
		}
		if err := h.AddrAdd(vb, &netlink.Addr{IPNet: espHostNet("10.98.1.2")}); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon inner address: %w", err)}
			return
		}
		if err := h.LinkSetUp(vb); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon veth up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(vbName)
		installer, err := xfrm.NewInstaller()
		if err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon installer: %w", err)}
			return
		}
		defer installer.Close()
		// The daemon xfrm interface carries the session's attach binding: it
		// must exist before the install, and it outlives both generations.
		daemonIfaceName := fmt.Sprintf("burrow-d%d", daemonPort)
		if err := h.LinkAdd(&netlink.Xfrmi{
			LinkAttrs: netlink.LinkAttrs{Name: daemonIfaceName, ParentIndex: vb.Attrs().Index},
			Ifid:      daemonPort,
		}); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon xfrm interface: %w", err)}
			return
		}
		daemonIface, err := h.LinkByName(daemonIfaceName)
		if err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon xfrm interface readback: %w", err)}
			return
		}
		if err := h.LinkSetUp(daemonIface); err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon xfrm interface up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(daemonIfaceName)
		// The encap socket is mandatory: without it the inbound ESP-in-UDP
		// replies arrive undecapsulated and never reach the stack. It stays
		// open across both generations.
		encapFd, err := espOpenEncapSocket()
		if err != nil {
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon encap socket: %w", err)}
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
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon inner route: %w", err)}
			return
		}
		listener, err := net.Listen("tcp", fmt.Sprintf("10.98.0.2:%d", daemonPort))
		if err != nil {
			_ = unix.Close(encapFd)
			daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon listener: %w", err)}
			return
		}
		for gen := 0; gen < 2; gen++ {
			conn, err := listener.Accept()
			if err != nil {
				daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon accept (generation %d): %w", gen+1, err)}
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
				daemonDone <- espAsymRebootResult{err: fmt.Errorf("daemon session (generation %d): %w", gen+1, err)}
				return
			}
			res := espAsymRebootResult{daemonSess: sess, accepted: conn}
			if gen == 0 {
				// The first generation carries the shared descriptors so the
				// cleanup can close them.
				res.listener = listener
				res.encapFd = encapFd
			}
			daemonDone <- res
		}
	}()

	go func() {
		defer runtime.UnlockOSThread()
		runtime.LockOSThread()
		if err := netns.Set(nsClient); err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client namespace: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()

		h, err := netlink.NewHandleAt(nsClient)
		if err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client netlink handle: %w", err)}
			return
		}
		defer h.Close()

		lo, err := h.LinkByName("lo")
		if err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client loopback: %w", err)}
			return
		}
		if err := h.LinkSetUp(lo); err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client loopback up: %w", err)}
			return
		}
		espSetRpFilterQuiet()
		va, err := h.LinkByName(vaName)
		if err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client veth end: %w", err)}
			return
		}
		if err := h.AddrAdd(va, &netlink.Addr{IPNet: &net.IPNet{
			IP:   netip.MustParseAddr("10.98.0.1").AsSlice(),
			Mask: net.CIDRMask(24, 32),
		}}); err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client outer address: %w", err)}
			return
		}
		if err := h.AddrAdd(va, &netlink.Addr{IPNet: espHostNet("10.98.1.1")}); err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client inner address: %w", err)}
			return
		}
		if err := h.LinkSetUp(va); err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client veth up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(vaName)

		// Dial the daemon's control port from a fixed source address so the
		// handoff's TCP law derives ifID 24540 deterministically.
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
			clientDone <- espAsymRebootResult{err: fmt.Errorf("dialing the control port within 30s: %w", err)}
			return
		}

		// The handoff installs the whole client plane: the xfrm interface, the
		// encap socket, the Epoch-0 session, the inner routes, and the echo
		// probe. The plain TCP connection carries no key-state snapshot, so the
		// plane runs without a rekey lane — acceptable for this witness.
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
			clientDone <- espAsymRebootResult{err: fmt.Errorf("client handoff: %w", err)}
			return
		}
		clientDone <- espAsymRebootResult{plane: plane, controlConn: conn}
	}()

	var daemonRes espAsymRebootResult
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

	var clientRes espAsymRebootResult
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

	listener := daemonRes.listener
	encapFd := daemonRes.encapFd
	conn1 := clientRes.controlConn
	accepted1 := daemonRes.accepted
	sess1 := daemonRes.daemonSess
	var (
		plane1       *ESPClientPlane
		plane1Erased bool
		plane2       *ESPClientPlane
		conn2        net.Conn
		accepted2    net.Conn
	)
	plane1 = clientRes.plane

	t.Cleanup(func() {
		// Registered second, runs before the namespace cleanup: erase whichever
		// client planes still exist (the reconnect erases the first generation
		// itself; a failure before that leaves it installed) and close every
		// descriptor the witness opened. Pinned switch with own-namespace
		// restore before unlock — see the plane-cleanup note on pooled threads
		// inside deleted namespaces.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if ownNS, err := netns.Get(); err == nil {
			defer func() { _ = netns.Set(ownNS) }()
			if err := netns.Set(nsClient); err == nil {
				if plane1 != nil && !plane1Erased {
					_ = plane1.Cleanup()
				}
				if plane2 != nil {
					_ = plane2.Cleanup()
				}
			}
		}
		_ = unix.Close(encapFd)
		if listener != nil {
			_ = listener.Close()
		}
		if conn1 != nil {
			_ = conn1.Close()
		}
		if accepted1 != nil {
			_ = accepted1.Close()
		}
		if conn2 != nil {
			_ = conn2.Close()
		}
		if accepted2 != nil {
			_ = accepted2.Close()
		}
	})

	// Live phase: the echo probe fires immediately at handoff and every two
	// seconds, and its requests ride the SA path, so the live per-SA counters
	// must move within seconds of the session being up.
	sel1 := xfrm.Selector{Lo: ESPClientBandLo, Hi: ESPClientBandHi, IfID: clientControlPort}
	readStats1 := func() ESPSessionStats {
		var v ESPSessionStats
		espPathDeadInClientNS(t, nsClient, func() {
			v = espStatsView(plane1.installer, sel1, plane1.Session)
		})
		return v
	}
	waitFor(t, 15*time.Second, "the first generation's ESP SA counters to move", func() bool {
		v := readStats1()
		return v.LiveBytes > 0 && v.LivePackets > 0
	})

	// The asymmetric deletion: erase the daemon end's kernel SA and policy
	// state one-sided — the same selector-scoped deletion the startup
	// reconciliation runs — while its xfrm interface and encap socket stay
	// alive. This is exactly the hole the dead-path chain closes: the peer's
	// state is gone, but its carrier and socket remain.
	daemonSel := xfrm.Selector{Lo: 32700, Hi: 32703, IfID: daemonPort}
	espPathDeadInClientNS(t, nsDaemon, func() {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			t.Fatalf("opening the daemon-side installer: %v", err)
		}
		defer inst.Close()
		if err := inst.DeleteSA(daemonSel); err != nil {
			t.Fatalf("deleting the daemon-side SAs one-sided: %v", err)
		}
		if err := inst.DeletePolicy(daemonSel); err != nil {
			t.Fatalf("deleting the daemon-side policies one-sided: %v", err)
		}
	})

	// The deletion is exact on the daemon side and nothing else: its selector
	// range is empty, yet its xfrm interface still exists (the carrier and the
	// encap socket were never touched), and the client side still holds its
	// stale state — peer B has not noticed anything yet.
	espPathDeadInClientNS(t, nsDaemon, func() {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			t.Fatalf("opening the daemon-side readback installer: %v", err)
		}
		defer inst.Close()
		states, err := inst.ListSAs(daemonSel)
		if err != nil {
			t.Fatalf("listing daemon-side SAs after the one-sided deletion: %v", err)
		}
		if len(states) != 0 {
			t.Fatalf("daemon SAD under selector [%d, %d] after the deletion = %d SAs, want 0", daemonSel.Lo, daemonSel.Hi, len(states))
		}
		policies, err := inst.ListPolicies(daemonSel)
		if err != nil {
			t.Fatalf("listing daemon-side policies after the one-sided deletion: %v", err)
		}
		if len(policies) != 0 {
			t.Fatalf("daemon policy table under selector [%d, %d] after the deletion = %d policies, want 0", daemonSel.Lo, daemonSel.Hi, len(policies))
		}
	})
	espPathDeadInClientNS(t, nsDaemon, func() {
		h, err := netlink.NewHandleAt(nsDaemon)
		if err != nil {
			t.Fatalf("opening the daemon-side netlink handle: %v", err)
		}
		defer h.Close()
		if _, err := h.LinkByName(fmt.Sprintf("burrow-d%d", daemonPort)); err != nil {
			t.Fatalf("the daemon xfrm interface must survive the one-sided deletion: %v", err)
		}
	})
	espPathDeadInClientNS(t, nsClient, func() {
		states, err := plane1.installer.ListSAs(sel1)
		if err != nil {
			t.Fatalf("listing the client's stale SAs: %v", err)
		}
		if len(states) != 2 {
			t.Fatalf("client SAD under selector [%d, %d] while the peer is stateless = %d SAs, want 2 (the stale pair must survive)", sel1.Lo, sel1.Hi, len(states))
		}
		policies, err := plane1.installer.ListPolicies(sel1)
		if err != nil {
			t.Fatalf("listing the client's stale policies: %v", err)
		}
		if len(policies) != 2 {
			t.Fatalf("client policy table under selector [%d, %d] while the peer is stateless = %d policies, want 2", sel1.Lo, sel1.Hi, len(policies))
		}
	})

	// Dead phase: with the daemon end's state erased, the probe's requests
	// arrive without a policy to decapsulate them and no reply ever comes back,
	// so every tick is a miss. Three consecutive misses name the esp-path-dead
	// end within the dead timeout (worst case: three 2s ticks plus the 1.5s
	// reply waits, about 8s) — the named end, not a silent up-state.
	waitFor(t, 25*time.Second, "esp-path-dead to be named", func() bool {
		select {
		case <-plane1.EspPathDead():
			return true
		default:
			return false
		}
	})
	if !strings.Contains(probeLog.String(), "ESP data path dead") {
		t.Fatalf("probe log without the dead naming: %q", probeLog.String())
	}

	// The reconnect rebuilds both sides through shipped mechanisms alone: the
	// client plane's Stop ordering erases its stale state, the control
	// connection closes, and a fresh handoff on a fresh source port re-keys a
	// fresh Epoch-0 session while the daemon end accepts the new connection and
	// rebuilds its own objects under the same selector and interface ID.
	var eraseErr error
	espPathDeadInClientNS(t, nsClient, func() {
		eraseErr = plane1.Cleanup()
	})
	if eraseErr != nil {
		t.Fatalf("erasing the first generation's client plane: %v", eraseErr)
	}
	plane1Erased = true
	if err := conn1.Close(); err != nil {
		t.Fatalf("closing the first generation's control connection: %v", err)
	}

	go func() {
		defer runtime.UnlockOSThread()
		runtime.LockOSThread()
		if err := netns.Set(nsClient); err != nil {
			clientDone <- espAsymRebootResult{err: fmt.Errorf("reconnect client namespace: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()

		// The addresses and routes from the first generation's setup are still
		// in place; only the dial and the handoff are new. The fresh source
		// port derives ifID 24541 and interface burrow-c24541.
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{
			IP:   netip.MustParseAddr("10.98.0.1").AsSlice(),
			Port: reconnectPort,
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
			clientDone <- espAsymRebootResult{err: fmt.Errorf("reconnect: dialing the control port within 30s: %w", err)}
			return
		}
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
			clientDone <- espAsymRebootResult{err: fmt.Errorf("reconnect client handoff: %w", err)}
			return
		}
		clientDone <- espAsymRebootResult{plane: plane, controlConn: conn}
	}()

	var daemonRes2 espAsymRebootResult
	waitFor(t, 60*time.Second, "the daemon end's second generation to complete", func() bool {
		select {
		case daemonRes2 = <-daemonDone:
			return true
		default:
			return false
		}
	})
	if daemonRes2.err != nil {
		t.Fatalf("daemon second generation: %v", daemonRes2.err)
	}

	var clientRes2 espAsymRebootResult
	waitFor(t, 60*time.Second, "the reconnect client plane to complete", func() bool {
		select {
		case clientRes2 = <-clientDone:
			return true
		default:
			return false
		}
	})
	if clientRes2.err != nil {
		t.Fatalf("reconnect client plane: %v", clientRes2.err)
	}
	plane2 = clientRes2.plane
	conn2 = clientRes2.controlConn
	accepted2 = daemonRes2.accepted

	// The rebuilt session pairs its SPIs and carries fresh ones: disjoint from
	// the first generation's set, because every SPI is drawn from crypto/rand.
	if clientRes2.plane.Session.PeerSPI != daemonRes2.daemonSess.OwnSPI {
		t.Fatalf("SPI pairing after reconnect: client peer SPI %x does not match daemon own SPI %x",
			clientRes2.plane.Session.PeerSPI, daemonRes2.daemonSess.OwnSPI)
	}
	if daemonRes2.daemonSess.PeerSPI != clientRes2.plane.Session.OwnSPI {
		t.Fatalf("SPI pairing after reconnect: daemon peer SPI %x does not match client own SPI %x",
			daemonRes2.daemonSess.PeerSPI, clientRes2.plane.Session.OwnSPI)
	}
	if daemonRes2.daemonSess.OwnSPI == sess1.OwnSPI || daemonRes2.daemonSess.PeerSPI == sess1.PeerSPI {
		t.Fatalf("reconnect reused the first generation's SPIs: own %x peer %x",
			daemonRes2.daemonSess.OwnSPI, daemonRes2.daemonSess.PeerSPI)
	}

	// Both sides' kernel state is rebuilt: the daemon end's selector range
	// holds its fresh pair again, and the client end holds its fresh pair under
	// its new interface ID.
	espPathDeadInClientNS(t, nsDaemon, func() {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			t.Fatalf("opening the daemon-side readback installer: %v", err)
		}
		defer inst.Close()
		states, err := inst.ListSAs(daemonSel)
		if err != nil {
			t.Fatalf("listing daemon-side SAs after the reconnect: %v", err)
		}
		if len(states) != 2 {
			t.Fatalf("daemon SAD under selector [%d, %d] after the reconnect = %d SAs, want 2 (rebuilt)", daemonSel.Lo, daemonSel.Hi, len(states))
		}
		policies, err := inst.ListPolicies(daemonSel)
		if err != nil {
			t.Fatalf("listing daemon-side policies after the reconnect: %v", err)
		}
		if len(policies) != 2 {
			t.Fatalf("daemon policy table under selector [%d, %d] after the reconnect = %d policies, want 2 (rebuilt)", daemonSel.Lo, daemonSel.Hi, len(policies))
		}
	})
	sel2 := xfrm.Selector{Lo: ESPClientBandLo, Hi: ESPClientBandHi, IfID: reconnectPort}
	espPathDeadInClientNS(t, nsClient, func() {
		states, err := plane2.installer.ListSAs(sel2)
		if err != nil {
			t.Fatalf("listing the reconnect client's SAs: %v", err)
		}
		if len(states) != 2 {
			t.Fatalf("client SAD under selector [%d, %d] after the reconnect = %d SAs, want 2 (rebuilt)", sel2.Lo, sel2.Hi, len(states))
		}
		policies, err := plane2.installer.ListPolicies(sel2)
		if err != nil {
			t.Fatalf("listing the reconnect client's policies: %v", err)
		}
		if len(policies) != 2 {
			t.Fatalf("client policy table under selector [%d, %d] after the reconnect = %d policies, want 2 (rebuilt)", sel2.Lo, sel2.Hi, len(policies))
		}
	})

	// Traffic flows again: the second generation's probe rides its fresh SA
	// path, so its live counters must move within seconds.
	readStats2 := func() ESPSessionStats {
		var v ESPSessionStats
		espPathDeadInClientNS(t, nsClient, func() {
			v = espStatsView(plane2.installer, sel2, plane2.Session)
		})
		return v
	}
	waitFor(t, 15*time.Second, "the reconnect generation's ESP SA counters to move", func() bool {
		v := readStats2()
		return v.LiveBytes > 0 && v.LivePackets > 0
	})

	// The daemon end's carrier outlived everything: the interface was never
	// deleted, only the state beneath it.
	espPathDeadInClientNS(t, nsDaemon, func() {
		h, err := netlink.NewHandleAt(nsDaemon)
		if err != nil {
			t.Fatalf("opening the daemon-side netlink handle: %v", err)
		}
		defer h.Close()
		if _, err := h.LinkByName(fmt.Sprintf("burrow-d%d", daemonPort)); err != nil {
			t.Fatalf("the daemon xfrm interface must outlive the reconnect: %v", err)
		}
	})
}

// espAsymRebootResult carries one end's outcome for one generation: the error
// that stopped it, or the installed objects the witness asserts against. The
// first generation additionally carries the shared listener and encap socket
// so the cleanup can close them.
type espAsymRebootResult struct {
	err         error
	plane       *ESPClientPlane
	controlConn net.Conn
	daemonSess  *ESPSession
	accepted    net.Conn
	listener    net.Listener
	encapFd     int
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
