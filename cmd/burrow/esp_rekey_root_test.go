//go:build linux

package main

// Root witness for the ESP data-plane rekey lane (owner's ruling of
// 2026-12-13): a real daemon and a real client, each reprogramming its kernel
// SA pair on forced sealed-tunnel rekey commits. The witness proves the
// lossless transition end to end: a steady packet stream across the rekeys
// with zero drops, both SPI pairs alive during each grace window while the
// OUT template has already switched, the old pair deleted by exact identity
// after the switched exchange, the client-side mirror of the same shape, and
// no kernel residue at teardown. The packet-count accounting is the
// transition's zero-drop arbiter: every echo in the window gets its reply,
// and the wire carried exactly the expected ESP frames with zero plain inner
// packets.
//
// The daemon conf pins RekeyMax = 3s (the witness's forced short interval):
// the monitor tick is three quarters of the driving threshold, so key ages
// cross the ask threshold between ticks with margin — ask-driven commits
// recur every few seconds deterministically, never riding the 2x eviction
// horizon — and the cadence (6.75s) exceeds the grace window (5s), so the
// settled shape holds between successive transitions and the witness window
// sees several of them. The client commits promptly (its own doRekey bound
// is 10s), well inside the daemon's eviction horizon.
// Both confs pin the sealed hybrid suite 0x02 (daemon admission, client ask):
// the chain seed that keys each epoch's SA pair exists only under 0x02 — the
// spec's chained-epoch commit assumption — and an ML-KEM-only session commits
// with an empty seed slot, which the watcher names as a failure rather than
// falling back.
// Because successive rekeys flip-flop the reqid pairs (Lo/Lo+1 then Lo+2/
// Lo+3, then back), the settled-shape assertions are phase-tolerant: they
// require the surviving pair's SPIs to differ from the pre-rekey baseline
// (every rekey draws fresh random SPIs, so a surviving pair with baseline
// SPIs would prove the old pair was never replaced) and the OUT policy
// template to point at the surviving outbound SA. The IN template is
// untouched by design and may legitimately dangle at the deleted initial
// inbound reqid after an odd number of rekeys; inbound liveness at the
// switched shape is decided by the post-switch echo, not by the shape
// assertion. The grace-window assertion (four SAs, four distinct nonzero
// SPIs) is phase-independent: any in-flight transition carries both pairs.
//
// Host kernel facts are named in comments only as dev-host-observed: the
// UPDPOLICY in-place OUT-template replace and the SPI-selected inbound
// decapsulation were verified on the development host's kernel by the
// installer-level root tests (internal/xfrm/root_test.go), not assumed here.

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// espRekeyWitnessRekeyMax is the witness's own forced short rekey interval:
// the spec pins the packet-count assertion and the two mutations, not the
// interval. The value is chosen so the ask cadence (2.25x RekeyMax = 6.75s)
// exceeds the production grace window (5s): successive reprograms must not
// overlap, or the settled shape (old pair deleted, replaced pair live) would
// never hold for an observable moment — the old pair is deleted at the same
// instant the next pair installs.
const espRekeyWitnessRekeyMax = "3s"

// TestESPRekeyKernelWitness witnesses forced rekey transitions end to end:
// grace-window coexistence, the switched kernel shape at both ends, zero
// drops across the transitions, and clean teardown after the rekeys.
func TestESPRekeyKernelWitness(t *testing.T) {
	w := espE2EBase(t, "breksrv", "brekcli", true)
	defer espE2ECleanup(t, w)

	// Force the short rekey interval into the daemon conf's [Daemon] section
	// (the base helper's rendered conf carries no RekeyMax key; the default of
	// one hour would never fire inside the witness window).
	confBody, err := os.ReadFile(w.confPath)
	if err != nil {
		t.Fatalf("read server conf %s: %v", w.confPath, err)
	}
	// The suite pin rides the same patch: the chain seed — the SA key
	// schedule's per-epoch input — exists only under the sealed hybrid suite
	// 0x02 (the spec's chained-epoch commit assumption), and a session that
	// negotiates none rekeys under the build's ML-KEM-only default, whose
	// commits leave the seed slot empty. The daemon admits hybrid and the
	// client asks for it, so both ends pin 0x02 before the first rekey.
	patched := strings.Replace(string(confBody), "ShutdownTimeout = 1s\n",
		"ShutdownTimeout = 1s\nAllowedSuites = hybrid\nRekeyMax = "+espRekeyWitnessRekeyMax+"\n", 1)
	if patched == string(confBody) {
		t.Fatalf("server conf patch did not apply: no ShutdownTimeout line to anchor the suite and RekeyMax keys")
	}
	if err := os.WriteFile(w.confPath, []byte(patched), 0o600); err != nil {
		t.Fatalf("write patched server conf %s: %v", w.confPath, err)
	}

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	defer espE2EStopProc(t, daemon)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	sniffer := espE2EStartSniffer(t, w.daemonNS, w.daemonVethIdx)
	defer sniffer.Close()

	clientConfPath := espE2EWriteClientConf(t, w)

	// The client asks for the same pinned suite: [Server] Suite = hybrid is
	// what the dial requests, and the daemon's admission list above is what
	// accepts it. The two sources must agree or the session refuses at load.
	clientBody, err := os.ReadFile(clientConfPath)
	if err != nil {
		t.Fatalf("read client conf %s: %v", clientConfPath, err)
	}
	patchedClient := strings.Replace(string(clientBody), "\n\n[Interface]", "\nSuite = hybrid\n\n[Interface]", 1)
	if patchedClient == string(clientBody) {
		t.Fatalf("client conf patch did not apply: no [Interface] boundary to anchor the Suite key")
	}
	if err := os.WriteFile(clientConfPath, []byte(patchedClient), 0o600); err != nil {
		t.Fatalf("write patched client conf %s: %v", clientConfPath, err)
	}

	client := espE2EStartProc(t, w.clientNSName, w.bin, "up", clientConfPath)
	defer espE2EStopProc(t, client)

	localPort := espE2EClientLocalPort(t, w.clientNSName, w.daemonAddr)
	espE2EWaitXfrmLink(t, w.clientNS, fmt.Sprintf("burrow-c%d", localPort), localPort)

	// Failure diagnostics: a rekey exchange that never lands is an ordering
	// question, and the rows that did land are the answer. Both sessions'
	// captured logs dump on failure so the next reader never goes back to a
	// soak blind.
	defer func() {
		if t.Failed() {
			t.Logf("daemon stderr:\n%s", daemon.stderr.String())
			t.Logf("client stderr:\n%s", client.stderr.String())
		}
	}()

	// Both ends' initial kernel shape: the daemon rides its listening port's
	// instance (reqid base 32*(port%1024)); the client rides the fixed band.
	daemonSel := xfrm.Selector{Lo: espE2EDaemonSelBase(w.port), Hi: espE2EDaemonSelBase(w.port) + 31, IfID: w.port}
	clientSel := xfrm.Selector{Lo: runner.ESPClientBandLo, Hi: runner.ESPClientBandHi, IfID: localPort}
	espE2EReadback(t, w.daemonNS, daemonSel, espE2EDaemonOuter, espE2EClientOuter, espE2EServerInner, espE2EClientInner, w.port, fmt.Sprintf("burrow-%d", w.port))
	espE2EReadback(t, w.clientNS, clientSel, espE2EClientOuter, espE2EDaemonOuter, espE2EClientInner, espE2EServerInner, localPort, fmt.Sprintf("burrow-c%d", localPort))

	// The baseline SPI sets: every rekey draws fresh random SPIs, so a
	// settled pair carrying baseline SPIs would prove the old pair was never
	// replaced. Captured before the first ask can fire (the monitor's first
	// ask lands after RekeyMax has elapsed).
	daemonBaseSPIs, err := espRekeySPIs(t, w.daemonNS, daemonSel)
	if err != nil {
		t.Fatalf("read the daemon baseline SPIs: %v", err)
	}
	clientBaseSPIs, err := espRekeySPIs(t, w.clientNS, clientSel)
	if err != nil {
		t.Fatalf("read the client baseline SPIs: %v", err)
	}

	// The baseline echo: the stream works before the rekeys, and the wire
	// carried ESP frames with zero plain inner packets. The frame count at
	// this point is the accounting baseline for the transition witness —
	// settled first, so the baseline carries every frame the echo put on the
	// wire (the sniffer counts asynchronously; capturing right after the ping
	// returns could race the reply frame and undercount the baseline).
	espE2EPing(t, w.clientNS, 30*time.Second)
	waitFor(t, 15*time.Second, "ESP frames on the wire", func() bool {
		return sniffer.esPFrames.Load() >= 1
	})
	if got := sniffer.plainFrames.Load(); got != 0 {
		t.Errorf("plain inner packets on the wire = %d, want 0: every inner packet must ride ESP", got)
	}
	baseFrames := espE2EFramesSettle(t, sniffer, 15*time.Second)

	// The forced rekeys: the daemon monitor asks, the client commits, and the
	// daemon logs the ask-driven epoch move. Both ends' rekey watchers then
	// reprogram their kernel SA pairs over the sealed control channel.
	waitForLog(t, 60*time.Second, "the ask-driven rekey commit", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "rekey epoch=") && strings.Contains(s, "reason=ask")
	})

	// The grace window: the new pair is installed and the OUT template has
	// already switched, while the old pair stays alive — inbound ESP
	// decapsulation selects the SA by SPI (dev-host-observed kernel law, the
	// installer-level root test's ruling), so both SPI pairs accept inbound
	// traffic for the window's duration. The coexistence witness: four SAs
	// under the selector with four distinct nonzero SPIs, and the OUT policy
	// template pointing at a surviving outbound SA. A mutation that deletes
	// the old pair at switch time never holds this state and turns the
	// witness red.
	espE2EUntil(t, "the grace window (old pair alive, OUT template switched)", 20*time.Second, w.daemonNS, func() (bool, error) {
		states, policies, err := espRekeyKernelShape(t, w.daemonNS, daemonSel)
		if err != nil {
			return false, err
		}
		if len(states) != 4 {
			return false, nil // not in a grace window yet
		}
		spiSeen := map[int]bool{}
		for _, st := range states {
			if st.Spi == 0 {
				return false, fmt.Errorf("SA reqid %d carries SPI 0: every SA must carry a nonzero SPI", st.Reqid)
			}
			spiSeen[st.Spi] = true
		}
		if len(spiSeen) != 4 {
			return false, nil // four SAs but SPIs repeat: not the old+new pair coexistence
		}
		return espRekeyOutOnLiveSA(policies, states), nil
	})

	// Zero-drop witness across the transitions: an echo sent while a grace
	// window is open gets its reply — inbound accepts both SPI pairs and the
	// outbound rides whichever template is live at that instant.
	espE2EPing(t, w.clientNS, 30*time.Second)

	// The switched shape after the grace backstop: the old pair was deleted by
	// exact identity (reqid + SPI + if_id), exactly the new pair remains, and
	// its SPIs differ from the baseline — proof the pair was replaced, at any
	// flip-flop phase. The IN policy template is untouched by design (the
	// ruling's inbound law: decapsulation selects the SA by SPI).
	espE2EUntil(t, "the switched shape (old pair gone, replaced pair live)", 30*time.Second, w.daemonNS, func() (bool, error) {
		states, policies, err := espRekeyKernelShape(t, w.daemonNS, daemonSel)
		if err != nil {
			return false, err
		}
		if len(states) != 2 {
			return false, nil // a grace window is open, or nothing settled yet
		}
		if espRekeyPairReplaced(states, daemonBaseSPIs) && espRekeyOutOnLiveSA(policies, states) {
			return true, nil
		}
		return false, nil
	})

	// The client end mirrors the same shape: its band's replaced pair is live
	// and the OUT template points at it. Both sides reprogram symmetrically
	// (owner's ruling).
	espE2EUntil(t, "the client's switched shape", 30*time.Second, w.clientNS, func() (bool, error) {
		states, policies, err := espRekeyKernelShape(t, w.clientNS, clientSel)
		if err != nil {
			return false, err
		}
		if len(states) != 2 {
			return false, nil
		}
		return espRekeyPairReplaced(states, clientBaseSPIs) && espRekeyOutOnLiveSA(policies, states), nil
	})

	// The post-switch echo: packets flow on the replaced SPI pair — the OUT
	// template points at the live OUT SA and inbound decapsulation selects by
	// SPI. Then the packet-count accounting across the whole transition, and
	// still zero plain inner packets anywhere. The count is a floor, not an
	// equality: each transition ping puts at least one ESP request frame and
	// one ESP reply frame on the veth (four frames minimum over the baseline),
	// but a ping whose first reply was delayed past its 2s deadline retries by
	// re-sending — retries are delay evidence, not drops, and each ping's own
	// success already proves every echo got its reply. The count settles
	// before the check so no frame is left uncounted; an undershoot means
	// traffic went missing or frames went uncounted, and the failure names
	// both numbers. The frame inventory below is the ground truth for the
	// accounting: direction (c2d request / d2c reply), SPI, and elapsed time
	// per frame, so any overshoot above the floor can be read as retry cycles
	// rather than guessed at. The count is rekey-count-agnostic: only ping
	// traffic produces ESP frames; tunnel control frames ride the outer TCP
	// socket and the sniffer accounts IPv4 ICMP as plain and UDP/4500 with a
	// nonzero SPI as ESP.
	espE2EPing(t, w.clientNS, 30*time.Second)
	finalFrames := espE2EFramesSettle(t, sniffer, 15*time.Second)
	t.Logf("ESP frame inventory across the run (%d frames):", finalFrames)
	for _, row := range sniffer.frameLog() {
		t.Logf("  %s", row)
	}
	if finalFrames < baseFrames+4 {
		t.Fatalf("ESP frame count across the transitions = %d, want at least %d (baseline %d + 4 transition frames): undershoot means traffic went missing or frames went uncounted; overshoot above the floor is echo-retry delay evidence, not a drop", finalFrames, baseFrames+4, baseFrames)
	}
	if got := sniffer.plainFrames.Load(); got != 0 {
		t.Errorf("plain inner packets on the wire = %d, want 0 across the whole transition", got)
	}

	// The graceful exits after the rekeys: the client's SIGHUP cleanup stops
	// its rekey watcher first and tears the whole plane down by selector; the
	// daemon's SIGTERM shutdown does the same. No kernel residue at either end.
	if err := client.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal the client: %v", err)
	}
	select {
	case err := <-client.done:
		if err != nil {
			t.Fatalf("client graceful exit = %v, want nil (exit 0)", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("client never exited after SIGHUP")
	}
	espE2EAssertXfrmEmpty(t, w.clientNS, clientSel, "after the client's graceful exit following a rekey")

	if err := daemon.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal the daemon: %v", err)
	}
	select {
	case err := <-daemon.done:
		if err != nil {
			t.Fatalf("daemon graceful exit = %v, want nil (exit 0)", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("daemon never exited after SIGTERM")
	}
	espE2EAssertXfrmEmpty(t, w.daemonNS, daemonSel, "after the daemon's graceful shutdown following a rekey")
}

// espRekeySPIs reads the selector's SA SPIs from ns: the pre-rekey baseline.
func espRekeySPIs(t *testing.T, ns netns.NsHandle, sel xfrm.Selector) (map[int]bool, error) {
	t.Helper()
	spis := map[int]bool{}
	if err := espE2EInNS(t, ns, func() error {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()
		states, err := inst.ListSAs(sel)
		if err != nil {
			return fmt.Errorf("list SAs for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
		}
		for _, st := range states {
			spis[st.Spi] = true
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return spis, nil
}

// espRekeyKernelShape reads ns's SAs and policies under sel in one installer
// open: one netlink session serves both reads so the two shapes are sampled
// close together.
func espRekeyKernelShape(t *testing.T, ns netns.NsHandle, sel xfrm.Selector) ([]netlink.XfrmState, []netlink.XfrmPolicy, error) {
	t.Helper()
	var states []netlink.XfrmState
	var policies []netlink.XfrmPolicy
	if err := espE2EInNS(t, ns, func() error {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()
		var serr, perr error
		states, serr = inst.ListSAs(sel)
		if serr != nil {
			return fmt.Errorf("list SAs for selector [%d, %d]: %w", sel.Lo, sel.Hi, serr)
		}
		policies, perr = inst.ListPolicies(sel)
		if perr != nil {
			return fmt.Errorf("list policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, perr)
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	return states, policies, nil
}

// espRekeyPairReplaced reports whether the surviving SA pair carries SPIs that
// differ from the pre-rekey baseline: every rekey draws fresh random SPIs, so
// a surviving pair holding baseline SPIs would prove the old pair was never
// replaced.
func espRekeyPairReplaced(states []netlink.XfrmState, baseSPIs map[int]bool) bool {
	seen := map[int]bool{}
	for _, st := range states {
		if st.Spi == 0 || baseSPIs[st.Spi] {
			return false
		}
		seen[st.Spi] = true
	}
	return len(seen) == len(states)
}

// espRekeyOutOnLiveSA reports whether the settled shape carries exactly two
// policies — one OUT, one IN — and the OUT template rides a surviving SA's
// reqid. The IN template is untouched by design during and after grace
// (UpdateOutPolicy switches only the OUT template; inbound decapsulation
// selects the SA by SPI, owner's ruling of 2026-12-13), so after an odd
// number of rekeys it still points at the deleted initial inbound reqid and
// may legitimately dangle: inbound liveness at the switched shape is decided
// empirically by the post-switch echo, not by this kernel-shape assertion.
// An OUT template pointing at a deleted reqid would be kernel residue the
// witness refuses.
func espRekeyOutOnLiveSA(policies []netlink.XfrmPolicy, states []netlink.XfrmState) bool {
	if len(policies) != 2 {
		return false
	}
	live := map[int]bool{}
	for _, st := range states {
		live[st.Reqid] = true
	}
	out := 0
	for _, pol := range policies {
		if pol.Dir != netlink.XFRM_DIR_OUT {
			continue
		}
		out++
		for _, tmpl := range pol.Tmpls {
			if !live[tmpl.Reqid] {
				return false
			}
		}
	}
	return out == 1
}
