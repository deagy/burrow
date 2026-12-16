//go:build linux

package main

// Crash-restart reconciliation witness: a REAL daemon binary is SIGKILLed with
// its ESP session live, and the parent proves the kernel objects survived the
// userspace death (userspace death != kernel death), restarts the binary on
// the same port, and asserts the startup reconciliation deleted exactly the
// stale burrow-owned objects — a foreign decoy SA survives byte-identical
// (GETSA fields compared before the crash and after the restart) — while the
// leftover xfrm interface is handled so the reopen binds a fresh plane. The
// re-established session then carries fresh random SPIs, disjoint from the
// pre-crash set, and traffic flows again.
//
// The kill is a real SIGKILL through the harness proc (espE2EStopProc's kill
// path is the same syscall); the daemon's deferred teardown never runs, so
// every kernel object it installed stays in the namespace. The assertions read
// the kernel itself — SAD/policy enumeration by the instance selector, raw
// state dumps for the foreign decoy, and the xfrm interface read-back — never
// a log line alone.

import (
	"bytes"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
)

// espCrashSAIdentity is the full kernel identity of one owned SA: the fields
// the reconciliation deletes by, plus the key material and AEAD shape. The
// leftover-survival assertion compares these field-for-field, so a surviving
// SA proves it is byte-for-byte the one the crashed instance installed.
type espCrashSAIdentity struct {
	Spi      int
	Reqid    int
	AeadName string
	Key      []byte
}

// espCrashForeignState is the raw GETSA dump of the foreign decoy, captured
// before the crash and re-read after the restart for the byte-identical
// comparison. Every field the kernel serializes for this SA is compared: SPI,
// reqid, AEAD name/key/ICV width, the lifetime limits, direction, if_id, ESN,
// and the replay window.
type espCrashForeignState struct {
	Spi          int
	Reqid        int
	AeadName     string
	Key          []byte
	ICVLen       int
	Limits       netlink.XfrmStateLimits
	SADir        netlink.SADir
	Ifid         int
	ESN          bool
	ReplayWindow int
}

// espCrashDumpOwned reads the daemon instance's owned kernel state inside ns:
// the two session SAs under sel (full identity each) and the policy count.
func espCrashDumpOwned(t *testing.T, ns netns.NsHandle, sel xfrm.Selector) ([]espCrashSAIdentity, int) {
	t.Helper()
	var sAs []espCrashSAIdentity
	var polCount int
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
			id := espCrashSAIdentity{Spi: st.Spi, Reqid: st.Reqid}
			if st.Aead != nil {
				id.AeadName = st.Aead.Name
				id.Key = append([]byte(nil), st.Aead.Key...)
			}
			sAs = append(sAs, id)
		}

		policies, err := inst.ListPolicies(sel)
		if err != nil {
			return fmt.Errorf("list policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
		}
		polCount = len(policies)
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}
	return sAs, polCount
}

// espCrashAssertOwnedSurvive proves the crashed instance's owned objects are
// still in the kernel under sel after the SIGKILL: exactly the two session SAs
// with the pre-crash identities (SPI, reqid, AEAD name, key bytes) and the two
// policies. A userspace death leaves every kernel object behind — this is the
// half of the witness that proves the crash actually left state for the
// restart to reconcile.
func espCrashAssertOwnedSurvive(t *testing.T, ns netns.NsHandle, sel xfrm.Selector, wantSAs []espCrashSAIdentity, wantPolCount int) {
	t.Helper()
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
		if len(states) != len(wantSAs) {
			return fmt.Errorf("SAD under selector [%d, %d] after the crash = %d SAs, want %d (the crashed instance's live session state must survive)", sel.Lo, sel.Hi, len(states), len(wantSAs))
		}
		seen := make(map[int]bool, len(states))
		for _, st := range states {
			seen[st.Spi] = true
		}
		for _, want := range wantSAs {
			if !seen[want.Spi] {
				return fmt.Errorf("pre-crash SA spi %#08x did not survive the crash", want.Spi)
			}
		}
		for _, st := range states {
			for _, want := range wantSAs {
				if st.Spi != want.Spi {
					continue
				}
				if st.Reqid != want.Reqid {
					return fmt.Errorf("surviving SA spi %#08x reqid = %d, pre-crash %d: identity must be byte-identical", st.Spi, st.Reqid, want.Reqid)
				}
				if st.Aead == nil || st.Aead.Name != want.AeadName {
					return fmt.Errorf("surviving SA spi %#08x AEAD = %v, pre-crash %q: identity must be byte-identical", st.Spi, st.Aead, want.AeadName)
				}
				if st.Aead != nil && !bytes.Equal(st.Aead.Key, want.Key) {
					return fmt.Errorf("surviving SA spi %#08x key bytes differ from the pre-crash key", st.Spi)
				}
			}
		}

		policies, err := inst.ListPolicies(sel)
		if err != nil {
			return fmt.Errorf("list policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
		}
		if len(policies) != wantPolCount {
			return fmt.Errorf("policy table under selector [%d, %d] after the crash = %d policies, want %d (the crashed instance's policies must survive)", sel.Lo, sel.Hi, len(policies), wantPolCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}
}

// espCrashDumpForeign reads the foreign decoy SA (reqid 900) out of the raw SAD
// inside ns and captures every serialized field for the byte-identical
// comparison across the restart.
func espCrashDumpForeign(t *testing.T, ns netns.NsHandle) espCrashForeignState {
	t.Helper()
	var got espCrashForeignState
	found := false
	if err := espE2EInNS(t, ns, func() error {
		h, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open handle: %w", err)
		}
		defer h.Close()
		states, err := h.XfrmStateList(nl.FAMILY_ALL)
		if err != nil {
			return fmt.Errorf("enumerate SAD: %w", err)
		}
		for _, st := range states {
			if st.Reqid != 900 {
				continue
			}
			found = true
			got = espCrashForeignState{
				Spi:          st.Spi,
				Reqid:        st.Reqid,
				Limits:       st.Limits,
				SADir:        st.SADir,
				Ifid:         st.Ifid,
				ESN:          st.ESN,
				ReplayWindow: st.ReplayWindow,
			}
			if st.Aead != nil {
				got.AeadName = st.Aead.Name
				got.Key = append([]byte(nil), st.Aead.Key...)
				got.ICVLen = st.Aead.ICVLen
			}
			return nil
		}
		return fmt.Errorf("foreign decoy SA (reqid 900) absent from the SAD")
	}); err != nil {
		t.Fatalf("%v", err)
	}
	if !found {
		t.Fatal("foreign decoy SA (reqid 900) absent from the SAD")
	}
	return got
}

// espCrashAssertForeignIdentical re-reads the foreign decoy inside ns and
// compares every field against the pre-crash dump: the restart's
// selector-scoped reconciliation must leave it byte-identical.
func espCrashAssertForeignIdentical(t *testing.T, ns netns.NsHandle, want espCrashForeignState) {
	t.Helper()
	got := espCrashDumpForeign(t, ns)
	type field struct {
		name string
		a, b any
	}
	fields := []field{
		{"Spi", want.Spi, got.Spi},
		{"Reqid", want.Reqid, got.Reqid},
		{"AEAD name", want.AeadName, got.AeadName},
		{"ICV len", want.ICVLen, got.ICVLen},
		{"limits", fmt.Sprintf("%+v", want.Limits), fmt.Sprintf("%+v", got.Limits)},
		{"direction", want.SADir, got.SADir},
		{"if_id", want.Ifid, got.Ifid},
		{"ESN", want.ESN, got.ESN},
		{"replay window", want.ReplayWindow, got.ReplayWindow},
	}
	for _, f := range fields {
		if f.a != f.b {
			t.Fatalf("foreign decoy field %s changed across the restart: pre-crash %v, post-restart %v — selector-scoped reconciliation must leave foreign state byte-identical", f.name, f.a, f.b)
		}
	}
	if !bytes.Equal(want.Key, got.Key) {
		t.Fatal("foreign decoy key bytes changed across the restart: selector-scoped reconciliation must leave foreign state byte-identical")
	}
}

// espCrashAssertFreshSPIs proves the re-established session's SAs under sel
// carry fresh random SPIs, disjoint from every SPI in the pre-crash set: the
// restart ran a new keying exchange, so the old session's SPIs are gone and
// the new ones cannot collide with them (random 32-bit draws). The count read
// is a bounded poll: espE2EWaitXfrmLink above waits for the CLIENT-side xfrm
// link, but the daemon installs its SA pair only after that link appears, so
// on a loaded runner the SAD count races the daemon's install. Retry the
// selector read every ~500ms up to 30s and report the count failure only on
// timeout; once the count condition holds, the freshness and SPI-disjointness
// assertions run immediately.
func espCrashAssertFreshSPIs(t *testing.T, ns netns.NsHandle, sel xfrm.Selector, stale []espCrashSAIdentity) {
	t.Helper()
	staleSPIs := make(map[int]bool, len(stale))
	for _, id := range stale {
		staleSPIs[id.Spi] = true
	}
	deadline := time.Now().Add(30 * time.Second)
	var lastCount int
	for {
		count := -1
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
			count = len(states)
			if count != 2 {
				return nil // the daemon has not finished installing its pair yet: keep polling
			}
			for _, st := range states {
				if st.Spi == 0 {
					return fmt.Errorf("re-established SA carries SPI 0: every installed SA carries a random nonzero SPI")
				}
				if staleSPIs[st.Spi] {
					return fmt.Errorf("re-established SA spi %#08x collides with a pre-crash SPI: the restart must run a fresh keying exchange", st.Spi)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("%v", err)
		}
		lastCount = count
		if count == 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("SAD under selector [%d, %d] after re-establishment = %d SAs, want 2 (outbound and inbound)", sel.Lo, sel.Hi, lastCount)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// espCrashWaitInnerRoute waits for the client-side inner route to the server
// inner (10.98.1.2/32) to appear in ns. The route lands during the client's
// session handoff, after its xfrm interface already exists, so an echo sent in
// that window fails with ENETUNREACH instead of crossing the tunnel: the
// witness waits for the route the echo depends on rather than racing it.
func espCrashWaitInnerRoute(t *testing.T, ns netns.NsHandle) {
	t.Helper()
	espE2EUntil(t, "the client inner route "+espE2EServerInner+"/32", 30*time.Second, ns, func() (bool, error) {
		h, err := netlink.NewHandle()
		if err != nil {
			return false, fmt.Errorf("open netlink handle: %w", err)
		}
		defer h.Close()
		routes, err := h.RouteList(nil, netlink.FAMILY_V4)
		if err != nil {
			return false, fmt.Errorf("list routes in namespace: %w", err)
		}
		want := espE2EServerInner + "/32"
		for _, rt := range routes {
			if rt.Dst != nil && rt.Dst.String() == want {
				return true, nil
			}
		}
		return false, nil
	})
}

// TestESPCrashRestartReconcileRootWitness kills a serving daemon with its ESP
// session live, proves the kernel state survived, restarts it on the same
// port, and witnesses the startup reconciliation: exactly the stale
// burrow-owned objects die (the foreign decoy survives byte-identical), the
// leftover xfrm interface is handled so the reopen binds, and the new session
// carries fresh SPIs with traffic flowing.
func TestESPCrashRestartReconcileRootWitness(t *testing.T) {
	w := espE2EBase(t, "becrasrv", "becracli", true)
	defer espE2ECleanup(t, w)

	// The foreign decoy is seeded before the daemon builds: it rides reqid 900,
	// outside every burrow ownership range, and must survive every
	// selector-scoped deletion untouched.
	espE2ESeedForeignSA(t, w.daemonNS)
	foreignBefore := espCrashDumpForeign(t, w.daemonNS)

	// The second-generation procs are declared up front so the failure
	// diagnostics below can name their logs too: a client2 that never builds
	// its plane is as diagnostic as a daemon2 that never serves.
	var daemon2, client2 *espE2EProc

	daemonSel := xfrm.Selector{Lo: espE2EDaemonSelBase(w.port), Hi: espE2EDaemonSelBase(w.port) + 31, IfID: w.port}
	daemonIface := fmt.Sprintf("burrow-%d", w.port)

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	clientConfPath := espE2EWriteClientConf(t, w)
	client := espE2EStartProc(t, w.clientNSName, w.bin, "up", clientConfPath)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon stderr:\n%s", daemon.stderr.String())
			t.Logf("daemon stdout:\n%s", daemon.stdout.String())
			t.Logf("client stderr:\n%s", client.stderr.String())
			t.Logf("client stdout:\n%s", client.stdout.String())
			if daemon2 != nil {
				t.Logf("daemon2 stderr:\n%s", daemon2.stderr.String())
				t.Logf("daemon2 stdout:\n%s", daemon2.stdout.String())
			}
			if client2 != nil {
				t.Logf("client2 stderr:\n%s", client2.stderr.String())
				t.Logf("client2 stdout:\n%s", client2.stdout.String())
			}
		}
	})

	localPort := espE2EClientLocalPort(t, w.clientNSName, w.daemonAddr)
	espE2EWaitXfrmLink(t, w.clientNS, fmt.Sprintf("burrow-c%d", localPort), localPort)

	// The session is live before the crash: one ICMP echo crosses as ESP.
	espCrashWaitInnerRoute(t, w.clientNS)
	espE2EPing(t, w.clientNS, 30*time.Second)

	// Pre-crash dump of the daemon end's owned state: the two session SAs with
	// their full identities, the policy count, and the full kernel shape.
	preSAs, prePolCount := espCrashDumpOwned(t, w.daemonNS, daemonSel)
	if len(preSAs) != 2 {
		t.Fatalf("pre-crash SAD under selector [%d, %d] = %d SAs, want 2 (outbound and inbound)", daemonSel.Lo, daemonSel.Hi, len(preSAs))
	}
	if prePolCount != 2 {
		t.Fatalf("pre-crash policy table under selector [%d, %d] = %d policies, want 2", daemonSel.Lo, daemonSel.Hi, prePolCount)
	}
	espE2EReadback(t, w.daemonNS, daemonSel, espE2EDaemonOuter, espE2EClientOuter, espE2EServerInner, espE2EClientInner, w.port, daemonIface)

	// The crash: a real SIGKILL on the serving daemon. Its deferred teardown
	// never runs, so every kernel object it installed stays behind.
	if err := daemon.cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL the serving daemon: %v", err)
	}
	select {
	case err := <-daemon.done:
		if err == nil {
			t.Fatalf("daemon exited cleanly after SIGKILL: the crash must kill it by signal")
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("daemon was not reaped within 15s after SIGKILL")
	}

	// Userspace death != kernel death: the crashed instance's owned state
	// survived in the namespace, byte-identical, along with its xfrm interface.
	espCrashAssertOwnedSurvive(t, w.daemonNS, daemonSel, preSAs, prePolCount)
	espE2EWaitXfrmLink(t, w.daemonNS, daemonIface, w.port)
	espE2EForeignSurvives(t, w.daemonNS)

	// Retire the old client so the restart's witnesses are deterministic. Its
	// TCP connection died with the daemon, and its one-shot terminal exit after
	// truncation runs the full undo walk — netconf, the inner routes, the
	// SA/policy pair, and its xfrm interface. A SIGKILL here would skip that
	// walk: the server inner route 10.98.1.2/32 would survive in the client
	// namespace, and the restarted client's handoff would refuse with EEXIST.
	// Waiting on the process's own exit (rather than killing it) keeps the
	// cleanup asserted below honest: it is the product's teardown, not the
	// test's.
	select {
	case err := <-client.done:
		// The terminal exit code is not what the witness checks: what it
		// checks is that the undo walk ran, asserted below.
		_ = err
	case <-time.After(30 * time.Second):
		t.Fatalf("the crashed-session client never exited after its session died")
	}
	// The retired client left nothing behind: no owned state under its selector,
	// and the inner route it installed through the tunnel is gone.
	espE2EAssertXfrmEmpty(t, w.clientNS, xfrm.Selector{Lo: runner.ESPClientBandLo, Hi: runner.ESPClientBandHi, IfID: localPort}, "after the crashed-session client's retirement")
	if err := espE2EInNS(t, w.clientNS, func() error {
		h, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in client namespace: %w", err)
		}
		defer h.Close()
		routes, err := h.RouteList(nil, netlink.FAMILY_V4)
		if err != nil {
			return fmt.Errorf("list routes in client namespace: %w", err)
		}
		for _, rt := range routes {
			if rt.Dst != nil && rt.Dst.String() == "10.98.1.2/32" {
				return fmt.Errorf("retired client left route 10.98.1.2/32 behind; the restarted client's handoff would refuse with EEXIST")
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}

	// The restart on the same port: the leftover xfrm interface under
	// burrow-<port> is evidence of the crashed instance (its if_id IS the
	// port), so the fresh instance deletes it before binding a new carrier.
	// Without that handling the reopen fails with EEXIST and never serves.
	daemon2 = espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	waitForLog(t, 30*time.Second, "the restarted daemon serving banner", daemon2.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	// The startup reconciliation deleted exactly the stale owned objects: the
	// instance's selector range is empty, the foreign decoy is byte-identical,
	// and the fresh instance rebuilt its xfrm interface.
	espE2EAssertXfrmEmpty(t, w.daemonNS, daemonSel, "after the crash-restart reconciliation")
	espCrashAssertForeignIdentical(t, w.daemonNS, foreignBefore)
	espE2EWaitXfrmLink(t, w.daemonNS, daemonIface, w.port)

	// The session re-establishes with fresh SPIs: a new client connects, the
	// kernel reads back two SAs whose SPIs are disjoint from the pre-crash
	// set, and traffic flows again.
	client2 = espE2EStartProc(t, w.clientNSName, w.bin, "up", clientConfPath)
	localPort2 := espE2EClientLocalPort(t, w.clientNSName, w.daemonAddr)
	espE2EWaitXfrmLink(t, w.clientNS, fmt.Sprintf("burrow-c%d", localPort2), localPort2)
	espCrashAssertFreshSPIs(t, w.daemonNS, daemonSel, preSAs)
	espCrashWaitInnerRoute(t, w.clientNS)
	espE2EPing(t, w.clientNS, 30*time.Second)

	// Graceful retirements: the client exits on SIGHUP (exit 0, its kernel
	// objects torn down), then the daemon on SIGTERM (exit 0).
	if err := client2.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal the restarted client: %v", err)
	}
	select {
	case err := <-client2.done:
		if err != nil {
			t.Fatalf("restarted client graceful exit = %v, want nil (exit 0)", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("restarted client never exited after SIGHUP")
	}
	espE2EAssertXfrmEmpty(t, w.clientNS, xfrm.Selector{Lo: runner.ESPClientBandLo, Hi: runner.ESPClientBandHi, IfID: localPort2}, "after the restarted client's graceful exit")

	if err := daemon2.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal the restarted daemon: %v", err)
	}
	select {
	case err := <-daemon2.done:
		if err != nil {
			t.Fatalf("restarted daemon graceful exit = %v, want nil (exit 0)", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("restarted daemon never exited after SIGTERM")
	}
}
