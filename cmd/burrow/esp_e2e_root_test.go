//go:build linux

package main

// ESP end-to-end kernel witnesses: the client-side data-plane handoff (the
// owner's ruling of 2026-12-13) exercised against a REAL daemon binary and
// REAL client binaries over TCP, inside two named network namespaces joined by
// a veth pair. Every assertion reads the kernel itself — xfrm read-backs, an
// AF_PACKET sniffer on the wire, and a raw ICMP exchange — never a log line
// alone. The suite is rooted: it needs CAP_NET_ADMIN/CAP_NET_RAW on the
// 6.18.33.1 aarch64 WSL2 witness host.
//
// Topology (every case rebuilds it fresh):
//
//	client ns: veth outer 10.98.0.1/24, inner 10.98.1.1/32 on the veth
//	daemon ns: veth outer 10.98.0.2/24; the daemon's own up flow puts
//	           10.98.1.2/32 on its TUN from the conf [Interface].Address
//
// The daemon runs `burrow up <server.conf>` as a subprocess. ESP-expecting
// clients run `burrow up <client.conf>` with [Tunnel] DataPlane = esp — the
// flag-path dial never loads a conf, so only the conf path can declare the
// plane — while the userspace-default witness client runs `burrow dial
// --addr ... --tun ...`. Every process is entered with nsenter
// --net=/run/netns/<name>, which execs directly, so the command's pid IS the
// burrow process and signals reach it without a proxy.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The witness topology's fixed addresses. The outer /24 rides the veth pair;
// the inner /32s are the tunnel endpoints — the client inner on its veth, the
// server inner on the daemon TUN via the conf.
const (
	espE2EClientOuter = "10.98.0.1"
	espE2EDaemonOuter = "10.98.0.2"
	espE2EClientInner = "10.98.1.1"
	espE2EServerInner = "10.98.1.2"
	espE2EOuterPrefix = 24
	// espE2EEncapPort is the UDP encapsulation port every ESP frame rides
	// (the same 4500 both ends install with).
	espE2EEncapPort = 4500
)

// espE2ESkipOrFatal is the suite's root-axis gate, naming the witness host
// and kernel in both branches: a skip must say what environment could not
// host the witness, and BURROW_REQUIRE_ROOT=1 turns the same condition into a
// fatal (the root-gated run may never report a green run it never performed).
func espE2ESkipOrFatal(t *testing.T, reason string) {
	t.Helper()
	if requireRootRequested() {
		t.Fatalf("BURROW_REQUIRE_ROOT=1 but the root axis could not run: %s — the ESP e2e witness requires root on the 6.18.33.1 aarch64 WSL2 witness host", reason)
	}
	t.Skipf("root axis unavailable: %s — the ESP e2e witness requires root on the 6.18.33.1 aarch64 WSL2 witness host (kernel 6.18.33.1)", reason)
}

// espE2EWitness is one case's shared base: the built binary, the identities,
// the reserved port, the server conf, and the two named namespaces with their
// veth ends already addressed. The caller owns process lifecycles and the
// namespace cleanup (espE2ECleanup).
type espE2EWitness struct {
	bin         string
	dir         string
	alice       testIdentity
	sk          testServerKey
	clientsPath string
	statusPath  string
	confPath    string

	port       int
	daemonAddr string // "10.98.0.2:<port>"

	clientNSName string
	daemonNSName string
	clientNS     netns.NsHandle
	daemonNS     netns.NsHandle
	origNS       netns.NsHandle

	clientVethIdx int
	daemonVethIdx int

	srvTun string
	cliTun string
}

// espE2EBase builds one case's shared base. srvTun/cliTun are the TUN device
// names the daemon conf and the client --tun flag carry; espMode selects the
// conf's [Tunnel] DataPlane = esp section (absent = the userspace default).
func espE2EBase(t *testing.T, srvTun, cliTun string, espMode bool) *espE2EWitness {
	t.Helper()
	if os.Geteuid() != 0 {
		espE2ESkipOrFatal(t, "not running as root")
	}

	origNS, err := netns.Get()
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("reading the original namespace: %v", err))
	}

	clientNSName, clientNS := espE2ENetns(t, origNS, "burrow-e2e-cli")
	daemonNSName, daemonNS := espE2ENetns(t, origNS, "burrow-e2e-srv")

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	clientsPath := filepath.Join(dir, "clients.json")
	writeTunClients(t, clientsPath, []testIdentity{alice}, []string{espE2EClientInner})
	statusPath := statusSocketPath(t, "esp-e2e-status")

	addr := reserveAddr(t, espE2EPortBase)
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split reserved address %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse reserved port %q: %v", portStr, err)
	}
	daemonAddr := espE2EDaemonOuter + ":" + portStr

	w := &espE2EWitness{
		bin:          buildBurrowBinary(t),
		dir:          dir,
		alice:        alice,
		sk:           sk,
		clientsPath:  clientsPath,
		statusPath:   statusPath,
		port:         port,
		daemonAddr:   daemonAddr,
		clientNSName: clientNSName,
		daemonNSName: daemonNSName,
		clientNS:     clientNS,
		daemonNS:     daemonNS,
		origNS:       origNS,
		srvTun:       srvTun,
		cliTun:       cliTun,
	}

	// The veth pair is created in the original namespace and one end moved
	// into each witness namespace; each namespace then addresses its own end.
	clientIdx, daemonIdx := espE2EVethPair(t, clientNS, daemonNS)
	w.clientVethIdx = clientIdx
	w.daemonVethIdx = daemonIdx

	confPath := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(confPath, []byte(espE2EServerConf(t, w, espMode)), 0o600); err != nil {
		t.Fatalf("write server conf %s: %v", confPath, err)
	}
	w.confPath = confPath
	return w
}

// espE2ECleanup retires the namespaces. Processes are the caller's to stop
// first (espE2EStopProc); a namespace with a live process inside survives the
// unmount, so the defers must run stops before this.
func espE2ECleanup(t *testing.T, w *espE2EWitness) {
	t.Helper()
	_ = w.clientNS.Close()
	_ = w.daemonNS.Close()
	_ = w.origNS.Close()
	if err := netns.DeleteNamed(w.clientNSName); err != nil {
		t.Logf("delete namespace %s: %v", w.clientNSName, err)
	}
	if err := netns.DeleteNamed(w.daemonNSName); err != nil {
		t.Logf("delete namespace %s: %v", w.daemonNSName, err)
	}
}

// espE2EServerConf renders the server conf body. The [Tunnel] section exists
// only in ESP mode — its absence is the userspace default, and case (b)
// witnesses exactly that absence with a current client.
func espE2EServerConf(t *testing.T, w *espE2EWitness, espMode bool) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nTun = %s\nAddress = %s/32\n\n", w.srvTun, espE2EServerInner)
	// A userspace daemon admits the sealed hybrid suite deliberately: an
	// ESP-posture client pins hybrid at establishment, and the default
	// allowlist (ml-kem only) would refuse such a client at the handshake,
	// before the layer this matrix witnesses — the named inner-address-record
	// refusal — is ever reached. The suite-refusal path has its own golden.
	// An ESP daemon admits hybrid through its own data-plane posture.
	daemonExtra := ""
	if !espMode {
		daemonExtra = "AllowedSuites = hybrid\n"
	}
	fmt.Fprintf(&b, "[Daemon]\nListen = %s\nClientKeyFile = %s\nServerKeyFile = %s\nStatusSocket = %s\nShutdownTimeout = 1s\n%s\n", w.daemonAddr, w.clientsPath, w.sk.seedPath, w.statusPath, daemonExtra)
	if espMode {
		b.WriteString("[Tunnel]\nDataPlane = esp\n")
	}
	return b.String()
}

// espE2EClientConf renders an ESP-expecting client conf body. The client
// launches via `burrow up <conf>` — the flag-path dial never loads a conf and
// so cannot declare a data plane — and the [Tunnel] section's DataPlane = esp
// is what gates the client's inner-address record read. No [Tunnel] Reconnect
// key: the reconnect engine stays off, so a session failure is a one-shot
// terminal exit.
func espE2EClientConf(t *testing.T, w *espE2EWitness) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "[Server]\nEndpoint = %s\nClientID = %s\nIdentityFile = %s\nServerKey = %s\n\n", w.daemonAddr, w.alice.id, w.alice.seedPath, w.sk.pubPath)
	fmt.Fprintf(&b, "[Interface]\nTun = %s\n\n", w.cliTun)
	b.WriteString("[Tunnel]\nDataPlane = esp\n")
	return b.String()
}

// espE2EWriteClientConf writes the ESP-expecting client conf into the case's
// temp dir at 0600 (the root governance audit refuses a loose conf) and
// returns its path.
func espE2EWriteClientConf(t *testing.T, w *espE2EWitness) string {
	t.Helper()
	clientConfPath := filepath.Join(w.dir, "client.conf")
	if err := os.WriteFile(clientConfPath, []byte(espE2EClientConf(t, w)), 0o600); err != nil {
		t.Fatalf("write client conf %s: %v", clientConfPath, err)
	}
	return clientConfPath
}

// espE2ENetns creates one named namespace and returns the calling thread to
// the original one afterwards: NewNamed unshares the thread into the new
// namespace, so creation is always followed by a return to the saved one. The
// caller owns cleanup (Close + DeleteNamed).
func espE2ENetns(t *testing.T, origNS netns.NsHandle, prefix string) (string, netns.NsHandle) {
	t.Helper()
	// The thread must be pinned: NewNamed unshares the CALLING thread into the
	// new namespace, and the return to origNS must happen on that same thread.
	// Without the pin, the scheduler may migrate the goroutine between the two
	// calls, leaving the original thread stranded in the new namespace — and a
	// stranded thread later runs host-side work (e.g. a 127.0.0.1 bind) that
	// fails with EADDRNOTAVAIL because loopback does not exist there.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("naming the namespace: %v", err))
	}
	name := prefix + "-" + hex.EncodeToString(rnd)
	ns, err := netns.NewNamed(name)
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("creating the namespace: %v", err))
	}
	if err := netns.Set(origNS); err != nil {
		_ = netns.DeleteNamed(name)
		espE2ESkipOrFatal(t, fmt.Sprintf("leaving the namespace: %v", err))
	}
	return name, ns
}

// espE2EVethPair builds the pair in the original namespace, moves one end into
// each witness namespace, and addresses them: the client end carries the outer
// /24 plus its inner /32, the daemon end carries the outer /24 (the daemon's
// own up flow adds its inner address to the TUN from the conf). Each namespace
// gets rp_filter disabled — the inner addresses have no plain reverse route,
// and strict RPF would drop the flows before the xfrm policies ever see them.
func espE2EVethPair(t *testing.T, clientNS, daemonNS netns.NsHandle) (clientIdx, daemonIdx int) {
	t.Helper()
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("naming the veth pair: %v", err))
	}
	suffix := hex.EncodeToString(rnd)
	cliVeth := "bevcli-" + suffix
	srvVeth := "bevsvr-" + suffix

	hOrig, err := netlink.NewHandle()
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("opening the original handle: %v", err))
	}
	defer hOrig.Close()
	if err := hOrig.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: cliVeth},
		PeerName:  srvVeth,
	}); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("creating the veth pair: %v", err))
	}
	cliLink, err := hOrig.LinkByName(cliVeth)
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("reading the client veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(cliLink, int(clientNS)); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("moving the client veth end: %v", err))
	}
	srvLink, err := hOrig.LinkByName(srvVeth)
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("reading the daemon veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(srvLink, int(daemonNS)); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("moving the daemon veth end: %v", err))
	}

	clientDone := make(chan int, 1)
	daemonDone := make(chan int, 1)
	go func() { clientDone <- espE2EAddressEnd(t, clientNS, cliVeth, espE2EClientOuter, true) }()
	go func() { daemonDone <- espE2EAddressEnd(t, daemonNS, srvVeth, espE2EDaemonOuter, false) }()

	clientIdx = <-clientDone
	daemonIdx = <-daemonDone
	return clientIdx, daemonIdx
}

// espE2EAddressEnd addresses one veth end inside ns: the outer /24, the inner
// /32 when withInner, the link up, and rp_filter off. It returns the link
// index. A failure here is an environment failure on the root axis, so it
// takes the skip-or-fatal gate rather than a bare fatal.
func espE2EAddressEnd(t *testing.T, ns netns.NsHandle, vethName, outer string, withInner bool) int {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Return the thread to the original namespace before the pin is released:
	// a thread left inside a witness namespace is later reused by the scheduler
	// for host-side work, where 127.0.0.1 cannot be bound (EADDRNOTAVAIL).
	if orig, err := netns.Get(); err == nil {
		defer func() { _ = netns.Set(orig) }()
	}
	if err := netns.Set(ns); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("entering namespace for %s: %v", vethName, err))
	}
	h, err := netlink.NewHandle()
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("opening the handle for %s: %v", vethName, err))
	}
	defer h.Close()
	link, err := h.LinkByName(vethName)
	if err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("reading %s in its namespace: %v", vethName, err))
	}
	if err := h.AddrAdd(link, &netlink.Addr{IPNet: espE2ERouterNet(outer, espE2EOuterPrefix)}); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("addressing %s outer: %v", vethName, err))
	}
	if withInner {
		if err := h.AddrAdd(link, &netlink.Addr{IPNet: espE2EHostNet(espE2EClientInner)}); err != nil {
			espE2ESkipOrFatal(t, fmt.Sprintf("addressing %s inner: %v", vethName, err))
		}
	}
	if err := h.LinkSetUp(link); err != nil {
		espE2ESkipOrFatal(t, fmt.Sprintf("bringing %s up: %v", vethName, err))
	}
	espE2ESetRpFilter(t)
	return link.Attrs().Index
}

// espE2ESetRpFilter disables reverse-path filtering in the current namespace.
func espE2ESetRpFilter(t *testing.T) {
	t.Helper()
	for _, p := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/default/rp_filter",
	} {
		if err := os.WriteFile(p, []byte("0\n"), 0o644); err != nil {
			espE2ESkipOrFatal(t, fmt.Sprintf("writing %s: %v", p, err))
		}
	}
}

// espE2EHostNet is the /32 host net for one IPv4 literal.
func espE2EHostNet(ip string) *net.IPNet {
	return espE2ERouterNet(ip, 32)
}

// espE2ERouterNet builds an IPNet for ip with the given prefix length. The
// host IP is preserved verbatim: ParseCIDR would normalize it to the network
// address (10.98.0.1/24 -> 10.98.0.0), and AddrAdd would then install the
// network address on the link — the bind target would never exist.
func espE2ERouterNet(ip string, bits int) *net.IPNet {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		panic(fmt.Sprintf("espE2E: %s is not an IP literal", ip))
	}
	return &net.IPNet{IP: parsed, Mask: net.CIDRMask(bits, 8*len(parsed))}
}

// espE2EProc is one subprocess (daemon or client) entered with nsenter. The
// stdin pipe stays open for the process's whole life — dial never reads it in
// packet mode, but holding it open keeps the shape honest and the pipe's end
// deterministic. nsenter execs directly, so cmd.Process.Pid IS the burrow
// process: signals reach it without a proxy.
type espE2EProc struct {
	cmd    *exec.Cmd
	stdout *safeBuffer
	stderr *safeBuffer
	done   chan error
	stdinR *os.File
	stdinW *os.File
}

// espE2EStartProc starts `nsenter --net=/run/netns/<ns> <bin> <args...>` and
// returns the running process. Its output lands in safeBuffers the log waits
// can read.
func espE2EStartProc(t *testing.T, nsName, bin string, args ...string) *espE2EProc {
	t.Helper()
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatalf("open the stdin pipe: %v", err)
	}
	cmd := exec.Command("nsenter", append([]string{"--net=/run/netns/" + nsName, bin}, args...)...)
	cmd.Stdin = stdinR
	cmd.Stdout = &safeBuffer{}
	cmd.Stderr = &safeBuffer{}
	if err := cmd.Start(); err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		espE2ESkipOrFatal(t, fmt.Sprintf("starting %s in %s: %v", bin, nsName, err))
	}
	p := &espE2EProc{cmd: cmd, stdout: cmd.Stdout.(*safeBuffer), stderr: cmd.Stderr.(*safeBuffer), done: make(chan error, 1), stdinR: stdinR, stdinW: stdinW}
	go func() { p.done <- cmd.Wait() }()
	return p
}

// espE2EStopProc kills the process if it is still running, waits for its end,
// and closes the stdin pipe. It is safe to call twice (the normal-exit path
// has already reaped the process).
func espE2EStopProc(t *testing.T, p *espE2EProc) {
	t.Helper()
	// The process may already have been reaped — by an earlier call to this
	// helper, or by an explicit wait in the test body that consumed the done
	// channel. cmd.Wait() sets ProcessState when it returns, so ProcessState is
	// the authoritative "already reaped" signal. Blocking on the done channel
	// again would hang forever: the send goroutine already exited and nothing
	// more will ever arrive.
	if p.cmd.ProcessState != nil {
		_ = p.stdinR.Close()
		_ = p.stdinW.Close()
		return
	}
	select {
	case err := <-p.done:
		// cmd.Wait() returned on its own; the send goroutine has exited.
		// The reap outcome is not what cleanup checks here.
		_ = err
	default:
		if err := p.cmd.Process.Kill(); err != nil {
			t.Logf("kill %d: %v", p.cmd.Process.Pid, err)
		}
		// Bound the reap wait: a subprocess that exits but whose cmd.Wait()
		// stalls must not wedge cleanup forever.
		select {
		case err := <-p.done:
			_ = err
		case <-time.After(15 * time.Second):
			t.Logf("process %d was not reaped within 15s after kill", p.cmd.Process.Pid)
		}
	}
	_ = p.stdinR.Close()
	_ = p.stdinW.Close()
}

// espE2EClientLocalPort discovers the client's TCP local port by polling
// `ss -tan` inside the client namespace for the ESTABLISHED connection to the
// daemon address. The dial flag path has no --bind, so the local port is
// ephemeral; it becomes the client's xfrm interface id and selector if_id.
func espE2EClientLocalPort(t *testing.T, nsName, daemonAddr string) int {
	t.Helper()
	var port int
	waitFor(t, 30*time.Second, "the client's ESTABLISHED connection (ss)", func() bool {
		out, err := exec.Command("nsenter", "--net=/run/netns/"+nsName, "ss", "-tan").Output()
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 || fields[0] != "ESTAB" || fields[4] != daemonAddr {
				continue
			}
			host, portStr, err := net.SplitHostPort(fields[3])
			if err != nil {
				continue
			}
			_ = host
			p, err := strconv.Atoi(portStr)
			if err != nil {
				continue
			}
			port = p
			return true
		}
		return false
	})
	return port
}

// espE2EUntil polls fn inside ns until it reports true or the deadline passes;
// an fn error is fatal immediately. The polling discipline mirrors waitFor —
// no fixed sleep stands in for synchronization, only the poll interval.
func espE2EUntil(t *testing.T, what string, timeout time.Duration, ns netns.NsHandle, fn func() (bool, error)) {
	t.Helper()
	type outcome struct {
		found bool
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Restore the thread's namespace before releasing the pin (see
		// espE2EAddressEnd): a stranded thread poisons later host-side work.
		if orig, err := netns.Get(); err == nil {
			defer func() { _ = netns.Set(orig) }()
		}
		if err := netns.Set(ns); err != nil {
			done <- outcome{false, fmt.Errorf("entering namespace: %w", err)}
			return
		}
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			found, err := fn()
			if err != nil {
				done <- outcome{false, err}
				return
			}
			if found {
				done <- outcome{true, nil}
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		done <- outcome{false, fmt.Errorf("%s never held within %s", what, timeout)}
	}()
	res := <-done
	if res.err != nil {
		t.Fatalf("%v", res.err)
	}
}

// espE2EWaitXfrmLink waits for the named xfrm interface to appear in ns with
// the expected if_id, reading it back as *netlink.Xfrmi.
func espE2EWaitXfrmLink(t *testing.T, ns netns.NsHandle, name string, wantIfID int) {
	t.Helper()
	espE2EUntil(t, "xfrm interface "+name, 30*time.Second, ns, func() (bool, error) {
		h, err := netlink.NewHandle()
		if err != nil {
			return false, fmt.Errorf("open handle: %w", err)
		}
		defer h.Close()
		link, err := h.LinkByName(name)
		if err != nil {
			return false, nil // not installed yet
		}
		xf, ok := link.(*netlink.Xfrmi)
		if !ok {
			return false, fmt.Errorf("link %s is not *netlink.Xfrmi", name)
		}
		if int(xf.Ifid) != wantIfID {
			return false, fmt.Errorf("xfrm interface %s if_id = %d, want %d", name, xf.Ifid, wantIfID)
		}
		return true, nil
	})
}

// espE2EDaemonSelBase derives the daemon instance's reqid base from its
// listening TCP port: 32*(port%1024), the same derivation law the daemon's
// own runtime uses (ports modulo 1024 spread across [0, 32736]; the instance
// width keeps every range strictly below the client band). The witness recomput
// it locally because the runtime's helper is unexported.
func espE2EDaemonSelBase(port int) int {
	return 32 * (port % 1024)
}

// espE2EReadback asserts the kernel's xfrm state under sel in ns: exactly the
// two SAs (outbound on sel.Lo, inbound on sel.Lo+1) and the two policies (OUT
// and IN sides), each carrying the instance's if_id, mark-free, ESP in tunnel
// mode, and the inner/outer endpoints this end owns. The sessions live inside
// subprocesses, so the SPI values are unknowable externally: the assertion is
// the shape plus two distinct nonzero SPIs, not exact SPI matches.
func espE2EReadback(t *testing.T, ns netns.NsHandle, sel xfrm.Selector, outSrc, outDst, ownInner, peerInner string, wantIfID int, ifaceName string) {
	t.Helper()
	if err := espE2EInNS(t, ns, func() error {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()

		h, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open handle: %w", err)
		}
		defer h.Close()
		link, err := h.LinkByName(ifaceName)
		if err != nil {
			return fmt.Errorf("read back xfrm interface %s: %w", ifaceName, err)
		}
		xf, ok := link.(*netlink.Xfrmi)
		if !ok {
			return fmt.Errorf("link %s is not *netlink.Xfrmi", ifaceName)
		}
		if int(xf.Ifid) != wantIfID {
			return fmt.Errorf("xfrm interface %s if_id = %d, want %d", ifaceName, xf.Ifid, wantIfID)
		}

		states, err := inst.ListSAs(sel)
		if err != nil {
			return fmt.Errorf("list SAs for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
		}
		if len(states) != 2 {
			return fmt.Errorf("SAD under selector [%d, %d] = %d SAs, want 2 (outbound and inbound)", sel.Lo, sel.Hi, len(states))
		}
		spiSeen := map[uint32]bool{}
		for _, st := range states {
			spiSeen[uint32(st.Spi)] = true
			if st.Spi == 0 {
				return fmt.Errorf("SA carries SPI 0: every installed SA carries a random nonzero SPI")
			}
			if st.Aead == nil {
				return fmt.Errorf("SA spi %#08x carries no AEAD", st.Spi)
			}
			if st.Aead.Name != "rfc4106(gcm(aes))" {
				return fmt.Errorf("SA spi %#08x AEAD = %q, want rfc4106(gcm(aes))", st.Spi, st.Aead.Name)
			}
			if len(st.Aead.Key) != 36 {
				return fmt.Errorf("SA spi %#08x key width = %d octets, want 36", st.Spi, len(st.Aead.Key))
			}
			if st.Aead.ICVLen != 128 {
				return fmt.Errorf("SA spi %#08x ICV = %d bits, want 128 (explicit)", st.Spi, st.Aead.ICVLen)
			}
			if st.ReplayWindow != int(xfrm.DefaultReplayWindow) {
				return fmt.Errorf("SA spi %#08x replay window = %d, want %d", st.Spi, st.ReplayWindow, xfrm.DefaultReplayWindow)
			}
			if st.Ifid != wantIfID {
				return fmt.Errorf("SA spi %#08x if_id = %d, want %d", st.Spi, st.Ifid, wantIfID)
			}
			// Mark-free shape: kernel law forces it under the
			// xfrm-interface topology.
			if st.Mark != nil {
				return fmt.Errorf("SA spi %#08x Mark = %v, want nil (mark-free shape, kernel law)", st.Spi, st.Mark)
			}
			if st.Reqid != sel.Lo && st.Reqid != sel.Lo+1 {
				return fmt.Errorf("SA spi %#08x reqid = %d, want %d or %d", st.Spi, st.Reqid, sel.Lo, sel.Lo+1)
			}
		}
		if len(spiSeen) != 2 {
			return fmt.Errorf("SAD SPIs = %v, want two distinct nonzero SPIs (own and peer)", states)
		}

		policies, err := inst.ListPolicies(sel)
		if err != nil {
			return fmt.Errorf("list policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
		}
		if len(policies) != 2 {
			return fmt.Errorf("policy table under selector [%d, %d] = %d policies, want 2 (the OUT and IN sides)", sel.Lo, sel.Hi, len(policies))
		}
		for _, pol := range policies {
			if pol.Mark != nil {
				return fmt.Errorf("policy mark = %v, want nil (mark-free shape, kernel law)", pol.Mark)
			}
			if pol.Ifid != wantIfID {
				return fmt.Errorf("policy if_id = %d, want %d", pol.Ifid, wantIfID)
			}
			// The selector ifindex stays unset: netlink serializes it into
			// the selector, and the selector's ifindex must be zero to match
			// the interface flows (kernel law).
			if pol.Ifindex != 0 {
				return fmt.Errorf("policy Ifindex = %d, want 0 (unset selector ifindex, kernel law)", pol.Ifindex)
			}
			if len(pol.Tmpls) != 1 {
				return fmt.Errorf("policy carries %d templates, want exactly 1", len(pol.Tmpls))
			}
			tmpl := pol.Tmpls[0]
			if tmpl.Proto != netlink.XFRM_PROTO_ESP || tmpl.Mode != netlink.XFRM_MODE_TUNNEL {
				return fmt.Errorf("template = %+v, want ESP in tunnel mode", tmpl)
			}
			switch tmpl.Reqid {
			case sel.Lo:
				// The OUT side rides the template to the outbound SA and
				// carries its outer endpoints.
				if !tmpl.Src.Equal(net.ParseIP(outSrc)) || !tmpl.Dst.Equal(net.ParseIP(outDst)) {
					return fmt.Errorf("OUT template endpoints = %v -> %v, want %v -> %v", tmpl.Src, tmpl.Dst, outSrc, outDst)
				}
				if pol.Src == nil || pol.Src.String() != ownInner+"/32" {
					return fmt.Errorf("OUT src = %v, want %s/32 (this end's own inner endpoint)", pol.Src, ownInner)
				}
				if pol.Dst == nil || pol.Dst.String() != peerInner+"/32" {
					return fmt.Errorf("OUT dst = %v, want %s/32 (the peer's inner endpoint)", pol.Dst, peerInner)
				}
			case sel.Lo + 1:
				// The IN side matches the inbound SA by reqid with no
				// endpoints and binds the peer's assigned inner address only.
				if pol.Src == nil || pol.Src.String() != peerInner+"/32" {
					return fmt.Errorf("IN src = %v, want the peer's assigned address only: %s/32", pol.Src, peerInner)
				}
				if pol.Dst == nil || pol.Dst.String() != ownInner+"/32" {
					return fmt.Errorf("IN dst = %v, want %s/32 (this end's own inner endpoint)", pol.Dst, ownInner)
				}
			default:
				return fmt.Errorf("template reqid = %d, want %d (OUT) or %d (IN)", tmpl.Reqid, sel.Lo, sel.Lo+1)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("esp read-back in namespace: %v", err)
	}
}

// espE2EInNS runs fn on a dedicated locked thread inside ns and returns its
// error. fn owns its own retry deadlines.
func espE2EInNS(t *testing.T, ns netns.NsHandle, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Restore the thread's namespace before releasing the pin (see
		// espE2EAddressEnd): a stranded thread poisons later host-side work.
		if orig, err := netns.Get(); err == nil {
			defer func() { _ = netns.Set(orig) }()
		}
		if err := netns.Set(ns); err != nil {
			done <- fmt.Errorf("entering namespace: %w", err)
			return
		}
		done <- fn()
	}()
	return <-done
}

// espE2ESniffer counts wire frames on one interface in one namespace. The
// recv loop runs until the fd is closed (EBADF is its expected exit).
type espE2ESniffer struct {
	fd          int
	esPFrames   atomic.Int64
	plainFrames atomic.Int64
	// start is when the recv loop began; frame-log entries carry the elapsed
	// offset so a dump can be placed on the test timeline.
	start time.Time
	// mu guards log; log records every counted ESP frame with direction, SPI,
	// and length — the ground truth a frame-count failure needs, because the
	// bare counters cannot say WHICH frames rode the wire.
	mu  sync.Mutex
	log []string
}

// espE2EStartSniffer opens an AF_PACKET socket bound to ifIdx inside ns and
// starts the counting recv loop. The socket is created INSIDE the namespace:
// a socket belongs to the namespace it was opened in, so opening it on the
// caller's thread first and binding later would resolve the interface index
// against the wrong namespace's table (ENODEV). The caller blocks until the
// bind settles, then owns Close when the case is done observing.
func espE2EStartSniffer(t *testing.T, ns netns.NsHandle, ifIdx int) *espE2ESniffer {
	t.Helper()
	s := &espE2ESniffer{start: time.Now()}
	fdCh := make(chan int, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Restore the thread's namespace before releasing the pin (see
		// espE2EAddressEnd): a stranded thread poisons later host-side work.
		if orig, err := netns.Get(); err == nil {
			defer func() { _ = netns.Set(orig) }()
		}
		if err := netns.Set(ns); err != nil {
			t.Logf("sniffer entering namespace: %v", err)
			fdCh <- -1
			return
		}
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(espE2EHTONS(unix.ETH_P_ALL)))
		if err != nil {
			t.Logf("sniffer socket: %v", err)
			fdCh <- -1
			return
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: espE2EHTONS(unix.ETH_P_ALL), Ifindex: ifIdx}); err != nil {
			t.Logf("sniffer bind: %v", err)
			_ = unix.Close(fd)
			fdCh <- -1
			return
		}
		fdCh <- fd
		tv := unix.Timeval{Sec: 0, Usec: 250000}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			t.Logf("sniffer setsockopt: %v", err)
			_ = unix.Close(fd)
			return
		}
		buf := make([]byte, 2048)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if errors.Is(err, unix.EBADF) {
					return // the caller closed the fd: the expected exit
				}
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					continue
				}
				t.Logf("sniffer recv: %v", err)
				return
			}
			frame := buf[:n]
			// Only IPv4 frames are accounted: an ARP frame (ethertype 0x0806)
			// would misparse as IP under the fixed 14-byte header assumption,
			// and gratuitous ARP is emitted when the addresses land.
			if len(frame) < 14+20+8 || frame[12] != 0x08 || frame[13] != 0x00 {
				continue
			}
			ip := frame[14:]
			ihl := int(ip[0]&0x0f) << 2 // IHL counts 32-bit words
			if len(ip) < ihl+8 {
				continue
			}
			if ip[9] == unix.IPPROTO_ICMP {
				s.plainFrames.Add(1)
				continue
			}
			if ip[9] != unix.IPPROTO_UDP {
				continue
			}
			dport := uint16(ip[ihl+2])<<8 | uint16(ip[ihl+3])
			if dport != espE2EEncapPort {
				continue
			}
			payload := ip[ihl+8:]
			if len(payload) < 4 {
				continue
			}
			spi := uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])
			if spi != 0 {
				s.esPFrames.Add(1)
				// Direction by outer source address: the request direction
				// rides client outer -> daemon outer, the reply direction
				// rides daemon outer -> client outer.
				src := net.IP(ip[12:16])
				dir := "other"
				if src.Equal(net.ParseIP(espE2EClientOuter)) {
					dir = "c2d"
				} else if src.Equal(net.ParseIP(espE2EDaemonOuter)) {
					dir = "d2c"
				}
				s.mu.Lock()
				s.log = append(s.log, fmt.Sprintf("esp frame +%s dir=%s spi=%#08x len=%d", time.Since(s.start).Round(time.Millisecond), dir, spi, len(payload)))
				s.mu.Unlock()
			}
		}
	}()
	fd := <-fdCh
	if fd < 0 {
		espE2ESkipOrFatal(t, "the sniffer could not bind inside the namespace")
	}
	s.fd = fd
	return s
}

// Close closes the sniffer fd; the recv loop exits on EBADF.
func (s *espE2ESniffer) Close() {
	_ = unix.Close(s.fd)
}

// frameLog returns the recorded ESP-frame inventory (a copy), oldest first.
func (s *espE2ESniffer) frameLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.log))
	copy(out, s.log)
	return out
}

// espE2EFramesSettle waits until the sniffer's ESP frame count stops changing
// across consecutive polls, then returns it. The sniffer counts frames
// asynchronously: capturing the count right after a ping returns could race
// the reply frame (the ping's own reply gate passes on delivery to the client,
// while the sniffer may not have drained the transmit-side frame yet), and an
// undercounted or overcounted baseline would make the final accounting drift
// forever. Three stable reads 100ms apart mean every frame the traffic put
// on the wire has been counted.
func espE2EFramesSettle(t *testing.T, s *espE2ESniffer, timeout time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := int64(-1)
	stable := 0
	for time.Now().Before(deadline) {
		got := s.esPFrames.Load()
		if got == last {
			stable++
			if stable >= 3 {
				return got
			}
		} else {
			last = got
			stable = 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the ESP frame count never settled within %s (last = %d): frames kept arriving, so the accounting baseline would drift", timeout, last)
	return 0
}

// espE2EHTONS is the htons the socket layer needs.
func espE2EHTONS(v uint16) uint16 {
	return v>>8 | v<<8
}

// espE2EPing sends one hand-crafted ICMP echo (id 0xbeef, seq 7) from inside
// ns to 10.98.1.2 and waits for the matching echo reply. The socket is
// SOCK_RAW + IPPROTO_ICMP: kernel 6.18 gates SOCK_DGRAM+ICMP by the per-netns
// ping_group_range sysctl, whose fresh-netns default ("1 0") refuses even root
// with EACCES, while SOCK_RAW+ICMP is permitted under CAP_NET_RAW.
func espE2EPing(t *testing.T, ns netns.NsHandle, timeout time.Duration) {
	t.Helper()
	espE2EUntil(t, "an ICMP echo reply from "+espE2EServerInner, timeout, ns, func() (bool, error) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
		if err != nil {
			return false, fmt.Errorf("open the raw ICMP socket: %w", err)
		}
		defer func() { _ = unix.Close(fd) }()
		tv := unix.Timeval{Sec: 2, Usec: 0}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return false, fmt.Errorf("set the receive deadline: %w", err)
		}
		payload := []byte("esp-e2e-payload")
		pkt := make([]byte, 8+len(payload))
		copy(pkt[8:], payload)
		pkt[0] = 8 // echo request
		pkt[1] = 0
		pkt[4] = 0xbe
		pkt[5] = 0xef // id 0xbeef
		pkt[6] = 0
		pkt[7] = 7 // seq 7
		sum := espE2EICMPChecksum(pkt)
		pkt[2] = byte(sum >> 8)
		pkt[3] = byte(sum)
		if err := unix.Sendto(fd, pkt, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 1, 2}}); err != nil {
			return false, fmt.Errorf("send the echo request: %w", err)
		}
		buf := make([]byte, 64)
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				return false, nil // no reply yet; retry within the deadline
			}
			return false, fmt.Errorf("receive the reply: %w", err)
		}
		reply := buf[:n]
		if len(reply) < 28 {
			return false, nil
		}
		ihl := int(reply[0]&0x0f) << 2
		if len(reply) < ihl+8+len(payload) {
			return false, nil
		}
		icmp := reply[ihl:]
		if icmp[0] != 0 || icmp[1] != 0 {
			return false, nil // not our echo reply
		}
		if !bytes.Equal(reply[12:16], []byte{10, 98, 1, 2}) {
			return false, nil // not from the server inner
		}
		if !bytes.Equal(icmp[8:], payload) {
			return false, fmt.Errorf("echo reply payload = %q, want %q", icmp[8:], payload)
		}
		return true, nil
	})
}

// espE2EICMPChecksum is the ones-complement checksum over a whole ICMP packet.
func espE2EICMPChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(uint16(b[i])<<8 | uint16(b[i+1]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// espE2ERootKey is the 36-octet non-secret key blob for a seeded foreign SA:
// key[i] = byte(i+1), the shape every rooted witness uses. It is test material,
// never a secret.
func espE2ERootKey() []byte {
	key := make([]byte, 36)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// espE2ESeedForeignSA installs one foreign SA (reqid 900, outside every burrow
// ownership range) inside ns before the daemon builds. The startup
// reconciliation and every selector-scoped deletion must leave it untouched.
func espE2ESeedForeignSA(t *testing.T, ns netns.NsHandle) {
	t.Helper()
	if err := espE2EInNS(t, ns, func() error {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()
		foreign := xfrm.SAMaterial{
			SPI:                 0x99990001,
			Direction:           xfrm.DirectionC2S,
			KeyMaterial:         espE2ERootKey(),
			ReqID:               900,
			SoftLifetimeSeconds: 3600,
			HardLifetimeSeconds: 7200,
		}
		if err := inst.InstallSA(foreign); err != nil {
			return fmt.Errorf("seed the foreign SA: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}
}

// espE2EForeignSurvives proves the foreign SA (reqid 900) is still in the SAD
// inside ns: selector-scoped deletion leaves foreign state untouched.
func espE2EForeignSurvives(t *testing.T, ns netns.NsHandle) {
	t.Helper()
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
			if st.Reqid == 900 {
				return nil
			}
		}
		return fmt.Errorf("foreign SA (reqid 900) did not survive: selector-scoped deletion must leave it untouched")
	}); err != nil {
		t.Fatalf("%v", err)
	}
}

// espE2EAssertXfrmEmpty asserts ns carries no SAs or policies under sel — the
// post-teardown emptiness witness.
func espE2EAssertXfrmEmpty(t *testing.T, ns netns.NsHandle, sel xfrm.Selector, what string) {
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
		if len(states) != 0 {
			return fmt.Errorf("%s: SAD under selector [%d, %d] = %d SAs, want 0", what, sel.Lo, sel.Hi, len(states))
		}
		policies, err := inst.ListPolicies(sel)
		if err != nil {
			return fmt.Errorf("list policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
		}
		if len(policies) != 0 {
			return fmt.Errorf("%s: policy table under selector [%d, %d] = %d policies, want 0", what, sel.Lo, sel.Hi, len(policies))
		}
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}
}

// TestESPE2EHappyPathKernelWitness is matrix cell 1 — an ESP-data-plane daemon
// meets an ESP-expecting client launched via `burrow up` with its conf
// declaring DataPlane = esp: the happy path, one ICMP echo crossing as real
// ESP. The witness reads the kernel at three vantage points — an AF_PACKET
// sniffer on the veth counting UDP/4500 frames with nonzero SPIs and zero
// plain inner packets, xfrm read-backs at both ends, and the echo reply
// itself — then proves the client's graceful exit tears its kernel objects
// down.
func TestESPE2EHappyPathKernelWitness(t *testing.T) {
	w := espE2EBase(t, "be2asrv", "be2acli", true)
	defer espE2ECleanup(t, w)

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	defer espE2EStopProc(t, daemon)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	sniffer := espE2EStartSniffer(t, w.daemonNS, w.daemonVethIdx)
	defer sniffer.Close()

	clientConfPath := espE2EWriteClientConf(t, w)
	client := espE2EStartProc(t, w.clientNSName, w.bin, "up", clientConfPath)
	defer espE2EStopProc(t, client)

	localPort := espE2EClientLocalPort(t, w.clientNSName, w.daemonAddr)
	espE2EWaitXfrmLink(t, w.clientNS, fmt.Sprintf("burrow-c%d", localPort), localPort)

	// Both ends' kernel state: the daemon rides its listening port's instance
	// (if_id = port, reqid base 32*(port%1024)); the client rides the fixed
	// band with if_id = its TCP local port.
	daemonSel := xfrm.Selector{Lo: espE2EDaemonSelBase(w.port), Hi: espE2EDaemonSelBase(w.port) + 31, IfID: w.port}
	clientSel := xfrm.Selector{Lo: runner.ESPClientBandLo, Hi: runner.ESPClientBandHi, IfID: localPort}
	espE2EReadback(t, w.daemonNS, daemonSel, espE2EDaemonOuter, espE2EClientOuter, espE2EServerInner, espE2EClientInner, w.port, fmt.Sprintf("burrow-%d", w.port))
	espE2EReadback(t, w.clientNS, clientSel, espE2EClientOuter, espE2EDaemonOuter, espE2EClientInner, espE2EServerInner, localPort, fmt.Sprintf("burrow-c%d", localPort))

	// The echo crosses as ESP: the reply arrives, and the wire carried ESP
	// frames with zero plain inner packets.
	espE2EPing(t, w.clientNS, 30*time.Second)
	waitFor(t, 15*time.Second, "ESP frames on the wire", func() bool {
		return sniffer.esPFrames.Load() >= 1
	})
	if got := sniffer.plainFrames.Load(); got != 0 {
		t.Errorf("plain inner packets on the wire = %d, want 0: every inner packet must ride ESP", got)
	}

	// The graceful exit: SIGHUP cancels the client's context, its deferred
	// cleanup runs, and the client namespace's xfrm tables come back empty.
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
	espE2EAssertXfrmEmpty(t, w.clientNS, clientSel, "after the client's graceful exit")

	// The daemon keeps serving: retire it cleanly.
	// SIGTERM is the daemon's graceful-shutdown signal (SIGHUP is its
	// key-ring reload, never an end): the shutdown runs and exits 0.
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
}

// TestESPE2EUserspaceNoRecordClient is matrix cell 2 — a userspace daemon
// (conf without the [Tunnel] section) meets a userspace-default flag-path dial
// client. The daemon sends no inner-address record, and the client never peeks
// at all: its posture comes from its own conf, the flag path loads none, so
// the stream stays exactly the Conn and the byte-identical userspace data path
// runs with no added startup latency. The witness proves the round trip still
// pumps (an echo crosses through the TUN planes) and that no xfrm objects
// exist anywhere.
func TestESPE2EUserspaceNoRecordClient(t *testing.T) {
	w := espE2EBase(t, "be2bsrv", "be2bcli", false)
	defer espE2ECleanup(t, w)

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	defer espE2EStopProc(t, daemon)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	client := espE2EStartProc(t, w.clientNSName, w.bin, "dial",
		"--addr", w.daemonAddr,
		"--client-id", w.alice.id,
		"--identity-file", w.alice.seedPath,
		"--server-key", w.sk.pubPath,
		"--tun", w.cliTun)
	defer espE2EStopProc(t, client)

	// The client's TUN device appears once its packet plane starts; the route
	// toward the server inner rides it. The daemon ns routes the reply back
	// toward the client inner via its own TUN.
	var cliTunIdx int
	espE2EUntil(t, "the client TUN device", 30*time.Second, w.clientNS, func() (bool, error) {
		h, err := netlink.NewHandle()
		if err != nil {
			return false, fmt.Errorf("open handle: %w", err)
		}
		defer h.Close()
		link, err := h.LinkByName(w.cliTun)
		if err != nil {
			return false, nil
		}
		cliTunIdx = link.Attrs().Index
		// The flag-path dial has no up hook: the TUN exists but stays down,
		// and a route via a down link is refused (ENETDOWN). Bring it up
		// before routing through it.
		if err := h.LinkSetUp(link); err != nil {
			return false, fmt.Errorf("bring %s up: %w", w.cliTun, err)
		}
		if err := h.RouteAdd(&netlink.Route{LinkIndex: cliTunIdx, Dst: &net.IPNet{IP: net.ParseIP(espE2EServerInner).Mask(net.CIDRMask(32, 32)), Mask: net.CIDRMask(32, 32)}, Src: net.ParseIP(espE2EClientInner)}); err != nil {
			return false, fmt.Errorf("add the client-side route: %w", err)
		}
		return true, nil
	})
	var srvTunIdx int
	espE2EUntil(t, "the daemon TUN device", 30*time.Second, w.daemonNS, func() (bool, error) {
		h, err := netlink.NewHandle()
		if err != nil {
			return false, fmt.Errorf("open handle: %w", err)
		}
		defer h.Close()
		link, err := h.LinkByName(w.srvTun)
		if err != nil {
			return false, nil
		}
		srvTunIdx = link.Attrs().Index
		if err := h.RouteAdd(&netlink.Route{LinkIndex: srvTunIdx, Dst: espE2EHostNet(espE2EClientInner)}); err != nil {
			return false, fmt.Errorf("add the daemon-side route: %w", err)
		}
		return true, nil
	})

	// The echo crosses through the userspace planes: request egresses the
	// client TUN, the daemon's packet plane carries it to its TUN, the kernel
	// replies, and the reply rides back through the daemon's packet plane to
	// the client TUN.
	espE2EPing(t, w.clientNS, 30*time.Second)

	// No xfrm objects anywhere: the userspace verdict installed nothing.
	for _, end := range []struct {
		ns   netns.NsHandle
		what string
	}{
		{w.clientNS, "client"},
		{w.daemonNS, "daemon"},
	} {
		if err := espE2EInNS(t, end.ns, func() error {
			h, err := netlink.NewHandle()
			if err != nil {
				return fmt.Errorf("open handle: %w", err)
			}
			defer h.Close()
			states, err := h.XfrmStateList(nl.FAMILY_ALL)
			if err != nil {
				return fmt.Errorf("enumerate %s SAD: %w", end.what, err)
			}
			if len(states) != 0 {
				return fmt.Errorf("%s SAD = %d SAs, want 0: the userspace verdict installs no xfrm objects", end.what, len(states))
			}
			policies, err := h.XfrmPolicyList(nl.FAMILY_ALL)
			if err != nil {
				return fmt.Errorf("enumerate %s policy table: %w", end.what, err)
			}
			if len(policies) != 0 {
				return fmt.Errorf("%s policy table = %d policies, want 0", end.what, len(policies))
			}
			return nil
		}); err != nil {
			t.Fatalf("%v", err)
		}
	}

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
	// SIGTERM is the daemon's graceful-shutdown signal (SIGHUP is its
	// key-ring reload, never an end): the shutdown runs and exits 0.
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
}

// TestESPE2EOldClientRefusal is matrix cell 3 — an ESP-data-plane daemon meets
// an old client that completes the handshake and reads the netinfo record but
// then goes silent on the inner-address record. The daemon names the refusal
// (state=esp-refused), counts it in its status document, and keeps serving.
func TestESPE2EOldClientRefusal(t *testing.T) {
	w := espE2EBase(t, "be2csrv", "be2ccli", true)
	defer espE2ECleanup(t, w)

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	defer espE2EStopProc(t, daemon)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	// The old-client simulation runs inside the client namespace: it performs
	// the full authenticated handshake in packet mode, reads the netinfo record,
	// then closes the transport without consuming the inner-address record.
	if err := espE2EInNS(t, w.clientNS, func() error {
		c, err := dialModeConn(t, context.Background(), w.daemonAddr, w.alice, "packet")
		if err != nil {
			return fmt.Errorf("old-client simulation handshake: %w", err)
		}
		defer func() { _ = c.Close() }()
		if _, err := runner.DecodeNetinfo(c); err != nil {
			return fmt.Errorf("old-client simulation netinfo read: %w", err)
		}
		return nil // silent on the record; the close delivers the EOF
	}); err != nil {
		t.Fatalf("%v", err)
	}

	waitForLog(t, 30*time.Second, "the daemon's esp-refused line", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "state=esp-refused")
	})

	// The refusal counter took the hit: the status document carries it.
	doc := dialStatusDocument(t, w.statusPath)
	snap := parseStatusDocument(t, doc)
	if snap.ESPRefusals == nil {
		t.Fatalf("status document carries no esp_refusals: %s", doc)
	}
	if *snap.ESPRefusals < 1 {
		t.Fatalf("esp_refusals = %d, want >= 1", *snap.ESPRefusals)
	}

	// The daemon stays alive after the refusal, then retires cleanly.
	select {
	case err := <-daemon.done:
		t.Fatalf("daemon exited after the refusal: %v; it must keep serving", err)
	case <-time.After(2 * time.Second):
	}
	// SIGTERM is the daemon's graceful-shutdown signal (SIGHUP is its
	// key-ring reload, never an end): the shutdown runs and exits 0.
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
}

// TestESPE2EClientKillDeferredTeardown is the teardown/kill witness, orthogonal
// to the posture matrix: an ESP-expecting conf-path client connects to an
// ESP-data-plane daemon, then is SIGKILLed mid-session. A foreign SA (reqid
// 900, outside every burrow ownership range) is seeded before the daemon
// builds; the daemon's deferred teardown empties its own SAD by selector, and
// the foreign SA survives — deletion by selector never flushes. The client
// namespace's objects persist: SIGKILL cannot run the client's deferred
// cleanup, which is honest kernel behavior, and the witness records it as such.
func TestESPE2EClientKillDeferredTeardown(t *testing.T) {
	w := espE2EBase(t, "be2dsrv", "be2dcli", true)
	defer espE2ECleanup(t, w)

	// The foreign SA is seeded before the daemon builds: the startup
	// reconciliation must leave it untouched (reqid 900 outside the range).
	espE2ESeedForeignSA(t, w.daemonNS)
	espE2EForeignSurvives(t, w.daemonNS)

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	defer espE2EStopProc(t, daemon)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	clientConfPath := espE2EWriteClientConf(t, w)
	client := espE2EStartProc(t, w.clientNSName, w.bin, "up", clientConfPath)
	defer espE2EStopProc(t, client)

	localPort := espE2EClientLocalPort(t, w.clientNSName, w.daemonAddr)
	clientSel := xfrm.Selector{Lo: runner.ESPClientBandLo, Hi: runner.ESPClientBandHi, IfID: localPort}
	espE2EWaitXfrmLink(t, w.clientNS, fmt.Sprintf("burrow-c%d", localPort), localPort)

	// The kill must find the client's security associations already installed:
	// the handoff creates the xfrm interface before the keying exchange and the
	// SA installs, so a kill taken at link existence races the install and a
	// kill that lands early proves nothing about deferred state. Wait for the
	// client's own pair, then kill.
	espE2EUntil(t, "the client's own SA pair to exist before the kill", 30*time.Second, w.clientNS, func() (bool, error) {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return false, fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()
		states, err := inst.ListSAs(clientSel)
		if err != nil {
			return false, fmt.Errorf("list client SAs: %w", err)
		}
		return len(states) == 2, nil
	})

	// SIGKILL the client: its deferred cleanup never runs, and the daemon sees
	// the transport die and unwinds its own kernel objects.
	if err := client.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill the client: %v", err)
	}
	if cerr := <-client.done; cerr == nil {
		t.Fatalf("killed client exited cleanly; want death by SIGKILL")
	}

	daemonSel := xfrm.Selector{Lo: espE2EDaemonSelBase(w.port), Hi: espE2EDaemonSelBase(w.port) + 31, IfID: w.port}
	espE2EUntil(t, "the daemon-side SAD to empty under its selector", 30*time.Second, w.daemonNS, func() (bool, error) {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return false, fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()
		states, err := inst.ListSAs(daemonSel)
		if err != nil {
			return false, fmt.Errorf("list SAs: %w", err)
		}
		return len(states) == 0, nil
	})

	// The foreign SA survived the selector-scoped teardown, and the client's
	// own objects persist (SIGKILL skips its deferred cleanup — honest kernel
	// behavior, recorded as such).
	espE2EForeignSurvives(t, w.daemonNS)
	if err := espE2EInNS(t, w.clientNS, func() error {
		inst, err := xfrm.NewInstaller()
		if err != nil {
			return fmt.Errorf("open installer: %w", err)
		}
		defer inst.Close()
		states, err := inst.ListSAs(clientSel)
		if err != nil {
			return fmt.Errorf("list client SAs: %w", err)
		}
		if len(states) != 2 {
			return fmt.Errorf("client SAD under selector [%d, %d] = %d SAs, want 2: SIGKILL cannot run the client's deferred cleanup", clientSel.Lo, clientSel.Hi, len(states))
		}
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}

	// The daemon retires cleanly; its own teardown is selector-scoped too, so
	// the foreign SA still stands after the shutdown.
	// SIGTERM is the daemon's graceful-shutdown signal (SIGHUP is its
	// key-ring reload, never an end): the shutdown runs and exits 0.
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
	espE2EAssertXfrmEmpty(t, w.daemonNS, daemonSel, "after the daemon's shutdown")
	espE2EForeignSurvives(t, w.daemonNS)
}

// TestESPE2EESPClientUserspaceDaemonRefusal is matrix cell 4 — a userspace
// daemon (conf without the [Tunnel] section) meets an ESP-expecting client
// launched via `burrow up` with its conf declaring DataPlane = esp. The
// userspace daemon sends no inner-address record, so the client's conf-gated
// record read times out within its peek deadline and the client exits
// non-zero naming the absent record — no silent userspace fallback, zero
// kernel objects in the client namespace. A userspace daemon's status document
// carries no esp_refusals field at all (the ESP counters exist only in ESP
// mode), before and after the refused session.
func TestESPE2EESPClientUserspaceDaemonRefusal(t *testing.T) {
	w := espE2EBase(t, "be2esrv", "be2ecli", false)
	defer espE2ECleanup(t, w)

	daemon := espE2EStartProc(t, w.daemonNSName, w.bin, "up", w.confPath)
	defer espE2EStopProc(t, daemon)
	waitForLog(t, 30*time.Second, "the daemon serving banner", daemon.stderr, func(s string) bool {
		return strings.Contains(s, "daemon serving on "+w.daemonAddr)
	})

	// Baseline: a userspace daemon's status document carries no esp_refusals
	// field — status_server emits the ESP counters only in ESP mode.
	doc := dialStatusDocument(t, w.statusPath)
	snap := parseStatusDocument(t, doc)
	if snap.ESPRefusals != nil {
		t.Fatalf("userspace daemon status document carries esp_refusals = %d before any session: %s", *snap.ESPRefusals, doc)
	}

	clientConfPath := espE2EWriteClientConf(t, w)
	client := espE2EStartProc(t, w.clientNSName, w.bin, "up", clientConfPath)
	defer espE2EStopProc(t, client)

	// The client ends the session by itself: after the authenticated handshake
	// and the netinfo record, its conf-gated record read times out within the
	// peek deadline, and the refusal names the absent record. No signal is
	// needed — the exit is deterministic.
	select {
	case err := <-client.done:
		if err == nil {
			t.Fatalf("client exited 0 against a userspace daemon; want non-zero (record absent)")
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Fatalf("client exit = %v, want exit code 1 naming the record absent", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("client never exited after the record-absent refusal")
	}
	if got := client.stderr.String(); !strings.Contains(got, "inner address record absent") {
		t.Fatalf("client stderr does not name the absent record: %s\nSTDERR=%q\nSTDOUT=%q", got, client.stderr.String(), client.stdout.String())
	}

	// Zero kernel objects in the client namespace: the refusal happened before
	// any xfrm install, and no silent userspace fallback ran.
	if err := espE2EInNS(t, w.clientNS, func() error {
		h, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open handle: %w", err)
		}
		defer h.Close()
		states, err := h.XfrmStateList(nl.FAMILY_ALL)
		if err != nil {
			return fmt.Errorf("enumerate client SAD: %w", err)
		}
		if len(states) != 0 {
			return fmt.Errorf("client SAD = %d SAs, want 0: the record-absent refusal installs no xfrm objects", len(states))
		}
		policies, err := h.XfrmPolicyList(nl.FAMILY_ALL)
		if err != nil {
			return fmt.Errorf("enumerate client policy table: %w", err)
		}
		if len(policies) != 0 {
			return fmt.Errorf("client policy table = %d policies, want 0", len(policies))
		}
		return nil
	}); err != nil {
		t.Fatalf("%v", err)
	}

	// The daemon's status document still carries no esp_refusals: a userspace
	// daemon does not count client-side refusals at all.
	doc = dialStatusDocument(t, w.statusPath)
	snap = parseStatusDocument(t, doc)
	if snap.ESPRefusals != nil {
		t.Fatalf("userspace daemon status document carries esp_refusals = %d after the refused session: %s", *snap.ESPRefusals, doc)
	}

	// The daemon stays alive after the refused session, then retires cleanly.
	select {
	case err := <-daemon.done:
		t.Fatalf("daemon exited after the refused session: %v; it must keep serving", err)
	case <-time.After(2 * time.Second):
	}
	// SIGTERM is the daemon's graceful-shutdown signal (SIGHUP is its
	// key-ring reload, never an end): the shutdown runs and exits 0.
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
}
