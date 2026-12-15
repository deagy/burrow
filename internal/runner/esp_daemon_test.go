//go:build linux

package runner

// esp_daemon_test.go pins the daemon-side ESP startup gate through the live
// ServeDaemonAuth path: the golden-pinned refusal text bound to its emitter,
// the fail-closed pre-bind refusal when the kernel probe fails, the serve path
// when the probe passes, and the userspace default that never probes. The
// fixture is the keyring size gate's: a valid ring and server identity, with
// the private-seed audit seam handing the daemon the server's real seed.
//
// Mutation: edit the golden or the const and the link test reddens; drop the
// gate call from ServeDaemonAuth and the refusal arm reddens (the daemon
// serves instead of refusing); drop the probe invocation and the call-count
// arm reddens.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// TestESPUnavailableGoldenBindsEmitter pins the daemon's named ESP startup
// refusal byte for byte against the golden, and the shape constraints the
// ruling carries: at most 32 bytes, printable ASCII only. Editing either side
// of the link reddens this test.
func TestESPUnavailableGoldenBindsEmitter(t *testing.T) {
	got := readGolden(t, "esp-unavailable.txt")
	if got != ESPUnavailableMsg {
		t.Errorf("golden esp-unavailable.txt =\n  %q\nwant the emitter's pinned refusal\n  %q", got, ESPUnavailableMsg)
	}
	if len(got) > 32 {
		t.Errorf("refusal text is %d bytes, want at most 32", len(got))
	}
	for i := 0; i < len(got); i++ {
		b := got[i]
		if b < 0x20 || b > 0x7e {
			t.Errorf("refusal text carries a non-printable-ASCII byte %d at offset %d", b, i)
		}
	}
}

// espGateFixture is the shared daemon fixture: a valid client ring and server
// identity on disk, and the private-seed audit seam handing the daemon the
// server's real seed (the posture the keyring size gate's fixture uses). It
// returns the two file paths the serve closure needs.
func espGateFixture(t *testing.T) (clients, serverKeyFile string) {
	t.Helper()
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients = filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	server := makeTestIdentity(t, dir, "server")
	serverKeyFile = server.seedPath
	oldSeedAudit := conf.PrivateSeedAuditBytes
	conf.PrivateSeedAuditBytes = func(bool, ...string) ([]string, map[string][]byte, error) {
		return nil, map[string][]byte{serverKeyFile: server.seed}, nil
	}
	t.Cleanup(func() { conf.PrivateSeedAuditBytes = oldSeedAudit })
	return clients, serverKeyFile
}

// espConcreteLoopbackPort picks a concrete free loopback TCP port for the
// rooted ESP-runtime arm: bind an ephemeral listener, read its port, close it,
// and hand the address string back so the daemon can rebind there and the ESP
// ownership range can derive from a concrete port (the port law refuses :0).
func espConcreteLoopbackPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick a concrete loopback port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// TestESPStartupGateEnforcedBeforeBind pins the gate on the live daemon path
// at all three postures: a failing probe refuses by name before anything
// binds — the golden-pinned text, exactly one probe run, the probe's own
// failure logged as a diagnostic, and no serving banner; a passing probe
// serves; nil options (the userspace default) serve and never probe.
func TestESPStartupGateEnforcedBeforeBind(t *testing.T) {
	clients, serverKeyFile := espGateFixture(t)

	// serve starts the daemon on its own goroutine and hands back its error
	// channel and stderr. The ns handle pins the serve goroutine into a
	// dedicated namespace before ServeDaemonAuth runs — the rooted ESP arm
	// needs kernel objects built there; the zero handle keeps the goroutine in
	// the current namespace (the host-ns arms).
	serve := func(ctx context.Context, addr string, esp *ESPDaemonOptions, ns netns.NsHandle) (<-chan error, *safeBuffer) {
		errCh := make(chan error, 1)
		stderr := &safeBuffer{}
		go func() {
			if ns != 0 {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				// Restore this goroutine's own namespace before the
				// deferred unlock: a thread pooled while still inside a
				// test namespace that the test then deletes poisons
				// every later test scheduled onto it.
				ownNS, nsErr := netns.Get()
				if nsErr != nil {
					errCh <- nsErr
					return
				}
				defer func() { _ = netns.Set(ownNS) }()
				if err := netns.Set(ns); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- ServeDaemonAuth(ctx, addr, nil, "aesgcm", "tcp", 1420,
				time.Second, time.Second, clients, serverKeyFile, time.Second, "", 4,
				500*time.Millisecond, "", nil, "", nil, nil, strings.NewReader(""), io.Discard, stderr,
				false, false, nil, esp)
		}()
		return errCh, stderr
	}

	t.Run("failing probe refuses before bind", func(t *testing.T) {
		calls := 0
		esp := &ESPDaemonOptions{Probe: func() error {
			calls++
			return errors.New("xfrm: probe scratch install refused: operation not permitted")
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh, stderr := serve(ctx, "127.0.0.1:0", esp, netns.NsHandle(0))
		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("ESP daemon served with a failing kernel probe; the gate must refuse it")
			}
			if err.Error() != ESPUnavailableMsg {
				t.Fatalf("refusal text = %q, want the golden-pinned %q", err.Error(), ESPUnavailableMsg)
			}
			if calls != 1 {
				t.Fatalf("kernel probe ran %d times, want exactly once at startup", calls)
			}
			if !strings.Contains(stderr.String(), "ESP data plane probe failed") {
				t.Errorf("stderr carries no probe diagnostic line:\n%s", stderr.String())
			}
			if strings.Contains(stderr.String(), "daemon serving") {
				t.Fatalf("refusal reached the serving banner: %s", stderr.String())
			}
		case <-time.After(5 * time.Second):
			// With the gate dropped the daemon serves instead of refusing:
			// cancel, join the daemon, and fail with the named message rather
			// than hang.
			cancel()
			if serr := <-errCh; serr != nil {
				t.Logf("daemon exited after cancel with: %v", serr)
			}
			t.Fatal("ESP daemon was never refused within 5s; the gate did not run before bind")
		}
	})

	t.Run("passing probe serves", func(t *testing.T) {
		// The probe gate passes, but serving an ESP daemon now also builds the
		// runtime instance (owner's ruling of 2026-12-13): the ownership range,
		// the startup reconciliation, the xfrm interface, and the encap socket
		// are kernel objects that need CAP_NET_ADMIN, and the range derives
		// from a concrete TCP port. So this arm is root-axis: it skips
		// off-root and runs rooted inside a dedicated namespace — port 4500 is
		// occupied in the host namespace, so the encap socket's wildcard bind
		// would refuse there — with the serve goroutine pinned into that
		// namespace and loopback up (the instance resolves the listen host
		// through its route, the shape the reconciliation witness proved).
		if os.Geteuid() != 0 {
			espSkipOrFatalOnRootAxis(t, "the ESP runtime needs root (kernel xfrm objects) and a concrete TCP port")
		}
		runtime.LockOSThread()
		origNS, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("saving the original namespace: %v", err))
		}
		name, ns := espWitnessNetns(t, origNS, "burrow-esp-gate")
		t.Cleanup(func() {
			_ = ns.Close()
			_ = netns.DeleteNamed(name)
			_ = netns.Set(origNS)
			runtime.UnlockOSThread()
		})

		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("entering the gate namespace: %v", err))
		}
		defer runtime.UnlockOSThread()
		h, err := netlink.NewHandle()
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the netlink handle: %v", err))
		}
		defer h.Close()
		lo, err := h.LinkByName("lo")
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding loopback: %v", err))
		}
		if err := h.LinkSetUp(lo); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing loopback up: %v", err))
		}

		addr := espConcreteLoopbackPort(t)
		calls := 0
		esp := &ESPDaemonOptions{Probe: func() error {
			calls++
			return nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh, stderr := serve(ctx, addr, esp, ns)
		waitFor(t, 10*time.Second, "the ESP daemon to serve", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on "+addr)
		})
		if calls != 1 {
			t.Fatalf("kernel probe ran %d times, want exactly once at startup", calls)
		}
		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("ESP daemon refused after serving: %v", err)
		}
	})

	t.Run("userspace posture never probes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh, stderr := serve(ctx, "127.0.0.1:0", nil, netns.NsHandle(0))
		waitFor(t, 10*time.Second, "the userspace daemon to serve", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on 127.0.0.1:0")
		})
		if strings.Contains(stderr.String(), "ESP data plane probe failed") {
			t.Errorf("userspace daemon logged an ESP probe line: %s", stderr.String())
		}
		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("userspace daemon refused after serving: %v", err)
		}
	})
}
